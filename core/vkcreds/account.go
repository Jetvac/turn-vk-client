package vkcreds

// A VK account signed in on the device.
//
// On 2026-12-02 VK stopped letting anonymous guests into calls: every call
// answers messages.getCallPreview with code 960 (ClosedError). A user
// signed in to VK still joins calls, and gets the same TURN credentials,
// the way VK's web site does it:
//
//  1. login.vk.ru act=web_token (the login cookies) → access token
//  2. api.vk.ru calls.getSettings                 → OK application key
//  3. api.vk.ru messages.getCallToken             → call token, OK address
//  4. OK auth.anonymLogin with the call token     → session key
//  5. OK vchat.joinConversationByLink             → turn_server
//
// The cookies are the ones VK's own login page left in the app's web view
// after the user signed in there: TurnVK never sees the password. They and
// the access token go to login.vk.ru and api.vk.ru only (post refuses any
// other host).
//
// VK counts TURN allocations per account and relay (about ten), so the
// engine keeps fewer routes on one relay in this mode.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	webAppID      = "6287487" // VK's web site
	webTokenURL   = "https://login.vk.ru/?act=web_token"
	webAPIHost    = "https://api.vk.ru/method/"
	webAPIVersion = "5.280"
	okSDKVersion  = "1.1"
	// tokenMargin: an access token this close to its expiry is renewed.
	tokenMargin = 5 * time.Minute
	// codeAuthFailed: "User authorization failed", the access token is no
	// longer taken.
	codeAuthFailed = 5
)

// Account is a VK account signed in on the device.
type Account struct {
	// Cookie is the Cookie header a browser sends to login.vk.ru once the
	// user signed in (CookieManager.getCookie on Android, WebView2's
	// cookie manager on Windows).
	Cookie string

	once   sync.Once
	device string // one device id for the run, as a browser tab has

	mu      sync.Mutex
	token   string
	expires time.Time
	user    string // VK user id
	appKey  string // OK application key (calls.getSettings)
}

// login is what a request to VK carries for an account.
type login struct{ cookie, token string }

// Key names the account in saved credentials without revealing the cookie.
func (a *Account) Key() string {
	h := sha256.Sum256([]byte(strings.TrimSpace(a.Cookie)))
	return hex.EncodeToString(h[:6])
}

func (a *Account) deviceID() string {
	a.once.Do(func() { a.device = uuid() })
	return a.device
}

func (a *Account) forget() {
	a.mu.Lock()
	a.token = ""
	a.mu.Unlock()
}

func (a *Account) key() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.appKey
}

func (a *Account) setKey(k string) {
	a.mu.Lock()
	a.appKey = k
	a.mu.Unlock()
}

// LoginError means VK does not take the account's login: it expired, the
// user signed out on VK's site, or VK closed the session. The user has to
// sign in again.
type LoginError struct{ Reason string }

func (e *LoginError) Error() string { return "VK login is not valid: " + e.Reason }

// loginHost: the hosts an account's login may be sent to.
func loginHost(u *url.URL) bool {
	return u.Scheme == "https" && (u.Host == "login.vk.ru" || u.Host == "api.vk.ru")
}

// cleanCookie checks a Cookie header from the app.
func cleanCookie(s string) (string, error) {
	s = strings.TrimSpace(s)
	switch {
	case s == "":
		return "", &LoginError{Reason: "no VK login on this device"}
	case strings.ContainsAny(s, "\r\n"):
		return "", &LoginError{Reason: "the saved login is damaged"}
	}
	return s, nil
}

// FetchAccount joins the call with the given hash as the signed-in account
// (c.Account) and returns its TURN credentials. No guest is involved: VK
// sees the account in the call.
func (c *Client) FetchAccount(ctx context.Context, hash string) (*Creds, error) {
	a := c.Account
	if a == nil {
		return nil, &LoginError{Reason: "no VK login on this device"}
	}
	if err := c.begin(ctx); err != nil {
		return nil, err
	}
	defer c.end()
	cr, err := c.joinAccount(ctx, a, hash)
	var ae *APIError
	if errors.As(err, &ae) && ae.Code == codeAuthFailed {
		// The access token stopped working before its time: a new one, once.
		c.logf("VK: the access token was refused (%v), getting a new one", err)
		a.forget()
		cr, err = c.joinAccount(ctx, a, hash)
	}
	return cr, err
}

func (c *Client) joinAccount(ctx context.Context, a *Account, hash string) (*Creds, error) {
	l, err := c.webToken(ctx, a)
	if err != nil {
		return nil, err
	}
	key := a.key()
	if key == "" {
		r, err := c.vkAPI(ctx, webAPIHost, "calls.getSettings", url.Values{"v": {webAPIVersion}}, l)
		if err != nil {
			return nil, err
		}
		if key = strOf(walk(r, "response", "settings", "public_key")); key == "" {
			key = strOf(walk(r, "response", "public_key"))
		}
		if key == "" {
			key = okAppKey
		}
		a.setKey(key)
	}
	r, err := c.vkAPI(ctx, webAPIHost, "messages.getCallToken", url.Values{"v": {webAPIVersion}, "env": {"production"}}, l)
	if err != nil {
		return nil, err
	}
	callToken, err := str(r, "response", "token")
	if err != nil {
		return nil, fmt.Errorf("VK getCallToken: %w", err)
	}
	base, err := str(r, "response", "api_base_url")
	if err != nil {
		return nil, fmt.Errorf("VK getCallToken: %w", err)
	}
	endpoint, err := okEndpoint(base)
	if err != nil {
		return nil, err
	}

	data, _ := json.Marshal(map[string]any{
		"version": 3, "device_id": a.deviceID(), "client_version": okSDKVersion, "client_type": "SDK_JS", "auth_token": callToken,
	})
	r, err = c.okAt(ctx, endpoint, key, "auth.anonymLogin", url.Values{"session_data": {string(data)}})
	if err != nil {
		return nil, err
	}
	sessionKey, err := str(r, "session_key")
	if err != nil {
		return nil, fmt.Errorf("OK anonymLogin: %w", err)
	}
	r, err = c.okAt(ctx, endpoint, key, "vchat.joinConversationByLink", url.Values{
		"joinLink": {hash}, "isVideo": {"false"}, "isAudio": {"false"}, "protocolVersion": {"5"},
		"capabilities": {"2F7F"}, "session_key": {sessionKey},
	})
	if err != nil {
		return nil, err
	}
	return turnCreds(r)
}

// okEndpoint is the OK API address messages.getCallToken named.
func okEndpoint(base string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", fmt.Errorf("VK getCallToken: unexpected OK address %q", base)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	if !strings.HasSuffix(u.Path, "/fb.do") {
		u.Path += "/fb.do"
	}
	u.RawQuery, u.Fragment = "", ""
	return u.String(), nil
}

// webToken returns the account's access token, asking VK for one with the
// login cookies when there is none or it is about to expire.
func (c *Client) webToken(ctx context.Context, a *Account) (*login, error) {
	cookie, err := cleanCookie(a.Cookie)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	if a.token != "" && time.Until(a.expires) > tokenMargin {
		l := &login{cookie: cookie, token: a.token}
		a.mu.Unlock()
		return l, nil
	}
	a.mu.Unlock()
	r, err := c.post(ctx, webTokenURL, url.Values{"version": {"1"}, "app_id": {webAppID}}, &login{cookie: cookie})
	if err != nil {
		return nil, fmt.Errorf("VK web_token: %w", err)
	}
	token := strOf(walk(r, "data", "access_token"))
	if token == "" {
		return nil, &LoginError{Reason: loginReason(r)}
	}
	exp := walk(r, "data", "expires")
	if exp == nil {
		exp = walk(r, "data", "expires_in")
	}
	a.mu.Lock()
	a.token, a.expires = token, tokenExpiry(exp, time.Now())
	if u := strOf(walk(r, "data", "user_id")); u != "" {
		a.user = u
	}
	a.mu.Unlock()
	return &login{cookie: cookie, token: token}, nil
}

// tokenExpiry reads web_token's expiry: a unix time, or seconds from now.
// Unknown: an hour. Never more than a day ahead.
func tokenExpiry(v any, now time.Time) time.Time {
	n := float64(intOf(v))
	if f, ok := v.(float64); ok {
		n = f
	}
	var t time.Time
	switch {
	case n > 1e9:
		t = time.Unix(int64(n), 0)
	case n > 0:
		t = now.Add(time.Duration(n) * time.Second)
	default:
		t = now.Add(time.Hour)
	}
	if t.After(now.Add(24 * time.Hour)) {
		t = now.Add(24 * time.Hour)
	}
	return t
}

// loginReason describes web_token's refusal (it carries no secrets).
func loginReason(r map[string]any) string {
	var parts []string
	for _, k := range []string{"type", "error", "error_info", "error_description"} {
		if s := strOf(r[k]); s != "" {
			parts = append(parts, k+"="+s)
		}
	}
	if len(parts) == 0 {
		return "VK issued no access token"
	}
	s := strings.Join(parts, ", ")
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return "VK issued no access token (" + s + ")"
}

// Check tells whether cookie is a signed-in VK session (the app calls it
// after the user signed in on VK's page) and returns the account's name to
// show: "First Last", or "id…" when VK gives no name.
func Check(ctx context.Context, hc *http.Client, cookie string) (string, error) {
	c := &Client{HTTP: hc}
	a := &Account{Cookie: cookie}
	l, err := c.webToken(ctx, a)
	if err != nil {
		return "", err
	}
	if r, err := c.vkAPI(ctx, webAPIHost, "users.get", url.Values{"v": {webAPIVersion}}, l); err == nil {
		if list, ok := r["response"].([]any); ok && len(list) > 0 {
			if u, ok := list[0].(map[string]any); ok {
				if name := strings.TrimSpace(strOf(u["first_name"]) + " " + strOf(u["last_name"])); name != "" {
					return name, nil
				}
			}
		}
	}
	if a.user != "" {
		return "id" + a.user, nil
	}
	return "VK", nil
}
