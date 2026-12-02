package vkcreds

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// accountVK fakes VK's web site and OK for a signed-in account.
type accountVK struct {
	mu       sync.Mutex
	cookie   string // the session VK takes
	tokens   int    // access tokens issued
	refuse   bool   // the API refuses the access token once (code 5)
	calls    map[string]int
	seen     []string // host and method of each request
	leaked   []string // requests to OK that carried the login
	settings bool     // calls.getSettings names a key
}

func (f *accountVK) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.calls == nil {
			f.calls = map[string]int{}
		}
		method := strings.TrimPrefix(r.URL.Path, "/method/")
		if r.Form.Get("act") == "web_token" || r.URL.Query().Get("act") == "web_token" {
			method = "web_token"
		}
		if strings.HasSuffix(r.URL.Path, "/fb.do") {
			method = r.Form.Get("method")
			if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
				f.leaked = append(f.leaked, method)
			}
		}
		f.calls[method]++
		f.seen = append(f.seen, method)
		var out any
		switch method {
		case "web_token":
			if r.Header.Get("Cookie") != f.cookie || r.Form.Get("app_id") != webAppID {
				out = map[string]any{"type": "error", "error_info": "not logged in"}
				break
			}
			f.tokens++
			out = map[string]any{"type": "okay", "data": map[string]any{
				"access_token": "tok" + string(rune('0'+f.tokens)), "expires": float64(time.Now().Add(time.Hour).Unix()), "user_id": 42.0,
			}}
		case "calls.getSettings", "messages.getCallToken", "users.get":
			if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer tok") {
				t.Errorf("%s without the access token", method)
			}
			if f.refuse && method == "messages.getCallToken" {
				f.refuse = false
				out = map[string]any{"error": map[string]any{"error_code": 5.0, "error_msg": "User authorization failed"}}
				break
			}
			switch method {
			case "calls.getSettings":
				if f.settings {
					out = map[string]any{"response": map[string]any{"settings": map[string]any{"public_key": "PUBKEY"}}}
				} else {
					out = map[string]any{"response": map[string]any{}}
				}
			case "messages.getCallToken":
				out = map[string]any{"response": map[string]any{"token": "calltok", "api_base_url": "https://calls.okcdn.ru/"}}
			case "users.get":
				out = map[string]any{"response": []any{map[string]any{"id": 42.0, "first_name": "Иван", "last_name": "Петров"}}}
			}
		case "auth.anonymLogin":
			var sd map[string]any
			_ = json.Unmarshal([]byte(r.Form.Get("session_data")), &sd)
			if sd["auth_token"] != "calltok" || sd["version"] != 3.0 {
				t.Errorf("anonymLogin session_data %v", sd)
			}
			out = map[string]any{"session_key": "sk"}
		case "vchat.joinConversationByLink":
			if r.Form.Get("session_key") != "sk" || r.Form.Get("joinLink") != "HASH" || r.Form.Get("anonymToken") != "" {
				t.Errorf("join got %v", r.Form)
			}
			out = map[string]any{"turn_server": map[string]any{"username": "1900000000:42", "credential": "p", "urls": []any{
				"turn:1.2.3.4:3478?transport=udp", "turn:5.6.7.8:3478",
			}}}
		default:
			t.Errorf("unexpected request %s %q", r.URL.Host, method)
		}
		_ = json.NewEncoder(w).Encode(out)
	})
}

func TestFetchAccount(t *testing.T) {
	f := &accountVK{cookie: "remixsid=abc; p=def", settings: true}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	c := newClient(srv, nil)
	c.Spacing = time.Millisecond
	c.Account = &Account{Cookie: " remixsid=abc; p=def "}
	cr, err := c.FetchAccount(context.Background(), "HASH")
	if err != nil {
		t.Fatal(err)
	}
	if cr.Username != "1900000000:42" || strings.Join(cr.Servers, ",") != "1.2.3.4:3478,5.6.7.8:3478" || cr.Expires.Unix() != 1900000000 {
		t.Fatalf("creds %+v", cr)
	}
	if len(f.leaked) > 0 {
		t.Fatalf("the login went to OK: %v", f.leaked)
	}
	// The access token and the key are reused: the next join asks VK for a
	// call token only.
	if _, err := c.FetchAccount(context.Background(), "HASH"); err != nil {
		t.Fatal(err)
	}
	if f.calls["web_token"] != 1 || f.calls["calls.getSettings"] != 1 || f.calls["messages.getCallToken"] != 2 {
		t.Fatalf("requests %v", f.calls)
	}
	if c.Account.key() != "PUBKEY" {
		t.Fatalf("OK key %q", c.Account.key())
	}
}

func TestAccountTokenRefused(t *testing.T) {
	f := &accountVK{cookie: "remixsid=abc"}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	c := newClient(srv, nil)
	c.Spacing = time.Millisecond
	c.Account = &Account{Cookie: "remixsid=abc"}
	if _, err := c.FetchAccount(context.Background(), "HASH"); err != nil {
		t.Fatal(err)
	}
	// VK drops the token early: one new token, and the join goes through.
	f.refuse = true
	if _, err := c.FetchAccount(context.Background(), "HASH"); err != nil {
		t.Fatal(err)
	}
	if f.tokens != 2 {
		t.Fatalf("tokens %d", f.tokens)
	}
	if c.Account.key() != okAppKey {
		t.Fatalf("OK key %q, want the default", c.Account.key())
	}
}

func TestAccountLoginExpired(t *testing.T) {
	f := &accountVK{cookie: "remixsid=new"}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	for _, cookie := range []string{"remixsid=old", "", "a=b\r\nX-Evil: 1"} {
		c := newClient(srv, nil)
		c.Spacing = time.Millisecond
		c.Account = &Account{Cookie: cookie}
		_, err := c.FetchAccount(context.Background(), "HASH")
		var le *LoginError
		if !errors.As(err, &le) {
			t.Fatalf("cookie %q: want LoginError, got %v", cookie, err)
		}
	}
	if f.calls["web_token"] != 1 || f.calls["messages.getCallToken"] != 0 {
		t.Fatalf("requests %v", f.calls)
	}
}

func TestCheck(t *testing.T) {
	f := &accountVK{cookie: "remixsid=abc"}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	hc := &http.Client{Transport: redirect{srv.URL}}
	name, err := Check(context.Background(), hc, "remixsid=abc")
	if err != nil || name != "Иван Петров" {
		t.Fatalf("Check: %q, %v", name, err)
	}
	var le *LoginError
	if _, err := Check(context.Background(), hc, "remixsid=other"); !errors.As(err, &le) {
		t.Fatalf("want LoginError, got %v", err)
	}
}

func TestLoginOnlyToVK(t *testing.T) {
	c := &Client{HTTP: &http.Client{Transport: redirect{"http://127.0.0.1:1"}}}
	for _, u := range []string{"https://calls.okcdn.ru/fb.do", "http://api.vk.ru/method/x", "https://evil.example/"} {
		_, err := c.post(context.Background(), u, url.Values{}, &login{cookie: "remixsid=abc"})
		if err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Fatalf("%s: %v", u, err)
		}
	}
}

func TestOKEndpoint(t *testing.T) {
	for in, want := range map[string]string{
		"https://calls.okcdn.ru":        "https://calls.okcdn.ru/fb.do",
		"https://calls.okcdn.ru/":       "https://calls.okcdn.ru/fb.do",
		"https://calls.okcdn.ru/fb.do":  "https://calls.okcdn.ru/fb.do",
		"https://x.okcdn.ru/api/?a=b#c": "https://x.okcdn.ru/api/fb.do",
	} {
		if got, err := okEndpoint(in); err != nil || got != want {
			t.Errorf("%s: %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"http://calls.okcdn.ru", "calls.okcdn.ru", ""} {
		if _, err := okEndpoint(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestTokenExpiry(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for _, c := range []struct {
		v    any
		want time.Duration
	}{
		{float64(1_800_003_600), time.Hour},
		{3600.0, time.Hour},
		{"7200", 2 * time.Hour},
		{nil, time.Hour},
		{float64(1_900_000_000), 24 * time.Hour},
	} {
		if got := tokenExpiry(c.v, now).Sub(now); got != c.want {
			t.Errorf("%v: %s, want %s", c.v, got, c.want)
		}
	}
}
