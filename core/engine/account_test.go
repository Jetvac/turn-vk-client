package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Jetvac/turn-vk-client/core/link"
	"github.com/Jetvac/turn-vk-client/core/session"
)

// accountVK answers the signed-in steps of joining a call; a login other
// than good is refused.
type accountVK struct {
	mu    sync.Mutex
	good  string
	calls map[string]int
}

func (f *accountVK) RoundTrip(r *http.Request) (*http.Response, error) {
	_ = r.ParseForm()
	method := strings.TrimPrefix(r.URL.Path, "/method/")
	switch {
	case r.URL.Host == "login.vk.ru":
		method = "web_token"
	case r.URL.Host == "calls.okcdn.ru":
		method = r.PostForm.Get("method")
	}
	f.mu.Lock()
	f.calls[method]++
	good := f.good
	f.mu.Unlock()
	var out any
	switch method {
	case "web_token":
		if r.Header.Get("Cookie") != good {
			out = map[string]any{"type": "error"}
			break
		}
		out = map[string]any{"type": "okay", "data": map[string]any{"access_token": "t", "expires": time.Now().Add(time.Hour).Unix()}}
	case "calls.getSettings":
		out = map[string]any{"response": map[string]any{}}
	case "messages.getCallToken":
		out = map[string]any{"response": map[string]any{"token": "c", "api_base_url": "https://calls.okcdn.ru"}}
	case "auth.anonymLogin":
		out = map[string]any{"session_key": "k"}
	case "vchat.joinConversationByLink":
		out = map[string]any{"turn_server": map[string]any{
			"username": fmt.Sprintf("%d:42", time.Now().Add(8*time.Hour).Unix()), "credential": "pw",
			"urls": []any{"turn:1.2.3.4:19302?transport=udp", "turn:5.6.7.8:19302?transport=udp"},
		}}
	default:
		out = map[string]any{"error": map[string]any{"error_code": 3, "error_msg": "unexpected " + method}}
	}
	b, _ := json.Marshal(out)
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(b))), Header: http.Header{}}, nil
}

func (f *accountVK) count(m string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[m]
}

func accountEngine(t *testing.T, f *accountVK, cookie string, hashes ...string) (*Engine, context.Context) {
	t.Helper()
	e, err := New(Config{Link: link.Link{Host: "127.0.0.1", WGPort: 1, Password: "p", Hashes: hashes}, DeviceID: "d", NoStats: true, Sessions: 32, VKLogin: cookie})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	e.ctx = ctx
	e.vk.HTTP = &http.Client{Transport: f}
	e.vk.Spacing = time.Nanosecond
	return e, ctx
}

// Every route of a signed-in account uses one set of credentials per
// call, fetched once; the routes are as many as the relays take.
func TestAccountCreds(t *testing.T) {
	f := &accountVK{good: "remixsid=1", calls: map[string]int{}}
	e, ctx := accountEngine(t, f, "remixsid=1", "h")
	if !e.account {
		t.Fatal("not in account mode")
	}
	var first any
	for i := range 32 {
		_, g, c, err := e.creds(ctx, i)
		if err != nil {
			t.Fatalf("route %d: %v", i, err)
		}
		if g != 0 || (first != nil && first != any(c)) {
			t.Fatalf("route %d: group %d, own credentials", i, g)
		}
		first = c
		e.acct.note(c.Servers)
	}
	if n := f.count("vchat.joinConversationByLink"); n != 1 {
		t.Fatalf("joined %d times", n)
	}
	if n := f.count("messages.getAnonymCallToken") + f.count("auth.getAnonymToken"); n != 0 {
		t.Fatalf("guest requests: %d", n)
	}
	if got := e.limit(); got != 2*acctPerRelay {
		t.Fatalf("limit %d, want %d", got, 2*acctPerRelay)
	}
	if k := e.hashes[0].credsKey(0, e.hashes[0].slot(0)); !strings.Contains(k, "@") {
		t.Fatalf("saved under %q", k)
	}
}

// A login VK refuses ends the run once no route is up, and VK is not
// asked again for loginWait.
func TestAccountLoginRefused(t *testing.T) {
	f := &accountVK{good: "remixsid=new", calls: map[string]int{}}
	e, ctx := accountEngine(t, f, "remixsid=old", "h")
	for range 3 {
		_, _, _, err := e.creds(ctx, 0)
		if !isLogin(err) || !e.loginStop(err) {
			t.Fatalf("want a login error that stops the run, got %v", err)
		}
	}
	if n := f.count("web_token"); n != 1 {
		t.Fatalf("web_token asked %d times", n)
	}
	e.b.add(&session.Session{Server: "1.2.3.4:19302"})
	if _, _, _, err := e.creds(ctx, 0); e.loginStop(err) {
		t.Fatal("stops with a route up")
	}
}

func TestAcctRelaysTake(t *testing.T) {
	var a acctRelays
	now := time.Now()
	servers := []string{"A", "B"}
	a.note(servers)
	if c := a.capacity(); c != 2*acctPerRelay {
		t.Fatalf("capacity %d", c)
	}
	var list []*session.Session
	var dones []func()
	// The wanted relay while it has room, then the other.
	for i := range 2 * acctPerRelay {
		sv, done := a.take(servers, "A", list, now)
		want := "A"
		if i >= acctPerRelay {
			want = "B"
		}
		if sv != want {
			t.Fatalf("route %d on %q, want %s", i, sv, want)
		}
		dones = append(dones, done)
	}
	if sv, _ := a.take(servers, "A", list, now); sv != "" {
		t.Fatalf("a route past the capacity on %s", sv)
	}
	// Dials done: the routes count from the list now.
	for _, d := range dones {
		d()
		d() // twice is harmless
	}
	for range acctPerRelay - 1 {
		list = append(list, &session.Session{Server: "A"}, &session.Session{Server: "B"})
	}
	if sv, _ := a.take(servers, "A", list, now); sv != "A" {
		t.Fatalf("got %q, want A", sv)
	}
	// A refused relay rests for acctRest.
	a.refused("B", now)
	if a.room(servers, "A", list, now) || !a.room(servers, "", list, now.Add(acctRest)) {
		t.Fatal("room around the refusal")
	}
	if a.spare("A", list, now) {
		t.Fatal("spare room on a refused relay")
	}
}
