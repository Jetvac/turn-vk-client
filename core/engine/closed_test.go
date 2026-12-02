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
	"github.com/Jetvac/turn-vk-client/core/vkcreds"
)

// closedVK answers the five steps of joining a call; calls in closed let
// no new guest in (code 960), as VK did from 2026-12-02.
type closedVK struct {
	mu     sync.Mutex
	calls  map[string]int
	closed map[string]bool
	guests int
}

func (f *closedVK) RoundTrip(r *http.Request) (*http.Response, error) {
	_ = r.ParseForm()
	method := strings.TrimPrefix(r.URL.Path, "/method/")
	if r.URL.Host == "calls.okcdn.ru" {
		method = r.PostForm.Get("method")
	}
	_, hash, _ := strings.Cut(r.PostForm.Get("link"), "/call/join/")
	f.mu.Lock()
	f.calls[method]++
	closed := f.closed[hash]
	f.mu.Unlock()
	var out any
	switch method {
	case "auth.getAnonymToken":
		out = map[string]any{"response": map[string]any{"token": "anon", "expired_at": time.Now().Add(24 * time.Hour).Unix()}}
	case "messages.getCallPreview":
		if closed {
			out = map[string]any{"error": map[string]any{"error_code": 960, "error_msg": "Call requires auth: anonymous calls are disabled"}}
			break
		}
		out = map[string]any{"response": map[string]any{"user_id": 5, "secret": "s"}}
	case "messages.getAnonymCallToken":
		f.mu.Lock()
		f.guests++
		out = map[string]any{"response": map[string]any{"token": fmt.Sprintf("call%d", f.guests)}}
		f.mu.Unlock()
	case "auth.anonymLogin":
		out = map[string]any{"session_key": "k"}
	case "vchat.joinConversationByLink":
		out = map[string]any{"turn_server": map[string]any{
			"username": fmt.Sprintf("%d:42", time.Now().Add(8*time.Hour).Unix()), "credential": "pw",
			"urls": []any{"turn:1.2.3.4:19302?transport=udp"},
		}}
	}
	b, _ := json.Marshal(out)
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(b))), Header: http.Header{}}, nil
}

func (f *closedVK) count(m string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[m]
}

func (f *closedVK) close(hash string, v bool) {
	f.mu.Lock()
	f.closed[hash] = v
	f.mu.Unlock()
}

func closedEngine(t *testing.T, f *closedVK, hashes ...string) (*Engine, context.Context) {
	t.Helper()
	e, err := New(Config{Link: link.Link{Host: "127.0.0.1", WGPort: 1, Password: "p", Hashes: hashes}, DeviceID: "d", NoStats: true})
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

// A call closed to new guests: groups use the guests saved earlier, VK is
// asked for a new one only once per closedRecheck, and a call that lets
// guests in again is noticed.
func TestClosedCallUsesSavedGuests(t *testing.T) {
	f := &closedVK{calls: map[string]int{}, closed: map[string]bool{}}
	e, ctx := closedEngine(t, f, "h")
	hs := e.hashes[0]
	// An earlier run saved guest 3 only.
	if _, err := e.vk.FetchAs(ctx, "h", 2); err != nil {
		t.Fatal(err)
	}
	f.close("h", true)

	get := func(g int) {
		t.Helper()
		if c, err := hs.get(ctx, e, g); err != nil || c == nil {
			t.Fatalf("group %d: %v", g+1, err)
		}
		if x := hs.slot(g).guest.Load(); x != 2 {
			t.Fatalf("group %d is on guest %d, want 3", g+1, x+1)
		}
	}
	// Group 1 (guest 1, never saved): VK refuses a new guest, the group
	// moves to guest 3.
	get(0)
	if hs.closed == nil || f.count("messages.getCallPreview") != 2 {
		t.Fatalf("closed %v, getCallPreview %d", hs.closed, f.count("messages.getCallPreview"))
	}
	// Groups 3 and 5 follow without asking VK for a new guest.
	get(2)
	get(4)
	if n := f.count("messages.getCallPreview"); n != 2 {
		t.Fatalf("new guests tried while closed: getCallPreview %d", n)
	}

	// After closedRecheck one group tries a new guest once.
	hs.mu.Lock()
	hs.closedAt = time.Now().Add(-closedRecheck - time.Second)
	hs.mu.Unlock()
	get(6)
	get(7)
	if n := f.count("messages.getCallPreview"); n != 3 {
		t.Fatalf("recheck: getCallPreview %d, want 3", n)
	}

	// VK lets guests in again: a new guest joins and the call is open.
	f.close("h", false)
	hs.mu.Lock()
	hs.closedAt = time.Now().Add(-closedRecheck - time.Second)
	hs.mu.Unlock()
	if _, err := hs.get(ctx, e, 8); err != nil {
		t.Fatal(err)
	}
	if hs.closed != nil || hs.slot(8).guest.Load() != 4 {
		t.Fatalf("reopened: closed %v, guest %d", hs.closed, hs.slot(8).guest.Load()+1)
	}
}

// With no saved guest, a closed call is skipped for another; with none
// left the engine stops, unless credentials it holds still work.
func TestClosedCallWithoutGuests(t *testing.T) {
	f := &closedVK{calls: map[string]int{}, closed: map[string]bool{"a": true}}
	e, ctx := closedEngine(t, f, "a", "b")
	hs, _, c, err := e.creds(ctx, 0)
	if err != nil || c == nil || hs.hash != "b" {
		t.Fatalf("creds: %v %v", hs, err)
	}

	e, ctx = closedEngine(t, f, "a")
	_, _, _, err = e.creds(ctx, 0)
	if !isClosed(err) || !strings.Contains(err.Error(), "closed to guests") {
		t.Fatalf("closed call: %v", err)
	}
	if !e.closedStop(err) {
		t.Fatal("no stop with nothing left")
	}
	// No new VK request until closedRecheck.
	n := f.count("messages.getCallPreview")
	if _, _, _, err := e.creds(ctx, 0); !isClosed(err) || f.count("messages.getCallPreview") != n {
		t.Fatalf("asked VK again at once: %v", err)
	}
	e.hashes[0].slot(1).cur.Store(&vkcreds.Creds{Username: "u", Servers: []string{"1.2.3.4:3478"}, Fetched: time.Now(), Expires: time.Now().Add(7 * time.Hour)})
	if e.closedStop(err) {
		t.Fatal("stopped while credentials still work")
	}
}
