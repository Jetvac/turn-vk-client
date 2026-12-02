//go:build windows

package main

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	webview2 "github.com/jchv/go-webview2"
	"github.com/jchv/go-webview2/pkg/edge"
	"golang.org/x/sys/windows"

	"github.com/Jetvac/turn-vk-client/core/netx"
	"github.com/Jetvac/turn-vk-client/core/vkcreds"
)

// Signing in to VK. Since 2 December 2026 VK lets no anonymous guest into
// calls; a signed-in account still joins them (vkcreds/account.go).
//
// vkLogin shows VK's own site in a WebView2 window of its own (its own
// profile folder). The user signs in there: the password stays on VK's
// page. Every two seconds the app reads the cookies the page has for
// login.vk.ru and, when they changed, asks VK whether they are a signed-in
// session (vkcreds.Check). Once they are, the window's cookies are deleted,
// the window closes, and the app keeps the cookies sealed for this Windows
// user (DPAPI, sealLogin) in its settings.

const vkLoginStart = "https://vk.ru/"

var errLoginClosed = errors.New("the VK login window was closed")

// vkLogin runs the login window until the user signs in, closes it, or ctx
// ends. It returns the Cookie header for login.vk.ru and the account's name.
func vkLogin(ctx context.Context, logf func(string, ...any)) (cookie, name string, err error) {
	type opened struct {
		w  webview2.WebView
		cm *comObject
	}
	closed := make(chan error, 1)
	ready := make(chan opened, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		dataPath := ""
		if dir, err := os.UserCacheDir(); err == nil {
			dataPath = filepath.Join(dir, "TurnVK", "vk-login")
		}
		w := webview2.NewWithOptions(webview2.WebViewOptions{
			DataPath:      dataPath,
			AutoFocus:     true,
			WindowOptions: webview2.WindowOptions{Title: "Вход в VK — TurnVK", Width: 560, Height: 780, Center: true, IconId: 1},
		})
		if w == nil {
			closed <- errors.New("WebView2 is not available")
			ready <- opened{}
			return
		}
		defer w.Destroy()
		cm, err := cookieManager(w)
		if err != nil {
			closed <- err
			ready <- opened{}
			return
		}
		defer cm.release()
		// An earlier login left in the profile would sign in as that account.
		cm.call(cmDeleteAll)
		w.Navigate(vkLoginStart)
		ready <- opened{w, cm}
		w.Run()
		closed <- errLoginClosed
	}()
	o := <-ready
	if o.w == nil {
		return "", "", <-closed
	}
	logf("VK: sign in in the window that opened")
	hc := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		DialContext: (&netx.Net{DNS: netx.DefaultDNS}).Dialer().DialContext, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 10 * time.Second,
	}}
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	tried := ""
	for {
		select {
		case err := <-closed:
			return "", "", err
		case <-ctx.Done():
			o.w.Dispatch(o.w.Terminate)
			return "", "", ctx.Err()
		case <-tick.C:
		}
		got := make(chan string, 1)
		o.w.Dispatch(func() { getCookies(o.cm, "https://login.vk.ru/", func(c string) { got <- c }) })
		var c string
		select {
		case c = <-got:
		case err := <-closed:
			return "", "", err
		case <-time.After(5 * time.Second):
			continue
		}
		if c == "" || c == tried {
			continue
		}
		tried = c
		n, err := vkcreds.Check(ctx, hc, c)
		var le *vkcreds.LoginError
		switch {
		case err == nil:
			o.w.Dispatch(func() {
				o.cm.call(cmDeleteAll)
				o.w.Terminate()
			})
			return c, n, nil
		case !errors.As(err, &le):
			tried = "" // no network: asked again on the next tick
		}
	}
}

// sealLogin seals s for this Windows user (DPAPI): only this user on this
// computer can open it.
func sealLogin(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	b := []byte(s)
	in := windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
	ent := loginEntropy()
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, &ent, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return "", err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return base64.StdEncoding.EncodeToString(unsafe.Slice(out.Data, out.Size)), nil
}

// openLogin opens what sealLogin sealed.
func openLogin(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) == 0 {
		return "", errors.New("the saved VK login is damaged")
	}
	in := windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
	ent := loginEntropy()
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, &ent, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return "", err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return string(unsafe.Slice(out.Data, out.Size)), nil
}

var loginEntropyBytes = []byte("TurnVK VK login")

func loginEntropy() windows.DataBlob {
	return windows.DataBlob{Size: uint32(len(loginEntropyBytes)), Data: &loginEntropyBytes[0]}
}

// ---- WebView2's cookie manager (COM)
//
// go-webview2 does not expose it, so the few calls needed are made here
// through the interfaces' method tables, in the order of WebView2.idl.

// comObject is a COM interface pointer: its first word is the method table.
type comObject struct{ vtbl *[96]uintptr }

const (
	comRelease = 2
	// ICoreWebView2_2::get_CookieManager: IUnknown (3), ICoreWebView2 (58),
	// then add/remove_WebResourceResponseReceived,
	// NavigateWithWebResourceRequest, add/remove_DOMContentLoaded.
	wvCookieManager = 66
	// ICoreWebView2CookieManager: CreateCookie, CopyCookie, GetCookies,
	// AddOrUpdateCookie, DeleteCookie, DeleteCookies,
	// DeleteCookiesWithDomainAndPath, DeleteAllCookies.
	cmGetCookies = 5
	cmDeleteAll  = 10
	// ICoreWebView2CookieList: get_Count, GetValueAtIndex.
	clCount = 3
	clItem  = 4
	// ICoreWebView2Cookie: get_Name, get_Value.
	ckName  = 3
	ckValue = 4
)

func (o *comObject) call(method int, args ...uintptr) uintptr {
	r, _, _ := syscall.SyscallN(o.vtbl[method], append([]uintptr{uintptr(unsafe.Pointer(o))}, args...)...)
	return r
}

func (o *comObject) release() { o.call(comRelease) }

// str calls a property getter returning a string the caller frees.
func (o *comObject) str(method int) string {
	var p *uint16
	if o.call(method, uintptr(unsafe.Pointer(&p))) != 0 || p == nil {
		return ""
	}
	defer windows.CoTaskMemFree(unsafe.Pointer(p))
	return windows.UTF16PtrToString(p)
}

// cookieManager returns the window's cookie manager. Called on the
// window's thread.
func cookieManager(w webview2.WebView) (*comObject, error) {
	c := chromiumOf(w)
	if c == nil {
		return nil, errors.New("WebView2: no browser in the window")
	}
	wv := c.GetICoreWebView2_3()
	if wv == nil {
		return nil, errors.New("WebView2 is too old: update Microsoft Edge WebView2 Runtime")
	}
	o := (*comObject)(unsafe.Pointer(wv))
	defer o.release()
	var cm *comObject
	if hr := o.call(wvCookieManager, uintptr(unsafe.Pointer(&cm))); hr != 0 || cm == nil {
		return nil, errors.New("WebView2: no cookie manager")
	}
	return cm, nil
}

// chromiumOf finds go-webview2's browser inside its window, which the
// module keeps private (its version is pinned in go.mod).
func chromiumOf(w webview2.WebView) *edge.Chromium {
	v := reflect.ValueOf(w)
	if v.Kind() != reflect.Pointer || v.Elem().Kind() != reflect.Struct {
		return nil
	}
	f := v.Elem().FieldByName("browser")
	if !f.IsValid() || !f.CanAddr() {
		return nil
	}
	f = reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem()
	c, _ := f.Interface().(*edge.Chromium)
	return c
}

// cookiesHandler is the ICoreWebView2GetCookiesCompletedHandler of one
// GetCookies call. It counts its references as COM does; pending keeps it
// alive (and where the GC never moves it) until the last is released.
type cookiesHandler struct {
	vtbl *[4]uintptr
	refs atomic.Int32
	done func(hr uintptr, list *comObject)
}

var cookiesHandlerVtbl = [4]uintptr{
	windows.NewCallback(func(this *cookiesHandler, iid, out uintptr) uintptr { return 0x80004002 }), // E_NOINTERFACE
	windows.NewCallback(func(this *cookiesHandler) uintptr { return uintptr(this.refs.Add(1)) }),
	windows.NewCallback(func(this *cookiesHandler) uintptr { return uintptr(this.unref()) }),
	windows.NewCallback(func(this *cookiesHandler, hr uintptr, list *comObject) uintptr {
		this.done(hr, list)
		return 0
	}),
}

func (h *cookiesHandler) unref() int32 {
	n := h.refs.Add(-1)
	if n <= 0 {
		pending.forget(h)
	}
	return n
}

var pending = handlerSet{m: map[*cookiesHandler]bool{}}

type handlerSet struct {
	mu sync.Mutex
	m  map[*cookiesHandler]bool
}

func (s *handlerSet) keep(h *cookiesHandler) {
	s.mu.Lock()
	s.m[h] = true
	s.mu.Unlock()
}

func (s *handlerSet) forget(h *cookiesHandler) {
	s.mu.Lock()
	delete(s.m, h)
	s.mu.Unlock()
}

// getCookies reads the cookies a browser sends to uri, as a Cookie header,
// and passes it to done (on the window's thread; "" on failure).
func getCookies(cm *comObject, uri string, done func(string)) {
	h := &cookiesHandler{vtbl: &cookiesHandlerVtbl}
	h.done = func(hr uintptr, list *comObject) {
		if hr != 0 || list == nil {
			done("")
			return
		}
		var n uint32
		list.call(clCount, uintptr(unsafe.Pointer(&n)))
		var parts []string
		for i := uint32(0); i < n; i++ {
			var ck *comObject
			if list.call(clItem, uintptr(i), uintptr(unsafe.Pointer(&ck))) != 0 || ck == nil {
				continue
			}
			if name := ck.str(ckName); name != "" {
				parts = append(parts, name+"="+ck.str(ckValue))
			}
			ck.release()
		}
		done(strings.Join(parts, "; "))
	}
	u, err := windows.UTF16PtrFromString(uri)
	if err != nil {
		done("")
		return
	}
	h.refs.Store(1) // this call's own reference
	pending.keep(h)
	hr := cm.call(cmGetCookies, uintptr(unsafe.Pointer(u)), uintptr(unsafe.Pointer(h)))
	h.unref() // WebView2 holds its own while the call runs
	if hr != 0 {
		done("")
	}
}
