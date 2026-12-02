package engine

import (
	"errors"
	"sync"
	"time"

	"github.com/Jetvac/turn-vk-client/core/session"
	"github.com/Jetvac/turn-vk-client/core/vkcreds"
)

// Account mode: the engine joins VK calls as a VK account signed in on the
// device (Config.VKLogin, vkcreds.Account) instead of as anonymous guests,
// whom VK stopped letting in on 2026-12-02.
//
// Every route then holds an allocation of the same account, and VK counts
// them per account and TURN relay (about ten; error 486 beyond). So:
//   - a call needs one set of credentials, not one per group of routes, and
//     VK is asked for it once an hour;
//   - a relay carries at most acctPerRelay routes, the rest of VK's quota
//     covering allocations of closed routes VK has not freed yet;
//   - there are as many routes as the relays VK named allow (acctPerRelay
//     each; a call names two): a link with more calls brings more relays.
const (
	acctPerRelay = 8
	// acctRest: a relay that refused the account an allocation takes no
	// new route of it for this long.
	acctRest = 2 * time.Minute
	// loginWait: after VK refused the login, it is not asked again for
	// this long (a new login restarts the connection anyway).
	loginWait = 5 * time.Minute
)

type acctRelays struct {
	mu      sync.Mutex
	known   map[string]bool      // relays VK named for the account's calls
	pending map[string]int       // routes being opened on each
	full    map[string]time.Time // relays that refused an allocation (486), until
}

// note records the relays VK named for a call.
func (a *acctRelays) note(servers []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.known == nil {
		a.known = map[string]bool{}
	}
	for _, s := range servers {
		a.known[s] = true
	}
}

// capacity is how many routes the account may keep: acctPerRelay on each
// relay VK named (0 until it named one).
func (a *acctRelays) capacity() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return acctPerRelay * len(a.known)
}

// countsLocked: the routes on each relay, open or being opened.
func (a *acctRelays) countsLocked(list []*session.Session) map[string]int {
	n := map[string]int{}
	for _, s := range list {
		n[s.Server]++
	}
	for sv, k := range a.pending {
		n[sv] += k
	}
	return n
}

func (a *acctRelays) roomLocked(sv string, n map[string]int, now time.Time) bool {
	return sv != "" && n[sv] < acctPerRelay && !now.Before(a.full[sv])
}

// take picks the relay of a new route among servers: want when it has
// room, else the one with the fewest routes that has; "" when none has.
// The route counts on the relay until done is called (then it is in the
// list, or failed).
func (a *acctRelays) take(servers []string, want string, list []*session.Session, now time.Time) (string, func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := a.countsLocked(list)
	pick := ""
	if a.roomLocked(want, n, now) {
		pick = want
	} else {
		for _, sv := range servers {
			if a.roomLocked(sv, n, now) && (pick == "" || n[sv] < n[pick]) {
				pick = sv
			}
		}
	}
	if pick == "" {
		return "", func() {}
	}
	if a.pending == nil {
		a.pending = map[string]int{}
	}
	a.pending[pick]++
	var once sync.Once
	return pick, func() {
		once.Do(func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			if a.pending[pick]--; a.pending[pick] <= 0 {
				delete(a.pending, pick)
			}
		})
	}
}

// refused: server answered an allocation of the account with error 486.
func (a *acctRelays) refused(server string, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.full == nil {
		a.full = map[string]time.Time{}
	}
	a.full[server] = now.Add(acctRest)
}

// room tells whether one of servers other than except has room for a
// route ("" excepts none).
func (a *acctRelays) room(servers []string, except string, list []*session.Session, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := a.countsLocked(list)
	for _, sv := range servers {
		if sv != except && a.roomLocked(sv, n, now) {
			return true
		}
	}
	return false
}

// spare tells whether a relay VK named, other than except, has room: a
// route may move off except.
func (a *acctRelays) spare(except string, list []*session.Session, now time.Time) bool {
	a.mu.Lock()
	servers := make([]string, 0, len(a.known))
	for sv := range a.known {
		servers = append(servers, sv)
	}
	a.mu.Unlock()
	return a.room(servers, except, list, now)
}

// acctCap: the routes a signed-in account's relays take (0: no account,
// or VK named no relay yet).
func (e *Engine) acctCap() int32 {
	if !e.account {
		return 0
	}
	return int32(e.acct.capacity())
}

// isLogin reports VK refusing the account's login.
func isLogin(err error) bool {
	var le *vkcreds.LoginError
	return errors.As(err, &le)
}

// loginStop: VK refuses the account's login and no route is up: the run
// ends, and the app asks the user to sign in again.
func (e *Engine) loginStop(err error) bool {
	return isLogin(err) && len(e.b.list()) == 0
}
