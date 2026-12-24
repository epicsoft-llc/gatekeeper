package server

import (
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

const day = 24 * time.Hour

var withRefresh = []string{`"groups_claim": "gatekeeper:roles"`, `"groups_claim": "gatekeeper:roles", "refresh": {}`}

func (h *harness) signedIn(host string) *browser {
	h.t.Helper()
	b := h.browser(host)
	code, state := h.idp.authorize(h.t, startAt(h.t, b, "/"), verifiedAdmin)
	if got := b.callback(code, state).location(h.t).String(); got != "/" {
		h.t.Fatalf("after the callback: %s", got)
	}
	return b
}

func (b *browser) auth() *response { return b.request(http.MethodGet, prefix+"/auth", nil, "/") }

func (idp *fakeIDP) renewals() int {
	idp.mu.Lock()
	defer idp.mu.Unlock()
	return idp.asked
}

func (idp *fakeIDP) respond(answer func(w http.ResponseWriter, claims map[string]any) bool) {
	idp.mu.Lock()
	defer idp.mu.Unlock()
	idp.answer = answer
}

func TestSessionInUseNeverEnds(t *testing.T) {
	h := newHarness(t, withRefresh...)
	b := h.signedIn("admin.example.com")
	if r := b.auth(); r.StatusCode != http.StatusAccepted || len(r.Cookies()) != 0 || h.idp.renewals() != 0 {
		t.Fatalf("a fresh session: %d, %d cookies, %d renewals", r.StatusCode, len(r.Cookies()), h.idp.renewals())
	}
	for i := 1; i <= 10; i++ {
		h.clock = h.clock.Add(10 * day)
		r := b.auth()
		if r.StatusCode != http.StatusAccepted || h.idp.renewals() != i {
			t.Fatalf("after %d days: %d, %d renewals; %s", 10*i, r.StatusCode, h.idp.renewals(), h.log())
		}
		if cookies := r.Cookies(); len(cookies) != 1 || cookies[0].Name != sessionCookie || cookies[0].MaxAge != int(14*day/time.Second) {
			t.Fatalf("cookies %v", cookies)
		}
	}
	h.clock = h.clock.Add(14 * day)
	if r := b.auth(); r.StatusCode != http.StatusUnauthorized || h.idp.renewals() != 10 {
		t.Errorf("fourteen days without a visit: %d, %d renewals", r.StatusCode, h.idp.renewals())
	}
}

func TestSessionWithoutRefreshKeepsItsLifetime(t *testing.T) {
	h := newHarness(t)
	b := h.signedIn("admin.example.com")
	h.clock = h.clock.Add(23 * time.Hour)
	if r := b.auth(); r.StatusCode != http.StatusAccepted || len(r.Cookies()) != 0 {
		t.Errorf("after 23 hours: %d, cookies %v", r.StatusCode, r.Cookies())
	}
	h.clock = h.clock.Add(time.Hour)
	if r := b.auth(); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("after 24 hours: %d", r.StatusCode)
	}

	h = newHarness(t, withRefresh...)
	h.idp.grants = map[string]grant{}
	b = h.browser("admin.example.com")
	location := startAt(t, b, "/")
	q := location.Query()
	q.Set("scope", "openid email")
	location.RawQuery = q.Encode()
	code, state := h.idp.authorize(t, location, verifiedAdmin)
	b.callback(code, state)
	if !strings.Contains(h.log(), "sent no refresh token") {
		t.Errorf("log: %s", h.log())
	}
	h.clock = h.clock.Add(day)
	if r := b.auth(); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("without a refresh token the session outlived its lifetime: %d", r.StatusCode)
	}

	mail := h.browser("report.example.com")
	mail.signInByEmail("reader@example.org", "/")
	h.clock = h.clock.Add(day)
	if r := mail.auth(); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("a code by email lasts longer than session: %d", r.StatusCode)
	}
}

func TestRequestsAtOnceRenewOnce(t *testing.T) {
	h := newHarness(t, withRefresh...)
	b := h.signedIn("admin.example.com")
	h.clock = h.clock.Add(2 * time.Hour)
	stale := withPath(b.jar.Cookies(&url.URL{Scheme: "https", Host: b.host, Path: "/"}))
	ask := func() *response {
		tab := h.browser(b.host)
		tab.jar.SetCookies(&url.URL{Scheme: "https", Host: b.host, Path: "/"}, stale)
		return tab.auth()
	}
	var wait sync.WaitGroup
	codes := make([]int, 30)
	for i := range codes {
		wait.Go(func() { codes[i] = ask().StatusCode })
	}
	wait.Wait()
	for _, code := range codes {
		if code != http.StatusAccepted {
			t.Fatalf("answers %v", codes)
		}
	}
	if h.idp.renewals() != 1 {
		t.Errorf("%d renewals", h.idp.renewals())
	}

	h.clock = h.clock.Add(renewGrace - time.Minute)
	if r := ask(); r.StatusCode != http.StatusAccepted || len(r.Cookies()) != 1 || h.idp.renewals() != 1 {
		t.Errorf("a late request with the replaced cookie: %d, %d renewals", r.StatusCode, h.idp.renewals())
	}
	h.clock = h.clock.Add(2 * time.Minute)
	if r := ask(); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("a copied cookie outlived the grace: %d", r.StatusCode)
	}
}

func withPath(cookies []*http.Cookie) []*http.Cookie {
	for _, c := range cookies {
		c.Path, c.Secure = "/", true
	}
	return cookies
}

func TestRenewalTakesTheGroupsOfToday(t *testing.T) {
	h := newHarness(t, withRefresh...)
	b := h.signedIn("admin.example.com")
	h.clock = h.clock.Add(2 * time.Hour)
	h.idp.respond(func(_ http.ResponseWriter, claims map[string]any) bool {
		claims["gatekeeper:roles"] = []string{"report.example.com"}
		return false
	})
	if r := b.auth(); r.StatusCode != http.StatusForbidden {
		t.Errorf("a role withdrawn at the provider still opens the host: %d", r.StatusCode)
	}
}

func TestRefusalEndsTheSession(t *testing.T) {
	cases := map[string]func(w http.ResponseWriter, claims map[string]any) bool{
		"dead token": func(w http.ResponseWriter, _ map[string]any) bool {
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"error":"invalid_request","error_description":"Errors.OIDCSession.RefreshTokenInvalid"}`))
			return true
		},
		"invalid grant": func(w http.ResponseWriter, _ map[string]any) bool {
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"error":"invalid_grant"}`))
			return true
		},
		"other subject":      func(_ http.ResponseWriter, c map[string]any) bool { c["sub"] = "user-2"; return false },
		"other audience":     func(_ http.ResponseWriter, c map[string]any) bool { c["aud"] = "someone-else"; return false },
		"unverified address": func(_ http.ResponseWriter, c map[string]any) bool { c["email_verified"] = false; return false },
	}
	for name, answer := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, withRefresh...)
			b := h.signedIn("admin.example.com")
			h.clock = h.clock.Add(2 * time.Hour)
			h.idp.respond(answer)
			r := b.auth()
			if r.StatusCode != http.StatusUnauthorized || len(r.Cookies()) != 1 || r.Cookies()[0].MaxAge != -1 {
				t.Errorf("%d, cookies %v", r.StatusCode, r.Cookies())
			}
			if !strings.Contains(h.log(), "session ended by the provider") {
				t.Errorf("log: %s", h.log())
			}
		})
	}
}

func TestProviderTroubleDoesNotEndTheSession(t *testing.T) {
	cases := map[string]func(w http.ResponseWriter, claims map[string]any) bool{
		"down": func(w http.ResponseWriter, _ map[string]any) bool {
			w.WriteHeader(http.StatusBadGateway)
			return true
		},
		"client secret": func(w http.ResponseWriter, _ map[string]any) bool {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"invalid_client"}`))
			return true
		},
		"grant type not allowed": func(w http.ResponseWriter, _ map[string]any) bool {
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"error":"unauthorized_client"}`))
			return true
		},
	}
	for name, answer := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, withRefresh...)
			b := h.signedIn("admin.example.com")
			h.clock = h.clock.Add(2 * time.Hour)
			h.idp.respond(answer)
			for range 5 {
				if r := b.auth(); r.StatusCode != http.StatusAccepted || len(r.Cookies()) != 0 {
					t.Fatalf("%d, cookies %v; %s", r.StatusCode, r.Cookies(), h.log())
				}
			}
			asked := h.idp.renewals()
			if asked > 2 {
				t.Errorf("asked %d times within a minute", asked)
			}
			h.idp.respond(nil)
			h.clock = h.clock.Add(renewRetry)
			if r := b.auth(); r.StatusCode != http.StatusAccepted || len(r.Cookies()) != 1 || h.idp.renewals() != asked+1 {
				t.Errorf("after the trouble: %d, cookies %v", r.StatusCode, r.Cookies())
			}
			h.idp.respond(answer)
			h.clock = h.clock.Add(14 * day)
			if r := b.auth(); r.StatusCode != http.StatusUnauthorized {
				t.Errorf("the session outlived its lifetime: %d", r.StatusCode)
			}
		})
	}
}

func TestRenewalWithoutNewTokens(t *testing.T) {
	h := newHarness(t, withRefresh...)
	h.idp.keepToken = true
	h.idp.respond(func(_ http.ResponseWriter, claims map[string]any) bool { claims["no_id_token"] = true; return false })
	b := h.signedIn("admin.example.com")
	h.idp.userinfo = map[string]any{"sub": "user-1", "email": "admin@example.com", "email_verified": true, "gatekeeper:roles": []string{"all"}}
	for i := 1; i <= 3; i++ {
		h.clock = h.clock.Add(2 * time.Hour)
		if r := b.auth(); r.StatusCode != http.StatusAccepted || h.idp.renewals() != i {
			t.Fatalf("round %d: %d, %d renewals; %s", i, r.StatusCode, h.idp.renewals(), h.log())
		}
	}
	h.idp.mu.Lock()
	h.idp.userinfo = map[string]any{"sub": "user-2", "email": "admin@example.com", "email_verified": true, "gatekeeper:roles": []string{"all"}}
	h.idp.mu.Unlock()
	h.clock = h.clock.Add(2 * time.Hour)
	if r := b.auth(); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("userinfo of another subject: %d", r.StatusCode)
	}
}

func TestHostSessionComesFirst(t *testing.T) {
	h := newHarness(t, append([]string{`"login": ["zitadel"], "allow": ["all"]`, `"login": ["zitadel"], "allow": ["all"], "session": "8h"`}, withRefresh...)...)
	b := h.signedIn("admin.example.com")
	for range 3 {
		h.clock = h.clock.Add(7 * time.Hour)
		if r := b.auth(); r.StatusCode != http.StatusAccepted || r.Cookies()[0].MaxAge != 8*3600 {
			t.Fatalf("%d, cookies %v", r.StatusCode, r.Cookies())
		}
	}
	h.clock = h.clock.Add(8 * time.Hour)
	if r := b.auth(); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("eight hours without a visit: %d", r.StatusCode)
	}
}

func TestSignOutRevokesTheRefreshToken(t *testing.T) {
	h := newHarness(t, withRefresh...)
	b := h.signedIn("admin.example.com")
	h.clock = h.clock.Add(2 * time.Hour)
	b.auth()
	copied := b.jar.Cookies(&url.URL{Scheme: "https", Host: b.host, Path: "/"})
	b.signOut()
	if len(h.idp.revoked) != 1 || len(h.idp.refreshes) != 0 || len(h.idp.logoutHints()) != 1 {
		t.Fatalf("revoked %v, left %v", h.idp.revoked, h.idp.refreshes)
	}
	thief := h.browser(b.host)
	thief.jar.SetCookies(&url.URL{Scheme: "https", Host: b.host, Path: "/"}, withPath(copied))
	h.clock = h.clock.Add(2 * time.Hour)
	if r := thief.auth(); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("a copied cookie was renewed after signing out: %d", r.StatusCode)
	}
	for _, token := range h.idp.revoked {
		if strings.Contains(h.log(), token) {
			t.Error("the refresh token is in the log")
		}
	}
}

func TestOfflineAccessIsAskedTheWayTheProviderKnows(t *testing.T) {
	ask := func(offline bool, replace ...string) url.Values {
		h := newHarness(t, replace...)
		h.idp.offline = offline
		return startAt(t, h.browser("admin.example.com"), "/").Query()
	}
	if q := ask(true, withRefresh...); q.Get("scope") != "openid email profile offline_access" || q.Has("access_type") {
		t.Errorf("with the scope: %v", q)
	}
	if q := ask(false, withRefresh...); q.Get("scope") != "openid email profile" || q.Get("access_type") != "offline" {
		t.Errorf("without the scope: %v", q)
	}
	if q := ask(true); q.Get("scope") != "openid email profile" || q.Has("access_type") {
		t.Errorf("without refresh: %v", q)
	}
}

func TestForwardAuthRenews(t *testing.T) {
	h := newHarness(t, withRefresh...)
	b := h.signedIn("admin.example.com")
	h.clock = h.clock.Add(2 * time.Hour)
	if r := b.request(http.MethodGet, prefix+"/forward_auth", nil, "/"); r.StatusCode != http.StatusOK || len(r.Cookies()) != 1 {
		t.Errorf("%d, cookies %v", r.StatusCode, r.Cookies())
	}
}

func TestFullRenewalStoreGivesUpAnEntry(t *testing.T) {
	store := newRenewalStore(2)
	now := time.Now()
	for i := range 5 {
		if _, mine := store.claim(renewalKey(&session{Issued: int64(i), Refresh: "token"}), now); !mine {
			t.Fatal("a new session was taken for a known one")
		}
	}
	if len(store.entries) != 2 {
		t.Errorf("%d entries", len(store.entries))
	}
	store.sweep(now.Add(renewGrace))
	if len(store.entries) != 0 {
		t.Errorf("%d entries after the grace", len(store.entries))
	}
}
