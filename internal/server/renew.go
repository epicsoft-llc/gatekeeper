package server

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	renewTimeout = 10 * time.Second
	renewRetry   = time.Minute
	// The replaced cookie still arrives for a while: a page asks for its files at once, an answer can get lost.
	renewGrace = time.Hour
)

var errEnded = errors.New("the provider refused the renewal")

// currentSession renews a session that is due with the refresh token of the provider. New tokens start its lifetime
// afresh with the groups of today, a refusal ends it at once.
func (s *Server) currentSession(w http.ResponseWriter, r *http.Request, req *request) (*session, bool) {
	sess, ok := s.readSession(r, req)
	if !ok {
		return nil, false
	}
	p := s.providers[sess.Method]
	if p == nil || p.cfg.Refresh == nil || !req.site.Offers(sess.Method) {
		return sess, true
	}
	renewed := false
	for sess.Refresh != "" && !s.now().Before(time.Unix(sess.Issued, 0).Add(p.cfg.Refresh.After.D())) {
		next := s.renew(r.Context(), p, req.host, sess)
		if next == nil {
			clearCookie(w, sessionCookie)
			return nil, false
		}
		if next == sess {
			break
		}
		sess, renewed = next, true
	}
	if renewed {
		s.writeSession(w, req, *sess)
	}
	return sess, true
}

// renew asks the provider once per session, however many requests arrive with it: a refresh token works only once. It
// gives back the session itself when the provider cannot be asked right now, and nil when it refused.
func (s *Server) renew(ctx context.Context, p *provider, host string, sess *session) *session {
	entry, mine := s.renewals.claim(renewalKey(sess), s.now())
	if !mine {
		select {
		case <-entry.done:
		case <-ctx.Done():
			return sess
		}
		if entry.postponed {
			return sess
		}
		return entry.sess
	}
	defer close(entry.done)
	entry.postponed = true
	id, err := s.refresh(ctx, p, host, sess)
	switch {
	case err == nil:
		entry.sess, entry.postponed = s.sessionOf(p, id), false
		s.log.Info("session renewed", "host", host, "method", p.cfg.ID, "user", entry.sess.Email)
	case errors.Is(err, errEnded):
		entry.postponed = false
		s.log.Info("session ended by the provider", "host", host, "method", p.cfg.ID, "user", sess.Email, "error", err)
	default:
		s.log.Warn("session not renewed", "host", host, "method", p.cfg.ID, "error", err)
		s.renewals.keep(entry, s.now().Add(renewRetry))
		return sess
	}
	return entry.sess
}

// refresh ends a session only on an answer that rules the token out. With the provider unreachable or the client
// misconfigured the session runs on to its end, as it would without renewal.
func (s *Server) refresh(ctx context.Context, p *provider, host string, sess *session) (*identity, error) {
	// A visitor who goes away must not cancel it: the provider may have replaced the token already.
	ctx, cancel := context.WithTimeout(oidc.ClientContext(context.WithoutCancel(ctx), p.client), renewTimeout)
	defer cancel()
	discovered, err := p.get(ctx)
	if err != nil {
		return nil, err
	}
	token, err := p.refresh(ctx, p.oauth(discovered, host), sess.Refresh)
	if err != nil {
		if rulesOut(err) {
			return nil, fmt.Errorf("%w: %w", errEnded, err)
		}
		return nil, err
	}
	raw, _ := token.Extra("id_token").(string)
	var idToken *oidc.IDToken
	if raw != "" {
		idToken, err = discovered.Verifier(&oidc.Config{ClientID: p.cfg.ClientID, Now: s.now}).Verify(ctx, raw)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errEnded, err)
		}
		if idToken.Subject != sess.Subject {
			return nil, fmt.Errorf("%w: the ID token belongs to another subject", errEnded)
		}
	} else {
		raw = sess.IDToken
	}
	id, err := s.identify(ctx, p, discovered, token, sess.Subject, raw, idToken)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errEnded, err)
	}
	return id, nil
}

// refresh names the client in the header first and then in the form. oauth2 would try both on any error and report only
// the second one, which hides that the token was refused.
func (p *provider) refresh(ctx context.Context, conf *oauth2.Config, token string) (*oauth2.Token, error) {
	conf.Endpoint.AuthStyle = oauth2.AuthStyleInParams
	if p.cfg.ClientSecret != "" {
		conf.Endpoint.AuthStyle = oauth2.AuthStyleInHeader
	}
	fresh, err := conf.TokenSource(ctx, &oauth2.Token{RefreshToken: token}).Token()
	if err != nil && conf.Endpoint.AuthStyle == oauth2.AuthStyleInHeader && refusesClient(err) {
		conf.Endpoint.AuthStyle = oauth2.AuthStyleInParams
		fresh, err = conf.TokenSource(ctx, &oauth2.Token{RefreshToken: token}).Token()
	}
	return fresh, err
}

func refusesClient(err error) bool {
	var answer *oauth2.RetrieveError
	return errors.As(err, &answer) && (answer.ErrorCode == "invalid_client" || answer.Response.StatusCode == http.StatusUnauthorized)
}

// rulesOut goes by the status and not by invalid_grant alone: Zitadel answers a dead token with invalid_request.
func rulesOut(err error) bool {
	var answer *oauth2.RetrieveError
	if !errors.As(err, &answer) || answer.ErrorCode == "" || refusesClient(err) || answer.ErrorCode == "unauthorized_client" {
		return false
	}
	status := answer.Response.StatusCode
	return status >= 400 && status < 500 && status != http.StatusTooManyRequests && status != http.StatusRequestTimeout
}

// revoke voids the refresh token on signing out, so a copied cookie cannot be renewed any more.
func (p *provider) revoke(ctx context.Context, token string, log *slog.Logger) {
	if token == "" {
		return
	}
	if _, err := p.get(ctx); err != nil {
		log.Warn("refresh token not revoked", "provider", p.cfg.ID, "error", err)
		return
	}
	endpoint, err := url.Parse(p.revocation)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" {
		return
	}
	form := url.Values{"token": {token}, "token_type_hint": {"refresh_token"}}
	if p.cfg.ClientSecret == "" {
		form.Set("client_id", p.cfg.ClientID)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, p.revocation, strings.NewReader(form.Encode()))
	if err != nil {
		return
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if p.cfg.ClientSecret != "" {
		request.SetBasicAuth(url.QueryEscape(p.cfg.ClientID), url.QueryEscape(p.cfg.ClientSecret))
	}
	response, err := p.client.Do(request)
	if err != nil {
		log.Warn("refresh token not revoked", "provider", p.cfg.ID, "error", err)
		return
	}
	_ = response.Body.Close()
	if response.StatusCode >= 400 {
		log.Warn("refresh token not revoked", "provider", p.cfg.ID, "status", response.StatusCode)
	}
}

// renewal is written by the request that asks the provider, before it closes done.
type renewal struct {
	done      chan struct{}
	sess      *session
	postponed bool
	expires   time.Time
}

// renewalStore gives every request with a replaced cookie the session that replaced it. A full one pushes out an
// arbitrary entry: whoever still needed it signs in again.
type renewalStore struct {
	mu       sync.Mutex
	entries  map[[sha256.Size]byte]*renewal
	maxItems int
}

func newRenewalStore(maxItems int) *renewalStore {
	return &renewalStore{entries: map[[sha256.Size]byte]*renewal{}, maxItems: maxItems}
}

// Not every provider replaces its refresh token, so the time of the last renewal is part of the key.
func renewalKey(sess *session) [sha256.Size]byte {
	return sha256.Sum256([]byte(strconv.FormatInt(sess.Issued, 10) + "|" + sess.Refresh))
}

func (t *renewalStore) claim(key [sha256.Size]byte, now time.Time) (*renewal, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if entry := t.entries[key]; entry != nil && now.Before(entry.expires) {
		return entry, false
	}
	if len(t.entries) >= t.maxItems {
		for victim := range t.entries {
			delete(t.entries, victim)
			break
		}
	}
	entry := &renewal{done: make(chan struct{}), expires: now.Add(renewGrace)}
	t.entries[key] = entry
	return entry, true
}

func (t *renewalStore) keep(entry *renewal, until time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	entry.expires = until
}

func (t *renewalStore) sweep(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for key, entry := range t.entries {
		if !now.Before(entry.expires) {
			delete(t.entries, key)
		}
	}
}
