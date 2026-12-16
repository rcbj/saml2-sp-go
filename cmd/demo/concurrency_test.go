// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rcbj/saml2-sp-go"
)

func personLogin(name string) *saml.SamlLogin {
	return &saml.SamlLogin{
		NameID: name,
		Attributes: map[string][]string{
			saml.DefaultSubjectAttribute:        {"urn:uuid:" + name},
			"urn:oid:0.9.2342.19200300.100.1.3": {name + "@example.com"},
		},
	}
}

func signInUsers(t *testing.T, names ...string) {
	t.Helper()
	sessionsMu.Lock()
	sessions = map[string]*held{}
	for _, name := range names {
		sessions["sid-"+name] = &held{login: personLogin(name), expires: time.Now().Add(time.Hour)}
	}
	sessionsMu.Unlock()
	t.Cleanup(func() {
		sessionsMu.Lock()
		sessions = map[string]*held{}
		sessionsMu.Unlock()
	})
}

func present(sid string) bool {
	sessionsMu.Lock()
	defer sessionsMu.Unlock()
	return sessions[sid] != nil
}

// Alice is the only person signed in; a session-revoked about Bob must not
// sign her out.
func TestConcurrencyRevocationForAnotherUserLeavesTheSoleSession(t *testing.T) {
	signInUsers(t, "alice")
	if ended := endSessionsOf(map[string]string{"person": "urn:uuid:bob", "email": "bob@example.com"}); len(ended) != 0 || !present("sid-alice") {
		t.Fatalf("a revocation about bob ended %v", ended)
	}
}

// A revocation by person or by email ends that user's sessions only.
func TestConcurrencyRevocationEndsOnlyTheNamedUser(t *testing.T) {
	signInUsers(t, "alice", "bob", "carol")
	endSessionsOf(map[string]string{"person": "urn:uuid:alice"})
	endSessionsOf(map[string]string{"email": "BOB@example.com"})
	if present("sid-alice") || present("sid-bob") || !present("sid-carol") {
		t.Fatalf("alice=%v bob=%v carol=%v", present("sid-alice"), present("sid-bob"), present("sid-carol"))
	}
}

// Eight users poll /live-status in parallel with their own cookies: each
// sees their own sign-in, never the first user's, while the receiver's
// state changes and revocations for somebody else arrive.
func TestConcurrencyLiveStatusIsPerUser(t *testing.T) {
	names := make([]string, 8)
	for i := range names {
		names[i] = "user" + strconv.Itoa(i)
	}
	signInUsers(t, names...)
	var wrong int64
	var wg sync.WaitGroup
	gate := make(chan struct{})
	for g := range names {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			<-gate
			for i := 0; i < 40; i++ {
				req := httptest.NewRequest(http.MethodGet, "/live-status", nil)
				req.AddCookie(&http.Cookie{Name: sessionCookie, Value: "sid-" + names[g]})
				rec := httptest.NewRecorder()
				route(rec, req)
				var body map[string]any
				_ = json.Unmarshal(rec.Body.Bytes(), &body)
				if body["signedIn"] != true || body["subject"] != names[g] {
					atomic.AddInt64(&wrong, 1)
				}
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-gate
		for i := 0; i < 40; i++ {
			setReceiverState("state " + strconv.Itoa(i))
			_ = currentReceiver()
			endSessionsOf(map[string]string{"person": "urn:uuid:nobody"})
		}
	}()
	close(gate)
	wg.Wait()
	if wrong != 0 {
		t.Fatalf("%d /live-status answers were not the caller's own sign-in", wrong)
	}
	req := httptest.NewRequest(http.MethodGet, "/live-status", nil)
	rec := httptest.NewRecorder()
	route(rec, req)
	var anonymous map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &anonymous)
	if anonymous["signedIn"] != false || anonymous["subject"] != nil {
		t.Fatalf("a caller without a session saw %v", anonymous)
	}
}
