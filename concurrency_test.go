// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package saml

// The concurrency suite. Goroutines are released together and rounds are
// repeated so that `go test -race` sees a data race; each test takes a few
// seconds at most. CI runs it with -race, with and without -tags iyapep.

import (
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// release starts n goroutines at once and waits for them all.
func release(n int, body func(g int)) {
	var ready, done sync.WaitGroup
	gate := make(chan struct{})
	ready.Add(n)
	done.Add(n)
	for g := 0; g < n; g++ {
		go func(g int) {
			defer done.Done()
			ready.Done()
			<-gate
			body(g)
		}(g)
	}
	ready.Wait()
	close(gate)
	done.Wait()
}

// Sixteen users' Responses arrive at once on one ServiceProvider; each
// sign-in is that user's.
func TestConcurrencyManyUsersSignInAtOnce(t *testing.T) {
	sp := mustSP(t, nil, "")
	const n = 16
	logins := make([]*SamlLogin, n)
	errs := make([]error, n)
	release(n, func(i int) {
		request := fmt.Sprintf("_req%d", i)
		assertion, _ := signedAssertion(assertionOpt{inResponseTo: request, nameID: "user-" + strconv.Itoa(i)})
		xml := responseXML(responseOpt{inResponseTo: request, sign: true, assertion: assertion, hasAssertion: true})
		logins[i], errs[i] = postACS(sp, xml, request, nil)
	})
	seen := map[string]bool{}
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("user %d: %v", i, errs[i])
		}
		if logins[i].NameID != "user-"+strconv.Itoa(i) {
			t.Fatalf("user %d signed in as %s", i, logins[i].NameID)
		}
		if seen[logins[i].AssertionID] {
			t.Fatalf("user %d shares an assertion", i)
		}
		seen[logins[i].AssertionID] = true
	}
}

// One Response delivered by eight goroutines at once is accepted once,
// over many rounds.
func TestConcurrencyAResponseIsConsumedOnce(t *testing.T) {
	sp := mustSP(t, nil, "")
	for round := 0; round < 20; round++ {
		xml := responseXML(responseOpt{inResponseTo: "_r", sign: true})
		var wins int64
		release(8, func(int) {
			if _, err := postACS(sp, xml, "_r", nil); err == nil {
				atomic.AddInt64(&wins, 1)
			}
		})
		if wins != 1 {
			t.Fatalf("round %d: %d goroutines accepted one Response", round, wins)
		}
	}
}

// RefreshMetadata while requests are served: no data race, and every
// request sees a whole document.
func TestConcurrencyRefreshMetadataWhileServing(t *testing.T) {
	sp := mustSP(t, nil, "")
	var failures int64
	release(9, func(g int) {
		for i := 0; i < 20; i++ {
			if g == 0 {
				if _, err := sp.RefreshMetadata(); err != nil {
					atomic.AddInt64(&failures, 1)
				}
				continue
			}
			if _, err := sp.Login(LoginOptions{}); err != nil {
				atomic.AddInt64(&failures, 1)
			}
			if meta := sp.Idp(); meta == nil || meta.EntityID != idpEntity {
				atomic.AddInt64(&failures, 1)
			}
		}
	})
	if failures != 0 {
		t.Fatalf("%d requests failed while the metadata was refreshed", failures)
	}
}

// The replay cache records each assertion id once, whichever goroutine is
// first.
func TestConcurrencyReplayCacheRecordsOnce(t *testing.T) {
	cache := NewMemoryReplayCache(0)
	for round := 0; round < 50; round++ {
		id := "_a" + strconv.Itoa(round)
		var fresh int64
		release(8, func(int) {
			if seen, err := cache.CheckAndRecord(id, time.Now().Add(time.Minute)); err == nil && !seen {
				atomic.AddInt64(&fresh, 1)
			}
		})
		if fresh != 1 {
			t.Fatalf("round %d: %d goroutines recorded one assertion id", round, fresh)
		}
	}
}

// The session index under concurrent add, take and find loses nothing.
func TestConcurrencySessionIndexUnderConcurrentUse(t *testing.T) {
	index := NewMemorySessionIndex(0)
	const n = 16
	var wrong int64
	release(n, func(g int) {
		person := "urn:uuid:p" + strconv.Itoa(g)
		for i := 0; i < 100; i++ {
			id := "L-" + strconv.Itoa(g) + "-" + strconv.Itoa(i)
			index.Add(SessionRecord{LocalID: id, Person: person})
			if !index.Contains(id) {
				atomic.AddInt64(&wrong, 1)
			}
			if i%2 == 1 && index.Take(id) == nil {
				atomic.AddInt64(&wrong, 1)
			}
			_ = index.ByPerson(person)
		}
	})
	if wrong != 0 {
		t.Fatalf("%d lost entries", wrong)
	}
	for g := 0; g < n; g++ {
		if got := len(index.ByPerson("urn:uuid:p" + strconv.Itoa(g))); got != 50 {
			t.Fatalf("person %d has %d sessions, want 50", g, got)
		}
	}
}

// lastSubjectCall is the last queued Add or Remove Subject for value.
func lastSubjectCall(r *SignalsReceiver, value string) string {
	r.subjectMu.Lock()
	defer r.subjectMu.Unlock()
	for i := len(r.subjectCalls) - 1; i >= 0; i-- {
		if r.subjectCalls[i].value == value {
			if r.subjectCalls[i].add {
				return "add"
			}
			return "remove"
		}
	}
	return ""
}

// Sessions of one person are tracked and untracked by many goroutines at
// once: half sign in and stay, half sign in and out. Whatever the
// interleaving, the last queued call for that person is Add Subject while a
// session is tracked, and Remove Subject once none is.
func TestConcurrencyTrackAndUntrackKeepTheSubjectQueue(t *testing.T) {
	receiver, err := NewSignalsReceiver(ReceiverOptions{
		Transmitter: "http://127.0.0.1:9", Log: quietLog{},
		OnEndSessions: func([]string, *SignalEvent) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	for round := 0; round < 500; round++ {
		release(8, func(g int) {
			id := "L-" + strconv.Itoa(round) + "-" + strconv.Itoa(g)
			receiver.Track(id, loginOf("alice", "IDP"), nil)
			if g%2 == 1 {
				receiver.Untrack(id)
			}
		})
		if got := lastSubjectCall(receiver, "urn:uuid:alice"); got != "add" {
			t.Fatalf("round %d: four sessions are tracked, and the last queued call is %q", round, got)
		}
		for g := 0; g < 8; g += 2 {
			receiver.Untrack("L-" + strconv.Itoa(round) + "-" + strconv.Itoa(g))
		}
		if got := lastSubjectCall(receiver, "urn:uuid:alice"); got != "remove" {
			t.Fatalf("round %d: no session is tracked, and the last queued call is %q", round, got)
		}
		receiver.subjectMu.Lock()
		receiver.subjectCalls = nil
		receiver.subjectMu.Unlock()
	}
}

// A session-revoked for alice while alice and bob are signed in ends
// alice's sessions only, with polls racing each other.
func TestConcurrencyRevocationForOneUserEndsOnlyTheirSessions(t *testing.T) {
	stub := startTransmitter(t)
	defer stub.close()
	var mu sync.Mutex
	ended := map[string]bool{}
	receiver, err := NewSignalsReceiver(ReceiverOptions{
		Transmitter: stub.url, PollIntervalMS: 60000, Log: quietLog{},
		OnEndSessions: func(ids []string, _ *SignalEvent) error {
			mu.Lock()
			for _, id := range ids {
				ended[id] = true
			}
			mu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	defer receiver.Stop()
	release(16, func(g int) {
		person := "alice"
		if g%2 == 1 {
			person = "bob"
		}
		receiver.Track("L-"+strconv.Itoa(g), loginOf(person, "IDP-"+strconv.Itoa(g)), nil)
	})
	putSet(stub, Event["session_revoked"], map[string]any{"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:alice"}, nil, nil, "", "")
	release(4, func(int) { _, _ = receiver.PollOnce() })
	mu.Lock()
	defer mu.Unlock()
	for g := 0; g < 16; g++ {
		id := "L-" + strconv.Itoa(g)
		if ended[id] != (g%2 == 0) {
			t.Fatalf("session %s (alice=%v) ended=%v", id, g%2 == 0, ended[id])
		}
	}
}

// Poll, Track, Stream and Stop racing each other end cleanly.
func TestConcurrencyPollAndStop(t *testing.T) {
	stub := startTransmitter(t)
	defer stub.close()
	for round := 0; round < 10; round++ {
		receiver, err := NewSignalsReceiver(ReceiverOptions{
			Transmitter: stub.url, PollIntervalMS: 1000, Log: quietLog{},
			OnEndSessions: func([]string, *SignalEvent) error { return nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := receiver.Start(); err != nil {
			t.Fatal(err)
		}
		release(6, func(g int) {
			if g == 0 {
				receiver.Stop()
				return
			}
			_, _ = receiver.PollOnce()
			receiver.Track("p-"+strconv.Itoa(g), loginOf("p", "IDP"), nil)
			_ = receiver.Stream()
		})
		receiver.Stop()
	}
}
