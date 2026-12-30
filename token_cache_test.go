// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package saml

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The session index holds no identifier in the clear, in its slots, its
// lookup keys or its sealed records, and every lookup still works.
func TestSessionIndexIsSealedAndHashed(t *testing.T) {
	index := NewMemorySessionIndex(0)
	index.Add(SessionRecord{LocalID: "cookie-abc", Person: "urn:uuid:alice", Email: "Alice@Example.com", IdPSession: "idp-s1"})
	index.Add(SessionRecord{LocalID: "cookie-def", Person: "urn:uuid:alice", Email: "alice@example.com", IdPSession: "idp-s2"})
	index.Add(SessionRecord{LocalID: "cookie-ghi", Person: "urn:uuid:bob", IdPSession: "idp-s3"})
	index.mu.Lock()
	var everything []string
	for slot, record := range index.sessions {
		everything = append(everything, slot, record.person, record.email, record.idp, string(record.box))
	}
	for _, set := range []map[string]map[string]struct{}{index.byPerson, index.byEmail, index.byIdP} {
		for key := range set {
			everything = append(everything, key)
		}
	}
	index.mu.Unlock()
	joined := strings.Join(everything, "|")
	for _, secret := range []string{"cookie-abc", "alice", "Alice", "idp-s1", "bob"} {
		if strings.Contains(joined, secret) {
			t.Fatalf("%q is held in the clear", secret)
		}
	}
	if got := index.ByPerson("urn:uuid:alice"); len(got) != 2 || got[0] != "cookie-abc" || got[1] != "cookie-def" {
		t.Fatalf("by person %v", got)
	}
	if got := index.ByEmail("ALICE@example.com"); len(got) != 2 {
		t.Fatalf("by email %v", got)
	}
	if got := index.ByIdPSession("idp-s3"); len(got) != 1 || got[0] != "cookie-ghi" {
		t.Fatalf("by IdP session %v", got)
	}
	if !index.Contains("cookie-abc") || index.Contains("cookie-zzz") {
		t.Fatal("Contains")
	}
	taken := index.Take("cookie-abc")
	if taken == nil || taken.Person != "urn:uuid:alice" || taken.IdPSession != "idp-s1" {
		t.Fatalf("take %+v", taken)
	}
	if got := index.ByPerson("urn:uuid:alice"); len(got) != 1 || got[0] != "cookie-def" {
		t.Fatalf("after take %v", got)
	}
	// Adding the same local id again replaces its filing.
	index.Add(SessionRecord{LocalID: "cookie-ghi", Person: "urn:uuid:carol"})
	if len(index.ByPerson("urn:uuid:bob")) != 0 || len(index.ByPerson("urn:uuid:carol")) != 1 || len(index.ByIdPSession("idp-s3")) != 0 {
		t.Fatal("a replaced record stayed filed under its old identifiers")
	}
}

// Contains holds a session to the absolute lifetime by default, and to the
// idle timeout only once SetLifetimes turns it on; the lookups a revocation
// uses still find both; 0 turns a lifetime off.
func TestSessionIndexLifetimes(t *testing.T) {
	index := NewMemorySessionIndex(0)
	index.Add(SessionRecord{LocalID: "idle", Person: "p"})
	index.Add(SessionRecord{LocalID: "old", Person: "p"})
	index.Add(SessionRecord{LocalID: "fresh", Person: "p"})
	index.mu.Lock()
	now := time.Now().UTC()
	index.sessions[index.seal.slot("local\x00idle")].lastUsed = now.Add(-25 * time.Hour)
	index.sessions[index.seal.slot("local\x00old")].createdAt = now.Add(-31 * 24 * time.Hour)
	index.mu.Unlock()
	if !index.Contains("idle") || index.Contains("old") || !index.Contains("fresh") {
		t.Fatal("the default is the absolute lifetime only")
	}
	index.mu.Lock()
	index.sessions[index.seal.slot("local\x00idle")].lastUsed = now.Add(-25 * time.Hour)
	index.mu.Unlock()
	index.SetLifetimes(24*time.Hour, DefaultSessionAbsoluteLifetime)
	if index.Contains("idle") || !index.Contains("fresh") {
		t.Fatal("an idle timeout turned on was not applied")
	}
	if got := index.ByPerson("p"); len(got) != 3 {
		t.Fatalf("a revocation would miss an idle or old session: %v", got)
	}
	index.SetLifetimes(0, 0)
	if !index.Contains("idle") || !index.Contains("old") {
		t.Fatal("0 did not turn the lifetimes off")
	}
	past := now.Add(-time.Second)
	index.Add(SessionRecord{LocalID: "expired", Person: "p", ExpiresAt: &past})
	if index.Contains("expired") || len(index.ByPerson("p")) != 3 {
		t.Fatal("ExpiresAt was not honoured")
	}
}

// The bound holds at the insert, oldest first.
func TestSessionIndexBound(t *testing.T) {
	index := NewMemorySessionIndex(3)
	for i := 0; i < 10; i++ {
		index.Add(SessionRecord{LocalID: fmt.Sprint("s", i), Person: "p"})
		if i%4 == 0 {
			index.Remove(fmt.Sprint("s", i))
		}
	}
	got := index.ByPerson("p")
	if len(got) != 3 || got[2] != "s9" {
		t.Fatalf("%v", got)
	}
}

// A sealed record moved to another slot, or altered, does not open.
func TestRecordSealIsBoundToItsSlot(t *testing.T) {
	seal, err := newRecordSealer("saml-session")
	if err != nil {
		t.Fatal(err)
	}
	box, _ := seal.seal("a", SessionRecord{LocalID: "x"})
	if got, err := seal.open("a", box); err != nil || got.LocalID != "x" {
		t.Fatal(err)
	}
	if _, err := seal.open("b", box); err == nil {
		t.Fatal("opened in another slot")
	}
	again, _ := seal.seal("a", SessionRecord{LocalID: "x"})
	if bytes.Equal(box[:12], again[:12]) {
		t.Fatal("a nonce was reused")
	}
	box[len(box)-1] ^= 1
	if _, err := seal.open("a", box); err == nil {
		t.Fatal("an altered record opened")
	}
}

// The replay cache is keyed by an HMAC of the assertion id.
func TestReplayCacheIsHashed(t *testing.T) {
	cache := NewMemoryReplayCache(0)
	if seen, err := cache.CheckAndRecord("_assertion-1", time.Now().Add(time.Minute)); err != nil || seen {
		t.Fatal(seen, err)
	}
	if seen, _ := cache.CheckAndRecord("_assertion-1", time.Now().Add(time.Minute)); !seen {
		t.Fatal("a replay was not seen")
	}
	cache.mu.Lock()
	for key := range cache.entries {
		if strings.Contains(key, "assertion") {
			t.Error("keyed by the assertion id")
		}
	}
	cache.mu.Unlock()
}

// Nothing printed holds a key.
func TestRedaction(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{EntityID: "https://sp", PrivateKey: key, PrivateKeyPEM: "-----BEGIN PRIVATE KEY-----\nSECRETPEMBODY\n", SsfClientKey: "SSFKEYBODY", Pep: map[string]any{"privateKey": "PEPKEYBODY"}}
	sp := &ServiceProvider{Config: cfg}
	secrets := []string{"SECRETPEMBODY", "SSFKEYBODY", "PEPKEYBODY", key.D.String()[:20]}
	for _, value := range []any{cfg, sp, NewMemorySessionIndex(0), NewMemoryReplayCache(0)} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			printed := fmt.Sprintf(verb, value)
			for _, secret := range secrets {
				if strings.Contains(printed, secret) {
					t.Fatalf("%s of %T printed a secret", verb, value)
				}
			}
		}
	}
	if !strings.Contains(fmt.Sprint(cfg), "https://sp") {
		t.Fatal("redaction hid the entity id too")
	}
}

// The hardening helper is opt-in: nothing calls it, and calling it works
// where it is supported.
func TestHardenProcessIsOptIn(t *testing.T) {
	err := HardenProcess()
	switch runtime.GOOS {
	case "linux", "darwin", "freebsd", "netbsd", "openbsd":
		if err != nil {
			t.Fatal(err)
		}
	default:
		if err == nil {
			t.Fatal("an unsupported system reported hardening")
		}
	}
	if err := LockMemory(nil); err != nil {
		t.Fatal(err)
	}
}

// At the bound an expired record goes before the oldest live one.
func TestSessionIndexBoundTakesExpiredFirst(t *testing.T) {
	index := NewMemorySessionIndex(3)
	past := time.Now().UTC().Add(-time.Second)
	later := time.Now().UTC().Add(time.Hour)
	index.Add(SessionRecord{LocalID: "oldest", Person: "p", ExpiresAt: &later})
	index.Add(SessionRecord{LocalID: "expired", Person: "p", ExpiresAt: &past})
	index.Add(SessionRecord{LocalID: "live", Person: "p"})
	index.Add(SessionRecord{LocalID: "new", Person: "p"})
	if !index.Contains("oldest") || !index.Contains("live") || !index.Contains("new") {
		t.Fatal("a live record went while an expired one was held")
	}
	if got := index.ByPerson("p"); len(got) != 3 {
		t.Fatalf("%v", got)
	}
	index.Add(SessionRecord{LocalID: "newer", Person: "p"})
	if index.Contains("oldest") || !index.Contains("newer") {
		t.Fatal("with nothing expired the oldest did not go")
	}
}

// A local id added again is a new sign-in: a fresh absolute lifetime, and
// the newest place in the order.
func TestSessionIndexReAddIsANewSignIn(t *testing.T) {
	index := NewMemorySessionIndex(2)
	index.Add(SessionRecord{LocalID: "a", Person: "p"})
	index.Add(SessionRecord{LocalID: "b", Person: "p"})
	index.mu.Lock()
	index.sessions[index.seal.slot("local\x00a")].createdAt = time.Now().UTC().Add(-31 * 24 * time.Hour)
	index.mu.Unlock()
	if index.Contains("a") {
		t.Fatal("a record past the absolute lifetime answered")
	}
	index.Add(SessionRecord{LocalID: "a", Person: "q"})
	if !index.Contains("a") {
		t.Fatal("adding the id again kept the old lifetime")
	}
	if got := index.ByPerson("p"); len(got) != 1 || got[0] != "b" {
		t.Fatalf("the old record's lookups were kept: %v", got)
	}
	index.Add(SessionRecord{LocalID: "c", Person: "p"})
	if index.Contains("b") || !index.Contains("a") || !index.Contains("c") {
		t.Fatal("adding the id again did not make it the newest")
	}
}

// A record prints with its identifiers redacted, whatever the verb.
func TestSessionRecordRedaction(t *testing.T) {
	expires := time.Now().UTC().Add(time.Hour)
	record := SessionRecord{LocalID: "local-secret", Person: "person-secret", Email: "mail-secret@example.com", IdPSession: "idp-secret", ExpiresAt: &expires}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		for _, value := range []any{record, &record, []SessionRecord{record}, struct{ R SessionRecord }{record}} {
			printed := fmt.Sprintf(verb, value)
			for _, secret := range []string{"local-secret", "person-secret", "mail-secret", "idp-secret"} {
				if strings.Contains(printed, secret) {
					t.Fatalf("%s printed %s: %s", verb, secret, printed)
				}
			}
		}
	}
}

// At the bound a record past its idle timeout goes before the oldest one
// still in use, and a record used since it was filed is not taken for idle.
func TestSessionIndexBoundTakesIdleFirst(t *testing.T) {
	index := NewMemorySessionIndex(3)
	index.SetLifetimes(400*time.Millisecond, 0)
	index.Add(SessionRecord{LocalID: "oldest", Person: "p"})
	index.Add(SessionRecord{LocalID: "idle", Person: "p"})
	index.Add(SessionRecord{LocalID: "live", Person: "p"})
	time.Sleep(250 * time.Millisecond)
	if !index.Contains("oldest") || !index.Contains("live") {
		t.Fatal("a record in use did not answer")
	}
	time.Sleep(250 * time.Millisecond)
	index.Add(SessionRecord{LocalID: "new", Person: "p"})
	if !index.Contains("oldest") || !index.Contains("live") || !index.Contains("new") {
		t.Fatal("a record in use went while an idle one was held")
	}
	if got := index.ByPerson("p"); len(got) != 3 {
		t.Fatalf("%d records held over a bound of 3", len(got))
	}
}

// A sign-out never fails on a record that does not open: Remove and Take
// delete the slot and its lookup keys without decrypting it.
func TestRemoveDeletesARecordThatDoesNotOpen(t *testing.T) {
	index := NewMemorySessionIndex(0)
	index.Add(SessionRecord{LocalID: "cookie-a", Person: "urn:uuid:alice", Email: "alice@example.com", IdPSession: "idp-a"})
	index.Add(SessionRecord{LocalID: "cookie-b", Person: "urn:uuid:bob", Email: "bob@example.com", IdPSession: "idp-b"})
	index.mu.Lock()
	for _, record := range index.sessions {
		for i := range record.box {
			record.box[i] ^= 0xff
		}
	}
	index.mu.Unlock()
	index.Remove("cookie-a")
	if got := index.Take("cookie-b"); got != nil {
		t.Fatal("a record that does not open was given back")
	}
	index.mu.Lock()
	defer index.mu.Unlock()
	if len(index.sessions) != 0 || len(index.byPerson) != 0 || len(index.byEmail) != 0 || len(index.byIdP) != 0 {
		t.Fatalf("left %d records and %d/%d/%d lookup keys", len(index.sessions), len(index.byPerson), len(index.byEmail), len(index.byIdP))
	}
}
