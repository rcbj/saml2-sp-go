// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package saml

import (
	"container/heap"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

const DefaultSubjectAttribute = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier"

var mailAttributes = []string{
	"urn:oid:0.9.2342.19200300.100.1.3",
	"mail",
	"email",
	"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
}

const emailNameID = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"

// SessionRecord is one local session the receiver can end.
type SessionRecord struct {
	LocalID    string
	Person     string
	Email      string
	IdPSession string
	ExpiresAt  *time.Time
}

// DefaultSessionIdleTimeout and DefaultSessionAbsoluteLifetime are the
// lifetimes Contains holds a session to (SetLifetimes; 0 turns one off).
// The idle timeout is off by default, so a session the application has not
// asked about for a while answers as it always did; SetLifetimes turns it
// on.
const (
	DefaultSessionIdleTimeout      time.Duration = 0
	DefaultSessionAbsoluteLifetime               = 30 * 24 * time.Hour
)

// MemorySessionIndex remembers which local sessions belong to which person.
//
// Each record's identifiers (the local session id, the person, the address
// and the IdP session) are sealed with AES-256-GCM under a random key made
// with the index and held only in its memory, and the index is keyed by an
// HMAC of the local id; the person, address and IdP-session lookups are
// HMAC-keyed sets, so a lookup opens only the records it finds.
//
// Contains, the read an application asks "is this session live" with, holds
// a session to the absolute lifetime (and the idle timeout, when
// SetLifetimes turns it on) as well as its
// ExpiresAt. The lookups an event uses (ByPerson, ByEmail, ByIdPSession)
// honour ExpiresAt only, so a session idle in this index is still found and
// ended by a revocation.
type MemorySessionIndex struct {
	mu       sync.Mutex
	seal     *recordSealer
	sessions map[string]*sealedRecord
	byPerson map[string]map[string]struct{}
	byEmail  map[string]map[string]struct{}
	byIdP    map[string]map[string]struct{}
	order    []orderSlot
	expiring expiryHeap
	seq      uint64
	max      int
	idle     time.Duration
	absolute time.Duration
}

type orderSlot struct {
	slot string
	seq  uint64
}

// expiryEntry is one record's ExpiresAt in the expiry heap, kept beside the
// insertion order so that at the bound an expired record goes before the
// oldest live one. Like orderSlot it holds no identifier, and an entry
// whose seq no longer matches the record's is stale and skipped.
type expiryEntry struct {
	at   int64
	slot string
	seq  uint64
}

// expiryHeap is a min-heap on at (container/heap).
type expiryHeap []expiryEntry

func (h expiryHeap) Len() int { return len(h) }

func (h expiryHeap) Less(i, j int) bool { return h[i].at < h[j].at }

func (h expiryHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }

func (h *expiryHeap) Push(x any) { *h = append(*h, x.(expiryEntry)) }

func (h *expiryHeap) Pop() any {
	old := *h
	last := old[len(old)-1]
	*h = old[:len(old)-1]
	return last
}

// sealedRecord is one record: what is not an identifier in the clear, the
// identifiers sealed, and the HMACs it is filed under.
type sealedRecord struct {
	box       []byte
	person    string
	email     string
	idp       string
	expiresAt *time.Time
	createdAt time.Time
	lastUsed  time.Time
	seq       uint64
}

func NewMemorySessionIndex(maxEntries int) *MemorySessionIndex {
	if maxEntries <= 0 {
		maxEntries = 100000
	}
	seal, err := newRecordSealer("saml-session")
	if err != nil {
		// crypto/rand does not fail on any platform Go supports.
		panic("saml: no random index key: " + err.Error())
	}
	return &MemorySessionIndex{
		seal:     seal,
		sessions: map[string]*sealedRecord{},
		byPerson: map[string]map[string]struct{}{},
		byEmail:  map[string]map[string]struct{}{},
		byIdP:    map[string]map[string]struct{}{},
		max:      maxEntries,
		idle:     DefaultSessionIdleTimeout,
		absolute: DefaultSessionAbsoluteLifetime,
	}
}

// SetLifetimes sets the idle timeout and absolute lifetime Contains holds a
// session to; 0 turns one off.
func (s *MemorySessionIndex) SetLifetimes(idle, absolute time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.idle, s.absolute = idle, absolute
	// The heap orders records by when they fall due under these
	// lifetimes: rebuild it under the new ones.
	s.expiring = s.expiring[:0]
	for slot, record := range s.sessions {
		if at, ok := s.dueLocked(record); ok {
			s.expiring = append(s.expiring, expiryEntry{at: at, slot: slot, seq: record.seq})
		}
	}
	heap.Init(&s.expiring)
}

func (s *MemorySessionIndex) String() string { return "saml.MemorySessionIndex{[redacted]}" }

func (s *MemorySessionIndex) GoString() string { return s.String() }

func (s *MemorySessionIndex) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(s.String())) }

func fileUnder(set map[string]map[string]struct{}, key, slot string) {
	if key == "" {
		return
	}
	slots := set[key]
	if slots == nil {
		slots = map[string]struct{}{}
		set[key] = slots
	}
	slots[slot] = struct{}{}
}

func unfile(set map[string]map[string]struct{}, key, slot string) {
	if key == "" {
		return
	}
	if slots := set[key]; slots != nil {
		delete(slots, slot)
		if len(slots) == 0 {
			delete(set, key)
		}
	}
}

func (s *MemorySessionIndex) dropLocked(slot string) {
	record, ok := s.sessions[slot]
	if !ok {
		return
	}
	unfile(s.byPerson, record.person, slot)
	unfile(s.byEmail, record.email, slot)
	unfile(s.byIdP, record.idp, slot)
	wipe(record.box)
	delete(s.sessions, slot)
}

func (s *MemorySessionIndex) lookupKey(kind, value string) string {
	if value == "" {
		return ""
	}
	return s.seal.slot(kind + "\x00" + value)
}

func (s *MemorySessionIndex) Add(session SessionRecord) {
	s.addAt(session, time.Now().UTC())
}

// addAt is Add with the creation time given, set in the same step.
func (s *MemorySessionIndex) addAt(session SessionRecord, createdAt time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	slot := s.seal.slot("local\x00" + session.LocalID)
	if _, exists := s.sessions[slot]; !exists && len(s.sessions) >= s.max {
		// At the bound an expired record goes first (the expiry heap, in
		// O(log n) each), then the oldest live one (the insertion order,
		// amortised O(1)). Both hold only a slot, a sequence number and,
		// for the heap, the expiry: nothing is opened and the table is not
		// scanned under the lock.
		now := time.Now().UTC().UnixMilli()
		for len(s.sessions) >= s.max && len(s.expiring) > 0 && s.expiring[0].at <= now {
			due := heap.Pop(&s.expiring).(expiryEntry)
			held, ok := s.sessions[due.slot]
			if !ok || held.seq != due.seq {
				continue
			}
			// A use since the entry was pushed moves the idle deadline
			// on: such a record is filed again at its new time, not
			// dropped.
			if at, ok := s.dueLocked(held); ok && at > now {
				heap.Push(&s.expiring, expiryEntry{at: at, slot: due.slot, seq: held.seq})
				continue
			}
			s.dropLocked(due.slot)
		}
		for len(s.sessions) >= s.max && len(s.order) > 0 {
			oldest := s.order[0]
			s.order = s.order[1:]
			if held, ok := s.sessions[oldest.slot]; ok && held.seq == oldest.seq {
				s.dropLocked(oldest.slot)
			}
		}
	}
	if session.Email != "" {
		session.Email = strings.ToLower(session.Email)
	}
	box, err := s.seal.seal(slot, session)
	if err != nil {
		// Sealing fails only if crypto/rand does; the record is not kept.
		return
	}
	record := &sealedRecord{
		box:       box,
		person:    s.lookupKey("person", session.Person),
		email:     s.lookupKey("email", session.Email),
		idp:       s.lookupKey("idp", session.IdPSession),
		expiresAt: session.ExpiresAt,
		createdAt: createdAt,
		lastUsed:  createdAt,
	}
	// A local id added again is a new sign-in: it takes a fresh lifetime
	// and the newest place in the order, and what was filed for the old
	// record is dropped (its order and heap entries go stale).
	s.dropLocked(slot)
	s.seq++
	record.seq = s.seq
	s.order = append(s.order, orderSlot{slot: slot, seq: record.seq})
	if len(s.order) > 2*s.max {
		kept := make([]orderSlot, 0, len(s.sessions)+1)
		for _, item := range s.order {
			if held, ok := s.sessions[item.slot]; ok && held.seq == item.seq {
				kept = append(kept, item)
			}
		}
		s.order = append(kept, orderSlot{slot: slot, seq: record.seq})
	}
	if at, ok := s.dueLocked(record); ok {
		heap.Push(&s.expiring, expiryEntry{at: at, slot: slot, seq: record.seq})
		if len(s.expiring) > 2*s.max {
			kept := make(expiryHeap, 0, len(s.sessions)+1)
			for _, item := range s.expiring {
				if held, ok := s.sessions[item.slot]; (ok && held.seq == item.seq) || item.seq == record.seq {
					kept = append(kept, item)
				}
			}
			s.expiring = kept
			heap.Init(&s.expiring)
		}
	}
	s.sessions[slot] = record
	fileUnder(s.byPerson, record.person, slot)
	fileUnder(s.byEmail, record.email, slot)
	fileUnder(s.byIdP, record.idp, slot)
}

// dueLocked is when a record stops being Contained: the earliest of its
// ExpiresAt, the end of its absolute lifetime and the end of its idle
// timeout from its last use, in Unix milliseconds.
func (s *MemorySessionIndex) dueLocked(record *sealedRecord) (int64, bool) {
	var at int64
	found := false
	take := func(t time.Time) {
		if ms := t.UnixMilli(); !found || ms < at {
			at, found = ms, true
		}
	}
	if record.expiresAt != nil {
		take(*record.expiresAt)
	}
	if s.absolute > 0 {
		take(record.createdAt.Add(s.absolute))
	}
	if s.idle > 0 {
		take(record.lastUsed.Add(s.idle))
	}
	return at, found
}

func (s *MemorySessionIndex) Remove(localID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropLocked(s.seal.slot("local\x00" + localID))
}

// Contains reports a session that is present, not past its ExpiresAt, and
// within the idle timeout and absolute lifetime. It does not remove it, and
// a session it answers true for counts as used.
func (s *MemorySessionIndex) Contains(localID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	value, ok := s.sessions[s.seal.slot("local\x00"+localID)]
	if !ok {
		return false
	}
	now := time.Now().UTC()
	if value.expiresAt != nil && value.expiresAt.UnixMilli() <= now.UnixMilli() {
		return false
	}
	if s.absolute > 0 && now.Sub(value.createdAt) > s.absolute {
		return false
	}
	if s.idle > 0 && now.Sub(value.lastUsed) > s.idle {
		return false
	}
	value.lastUsed = now
	return true
}

// Take removes a session even when it has expired.
func (s *MemorySessionIndex) Take(localID string) *SessionRecord {
	record, _, _ := s.TakeCreatedBy(localID, time.Time{})
	return record
}

// TakeCreatedBy removes a session, even when it has expired, only if it was
// created at or before cutoff (the zero time: whenever it was created). A
// session whose creation time is not known counts as created before. The
// check and the removal are one step under the index lock, so a session
// tracked again meanwhile with a later creation time is never taken.
// held says a session was held under localID (and, unless later, was
// removed); later says it was created after cutoff and was kept.
func (s *MemorySessionIndex) TakeCreatedBy(localID string, cutoff time.Time) (record *SessionRecord, held bool, later bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	slot := s.seal.slot("local\x00" + localID)
	value, ok := s.sessions[slot]
	if !ok {
		return nil, false, false
	}
	if !cutoff.IsZero() && !value.createdAt.IsZero() && value.createdAt.After(cutoff) {
		return nil, true, true
	}
	record, err := s.seal.open(slot, value.box)
	s.dropLocked(slot)
	if err != nil {
		// Held, and removed, though it did not open.
		return nil, true, false
	}
	record.ExpiresAt = value.expiresAt
	return record, true, false
}

// findLocked opens the records filed under key, oldest first, dropping the
// expired.
func (s *MemorySessionIndex) findLocked(set map[string]map[string]struct{}, key string) []string {
	if key == "" {
		return nil
	}
	now := time.Now().UTC().UnixMilli()
	type found struct {
		id  string
		seq uint64
	}
	var hits []found
	for slot := range set[key] {
		value, ok := s.sessions[slot]
		if !ok {
			continue
		}
		if value.expiresAt != nil && value.expiresAt.UnixMilli() <= now {
			s.dropLocked(slot)
			continue
		}
		record, err := s.seal.open(slot, value.box)
		if err != nil {
			s.dropLocked(slot)
			continue
		}
		hits = append(hits, found{id: record.LocalID, seq: value.seq})
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].seq < hits[j].seq })
	out := make([]string, 0, len(hits))
	for _, hit := range hits {
		out = append(out, hit.id)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (s *MemorySessionIndex) ByPerson(person string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.findLocked(s.byPerson, s.lookupKey("person", person))
}

func (s *MemorySessionIndex) ByEmail(email string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.findLocked(s.byEmail, s.lookupKey("email", strings.ToLower(email)))
}

func (s *MemorySessionIndex) ByIdPSession(idpSession string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.findLocked(s.byIdP, s.lookupKey("idp", idpSession))
}

// ownersOfIdPSession are the people (by person, else by address) whose
// sessions are filed under a provider session.
func (s *MemorySessionIndex) ownersOfIdPSession(idpSession string) (persons, emails []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[string]bool{}
	for slot := range s.byIdP[s.lookupKey("idp", idpSession)] {
		value, ok := s.sessions[slot]
		if !ok {
			continue
		}
		record, err := s.seal.open(slot, value.box)
		if err != nil {
			continue
		}
		switch {
		case record.Person != "" && !seen["p\x00"+record.Person]:
			seen["p\x00"+record.Person] = true
			persons = append(persons, record.Person)
		case record.Person == "" && record.Email != "" && !seen["e\x00"+record.Email]:
			seen["e\x00"+record.Email] = true
			emails = append(emails, record.Email)
		}
	}
	return persons, emails
}

// createdBy keeps the local ids of sessions created at or before cutoff. A
// session whose creation time is not known counts as created before.
func (s *MemorySessionIndex) createdBy(localIDs []string, cutoff time.Time) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, id := range localIDs {
		value, ok := s.sessions[s.seal.slot("local\x00"+id)]
		if ok && !value.createdAt.IsZero() && value.createdAt.After(cutoff) {
			continue
		}
		out = append(out, id)
	}
	return out
}

// TrackedFrom builds the index record for a SAML login.
func TrackedFrom(localID string, login *SamlLogin, subjectAttribute string, expiresAt *time.Time) SessionRecord {
	attribute := subjectAttribute
	if attribute == "" {
		attribute = DefaultSubjectAttribute
	}
	person := ""
	if values := login.Attributes[attribute]; len(values) > 0 {
		person = values[0]
	}
	email := ""
	for _, name := range mailAttributes {
		if values := login.Attributes[name]; len(values) > 0 && values[0] != "" {
			email = values[0]
			break
		}
	}
	if email == "" && login.NameIDFormat == emailNameID {
		email = login.NameID
	}
	when := expiresAt
	if when == nil {
		when = login.SessionNotOnOrAfter
	}
	return SessionRecord{LocalID: localID, Person: person, Email: email, IdPSession: login.SessionIndex, ExpiresAt: when}
}
