// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package saml

import (
	"sync"
	"time"
)

// MemoryReplayCache remembers which assertions have been accepted, keyed by
// an HMAC of the assertion id under a random key made with the cache, never
// by the id itself.
type MemoryReplayCache struct {
	mu      sync.Mutex
	entries map[string]int64
	max     int
	seal    *recordSealer
}

func NewMemoryReplayCache(maxEntries int) *MemoryReplayCache {
	if maxEntries <= 0 {
		maxEntries = 10000
	}
	seal, err := newRecordSealer("saml-replay")
	if err != nil {
		// crypto/rand does not fail on any platform Go supports.
		panic("saml: no random replay key: " + err.Error())
	}
	return &MemoryReplayCache{entries: map[string]int64{}, max: maxEntries, seal: seal}
}

// CheckAndRecord reports whether assertionID was already accepted.
func (c *MemoryReplayCache) CheckAndRecord(assertionID string, expiresAt time.Time) (bool, error) {
	now := time.Now().UTC().UnixMilli()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seal == nil {
		seal, err := newRecordSealer("saml-replay")
		if err != nil {
			return false, errCode("replay", "the replay cache could not be keyed")
		}
		c.seal = seal
		if c.entries == nil {
			c.entries = map[string]int64{}
		}
	}
	key := c.seal.slot(assertionID)
	if until, ok := c.entries[key]; ok && until > now {
		return true, nil
	}
	if len(c.entries) >= c.max {
		for k, v := range c.entries {
			if v <= now {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= c.max {
			return false, errCode("replay", "the replay cache holds "+itoa(c.max)+" live assertions and cannot record another")
		}
	}
	c.entries[key] = expiresAt.UTC().UnixMilli()
	return false, nil
}
