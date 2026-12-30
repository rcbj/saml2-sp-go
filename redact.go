// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package saml

import (
	"fmt"
	"time"
)

// Redaction: the configuration holds the signing and decryption keys, the
// Shared Signals client key and the PEP section; fmt prints it, and the
// service provider that holds it, as names only, whatever the verb (%v,
// %+v, %#v, %s, %q). The in-memory tables print as [redacted].

const redacted = "[redacted]"

func (c *Config) String() string {
	if c == nil {
		return "saml.Config(nil)"
	}
	return "saml.Config{EntityID:" + c.EntityID + " AcsURL:" + c.AcsURL + " IdpEntityID:" + c.IdpEntityID + " keys:" + redacted + "}"
}

func (c *Config) GoString() string { return c.String() }

func (c *Config) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(c.String())) }

func (sp *ServiceProvider) String() string {
	if sp == nil {
		return "saml.ServiceProvider(nil)"
	}
	return "saml.ServiceProvider{" + sp.Config.String() + "}"
}

func (sp *ServiceProvider) GoString() string { return sp.String() }

func (sp *ServiceProvider) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(sp.String())) }

func (c *MemoryReplayCache) String() string { return "saml.MemoryReplayCache{" + redacted + "}" }

func (c *MemoryReplayCache) GoString() string { return c.String() }

func (c *MemoryReplayCache) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(c.String())) }

// String, GoString and Format print a SessionRecord with its identifiers
// redacted; only the expiry is shown.
func (r SessionRecord) String() string {
	expires := "none"
	if r.ExpiresAt != nil {
		expires = r.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return "saml.SessionRecord{LocalID:" + redacted + " Person:" + redacted +
		" Email:" + redacted + " IdPSession:" + redacted + " ExpiresAt:" + expires + "}"
}

func (r SessionRecord) GoString() string { return r.String() }

func (r SessionRecord) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(r.String())) }
