// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package saml

// The embedded iya-sts PEP is OPTIONAL (rcbj/iya-sts#1206). It is compiled
// only with the build tag iyapep, which is what links
// github.com/rcbj/iya-pep-go: pep.go holds it, and pep_off.go refuses a pep
// section in a build without it, as the Rust library refuses one without
// its `pep` feature. This file is what the rest of the library sees of it,
// so nothing outside pep.go names the package.

// pepTag is the build tag that compiles the embedded PEP.
const pepTag = "iyapep"

// policiesChangedEvent is the Shared Signals event that tells the PEP its
// policies changed (iya-pep-go's pep.PoliciesChangedEvent; pep_test.go
// holds the two equal).
const policiesChangedEvent = "urn:iya:sts:secevent:event-type:pep-policies-changed"

// What the host's signal stream can do for the PEP (iya-pep-go's
// pep.EventStream values).
const (
	pepStreamRequested = "requested"
	pepStreamExcluded  = "excluded"
	pepStreamDown      = "down"
)

// embeddedPEP is the PEP as the service provider and the signals receiver
// use it.
type embeddedPEP interface {
	Stop()
	// sharesKey: pemText is the PEP's assertion key (by RFC 7638 thumbprint).
	sharesKey(pemText string) bool
	// wantsEvents: local mode, or a central Permit cache, is helped by
	// pep-policies-changed.
	wantsEvents() bool
	// application is the application the PEP is bound to.
	application() string
	onPolicyEvent(payload map[string]any)
	setEventStream(state string)
}

// Username attributes, in order. The Microsoft claim is AD FS.
var usernameAttributes = []string{
	"username",
	"preferred_username",
	"urn:oid:0.9.2342.19200300.100.1.1",
	"uid",
	"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
}

// Username is the first non-empty username attribute, or empty.
func (l *SamlLogin) Username() string {
	if l == nil {
		return ""
	}
	for _, name := range usernameAttributes {
		for _, value := range l.Attributes[name] {
			if value != "" {
				return value
			}
		}
	}
	return ""
}

// StopPep stops the embedded PEP. It is safe when none was started.
func (sp *ServiceProvider) StopPep() {
	if sp == nil || sp.pep == nil {
		return
	}
	sp.pep.Stop()
}
