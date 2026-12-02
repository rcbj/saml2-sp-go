// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build iyapep

package saml

import (
	"errors"
	"sort"
	"strings"

	"github.com/rcbj/iya-pep-go"
)

var amrAttributes = []string{
	"amr",
	"http://schemas.microsoft.com/claims/authnmethodsreferences",
}

func pepDetail(err error) string {
	var packed *pep.PepException
	if errors.As(err, &packed) && packed.Detail() != "" {
		return packed.Detail()
	}
	if err == nil {
		return ""
	}
	return err.Error()
}

func sameThumbprint(pemText, thumbprint string) bool {
	if pemText == "" || thumbprint == "" {
		return false
	}
	got, ok := pep.PEMThumbprint(pemText)
	return ok && got == thumbprint
}

// pepGuard is iya-pep-go's PEP as embeddedPEP (pep_hook.go).
type pepGuard struct{ p *pep.Pep }

// guardOf is nil, not a nil *pepGuard, for no PEP.
func guardOf(embedded *pep.Pep) embeddedPEP {
	if embedded == nil {
		return nil
	}
	return &pepGuard{p: embedded}
}

func (g *pepGuard) Stop() { g.p.Stop() }

func (g *pepGuard) sharesKey(pemText string) bool {
	return sameThumbprint(pemText, g.p.KeyThumbprint())
}

func (g *pepGuard) wantsEvents() bool {
	cfg := g.p.Config()
	if cfg == nil {
		return false
	}
	return cfg.Mode == pep.ModeLocal || cfg.PermitCacheMS > 0
}

func (g *pepGuard) application() string {
	cfg := g.p.Config()
	if cfg == nil {
		return ""
	}
	return cfg.Application
}

func (g *pepGuard) onPolicyEvent(payload map[string]any) { g.p.OnPolicyEventMap(payload) }

func (g *pepGuard) setEventStream(state string) {
	stream := pep.EventStream(state)
	g.p.SetEventStream(&stream)
}

// startPep builds and starts the embedded PEP once the IdP entityID is known.
// An unreachable service is retried on the PEP's own thread.
func (sp *ServiceProvider) startPep() error {
	section := sp.Config.Pep
	if len(section) == 0 {
		return nil
	}
	entity := ""
	if meta := sp.Idp(); meta != nil {
		entity = meta.EntityID
	}
	cfg, err := new(pep.PepConfig).FromMap(section, entity, sp.Config.EntityID)
	if err != nil {
		detail := pepDetail(err)
		if _, present := section["pdpUrl"]; !present && strings.HasPrefix(detail, "pep.pdpUrl") {
			detail += ": the identity provider's entityID is not iya-sts's URL, " +
				"so name the service in pep.pdpUrl"
		}
		return errCode("config", detail)
	}
	embedded, err := pep.Create(cfg)
	if err != nil {
		return errCode("config", pepDetail(err))
	}
	thumb := embedded.KeyThumbprint()
	if sameThumbprint(sp.Config.PrivateKeyPEM, thumb) {
		return errCode("config", "pep.assertionKey is the service provider's privateKey "+
			"(its signing, decryption and TLS client key); the PEP needs a key of its own")
	}
	if sp.Config.SsfClientKey != "" && sameThumbprint(sp.Config.SsfClientKey, thumb) {
		return errCode("config", "pep.assertionKey is ssf.clientKey "+
			"(the Shared Signals receiver's TLS client key); the PEP needs a key of its own")
	}
	if err := embedded.Start(); err != nil {
		embedded.Stop()
		return errCode("config", pepDetail(err))
	}
	sp.pep = &pepGuard{p: embedded}
	return nil
}

// Pep is the embedded PEP when the configuration has a pep section.
func (sp *ServiceProvider) Pep() *pep.Pep {
	if sp == nil || sp.pep == nil {
		return nil
	}
	guard, ok := sp.pep.(*pepGuard)
	if !ok {
		return nil
	}
	return guard.p
}

// SetPep attaches the embedded PEP to the receiver. Policy events are wired
// when Start runs, and only when the PEP wants them.
func (r *SignalsReceiver) SetPep(embedded *pep.Pep) *SignalsReceiver {
	r.pep = guardOf(embedded)
	return r
}

// Decide is one access for a validated sign-in. No section means Unavailable.
func (sp *ServiceProvider) Decide(login *SamlLogin, access pep.Access) pep.Decision {
	embedded := sp.Pep()
	if embedded == nil {
		return pep.Unavailable("no pep section is configured")
	}
	if login == nil {
		login = &SamlLogin{}
	}
	subject, err := subjectOf(login)
	if err != nil {
		return pep.Unavailable("the sign-in's attributes cannot be sent: " + err.Error())
	}
	return embedded.Decide(subject, access)
}

// DecideSession is Decide for localID. A session that ended is denied
// without asking the engine.
func (sp *ServiceProvider) DecideSession(
	index *MemorySessionIndex, localID string, login *SamlLogin, access pep.Access,
) pep.Decision {
	if index == nil || localID == "" || !index.Contains(localID) {
		return pep.Deny("no signed-in session")
	}
	return sp.Decide(login, access)
}

func subjectOf(login *SamlLogin) (pep.Subject, error) {
	subjectID := login.Username()
	if subjectID == "" {
		subjectID = login.NameID
	}
	properties := map[string]any{}
	names := make([]string, 0, len(login.Attributes))
	for name, values := range login.Attributes {
		names = append(names, name)
		properties[name] = attributeValue(values)
	}
	// In name order, so that when two attributes share a friendly name the
	// same one wins every time.
	sort.Strings(names)
	for _, name := range names {
		values := login.Attributes[name]
		label := ""
		if login.AttributeFriendlyNames != nil {
			label = login.AttributeFriendlyNames[name]
		}
		if _, taken := properties[label]; label != "" && !taken {
			properties[label] = attributeValue(values)
		}
	}
	for _, name := range amrAttributes {
		values, ok := login.Attributes[name]
		if !ok {
			continue
		}
		properties["amr"] = append([]string{}, values...)
		break
	}
	if login.AuthnContextClassRef != "" {
		properties["acr"] = login.AuthnContextClassRef
	}
	if !login.AuthnInstant.IsZero() && login.AuthnInstant.Unix() > 0 {
		properties["auth_time"] = login.AuthnInstant.Unix()
	}
	return pep.Subject{}.UserOf(subjectID, properties)
}

// attributeValue is one value as a string and several (or none) as a list.
func attributeValue(values []string) any {
	if len(values) == 1 {
		return values[0]
	}
	return append([]string{}, values...)
}

// StatusMap is pep.Status for a health page. It holds no secret.
func StatusMap(embedded *pep.Pep) map[string]any {
	if embedded == nil {
		return map[string]any{"running": false, "lastError": "no pep section is configured"}
	}
	status := embedded.Status()
	return map[string]any{
		"name":                       status.Name,
		"mode":                       status.Mode.AsString(),
		"application":                status.Application,
		"registered":                 status.Registered,
		"running":                    status.Running,
		"holdsPolicy":                status.HoldsPolicy,
		"policyCount":                status.PolicyCount,
		"syncToken":                  status.SyncToken,
		"decisions":                  status.Decisions,
		"allowed":                    status.Allowed,
		"refused":                    status.Refused,
		"unavailable":                status.Unavailable,
		"undischargeable":            status.Undischargeable,
		"recordsQueued":              status.RecordsQueued,
		"keyThumbprint":              status.KeyThumbprint,
		"lastError":                  status.LastError,
		"pdpUrl":                     status.PDPURL,
		"protocolVersion":            status.ProtocolVersion,
		"eventStream":                status.EventStream.AsString(),
		"uptime":                     millis(status.Uptime),
		"sincePolicyUpdate":          millis(status.SincePolicyUpdate),
		"sinceLastPull":              millis(status.SinceLastPull),
		"untilNextPull":              millis(status.UntilNextPull),
		"sinceLastHeartbeat":         millis(status.SinceLastHeartbeat),
		"untilNextHeartbeat":         millis(status.UntilNextHeartbeat),
		"sinceLastEvent":             millis(status.SinceLastEvent),
		"catalogueToken":             status.CatalogueToken,
		"catalogueSubjectProperties": status.CatalogueSubjectProperties,
		"pulls":                      status.Pulls,
		"pullsChanged":               status.PullsChanged,
		"pullFailures":               status.PullFailures,
		"heartbeats":                 status.Heartbeats,
		"heartbeatFailures":          status.HeartbeatFailures,
		"registrations":              status.Registrations,
		"eventsReceived":             status.EventsReceived,
		"eventsIgnored":              status.EventsIgnored,
		"recordsShipped":             status.RecordsShipped,
		"recordsDropped":             status.RecordsDropped,
		"permitCacheEntries":         status.PermitCacheEntries,
		"permitCacheHits":            status.PermitCacheHits,
		"meanDecisionMicros":         status.MeanDecisionMicros,
		"maxDecisionMicros":          status.MaxDecisionMicros,
	}
}

func millis(value *int64) any {
	if value == nil {
		return nil
	}
	return *value
}
