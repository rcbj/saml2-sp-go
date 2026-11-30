// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package saml

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"

	"github.com/rcbj/iya-pep-go"
)

// Username attributes, in order. The Microsoft claim is AD FS.
var usernameAttributes = []string{
	"username",
	"preferred_username",
	"urn:oid:0.9.2342.19200300.100.1.1",
	"uid",
	"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
}

var amrAttributes = []string{
	"amr",
	"http://schemas.microsoft.com/claims/authnmethodsreferences",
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

func wantsEvents(embedded *pep.Pep) bool {
	if embedded == nil || embedded.Config() == nil {
		return false
	}
	cfg := embedded.Config()
	return strings.HasSuffix(cfg.Mode.AsString(), "local") || cfg.PermitCacheMS > 0
}

// startPep builds and starts the embedded PEP once the IdP entityID is known.
// An unreachable service is retried on the PEP's own thread.
func (sp *ServiceProvider) startPep() error {
	section := sp.Config.Pep
	if len(section) == 0 {
		return nil
	}
	raw, err := json.Marshal(section)
	if err != nil {
		return errCause("config", "pep must be an object", err)
	}
	obj, ok := pep.ParseObject(string(raw))
	if !ok {
		return errCode("config", "pep must be an object")
	}
	entity := ""
	if sp.Idp != nil {
		entity = sp.Idp.EntityID
	}
	cfg, err := (&pep.PepConfig{}).FromJSON(obj, entity, sp.Config.EntityID)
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
	sp.pep = embedded
	return nil
}

// Pep is the embedded PEP when the configuration has a pep section.
func (sp *ServiceProvider) Pep() *pep.Pep {
	if sp == nil {
		return nil
	}
	return sp.pep
}

// StopPep stops the embedded PEP. It is safe when none was started.
func (sp *ServiceProvider) StopPep() {
	if sp == nil || sp.pep == nil {
		return
	}
	sp.pep.Stop()
}

// Decide is one access for a validated sign-in. No section means Unavailable.
func (sp *ServiceProvider) Decide(login *SamlLogin, access pep.Access) pep.Decision {
	if sp == nil || sp.pep == nil {
		return pep.Unavailable("no pep section is configured")
	}
	if login == nil {
		login = &SamlLogin{}
	}
	return sp.pep.Decide(subjectOf(login), access)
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

func subjectOf(login *SamlLogin) pep.Subject {
	subjectID := login.Username()
	if subjectID == "" {
		subjectID = login.NameID
	}
	properties := pep.NewObject()
	names := make([]string, 0, len(login.Attributes))
	for name := range login.Attributes {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		properties.Set(name, attributeNode(login.Attributes[name]))
	}
	for _, name := range names {
		label := ""
		if login.AttributeFriendlyNames != nil {
			label = login.AttributeFriendlyNames[name]
		}
		if label != "" && !properties.Has(label) {
			properties.Set(label, attributeNode(login.Attributes[name]))
		}
	}
	for _, name := range amrAttributes {
		values, ok := login.Attributes[name]
		if !ok {
			continue
		}
		nodes := make([]pep.Node, 0, len(values))
		for _, value := range values {
			nodes = append(nodes, pep.StringNode(value))
		}
		properties.Set("amr", pep.ArrayNode(nodes))
		break
	}
	if login.AuthnContextClassRef != "" {
		properties.Set("acr", pep.StringNode(login.AuthnContextClassRef))
	}
	if !login.AuthnInstant.IsZero() && login.AuthnInstant.Unix() > 0 {
		properties.Set("auth_time", pep.IntNode(login.AuthnInstant.Unix()))
	}
	return pep.Subject{}.User(subjectID, properties)
}

func attributeNode(values []string) pep.Node {
	if len(values) == 0 {
		return pep.ArrayNode(nil)
	}
	if len(values) == 1 {
		return pep.StringNode(values[0])
	}
	nodes := make([]pep.Node, len(values))
	for i, value := range values {
		nodes[i] = pep.StringNode(value)
	}
	return pep.ArrayNode(nodes)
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
