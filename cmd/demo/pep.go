// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build iyapep

package main

import (
	"html"

	"github.com/rcbj/iya-pep-go"
	saml "github.com/rcbj/saml2-sp-go"
)

// The demo's protected pages, with the embedded PEP compiled in (the iyapep
// build tag; the demo image builds with it). pep_off.go is the build without.

func attachPep(built *saml.SignalsReceiver, sp *saml.ServiceProvider) { built.SetPep(sp.Pep()) }

func pepStatusOf(sp *saml.ServiceProvider) map[string]any { return saml.StatusMap(sp.Pep()) }

func pepObject(sp *saml.ServiceProvider) any {
	if sp == nil || sp.Pep() == nil {
		return nil
	}
	return sp.Pep().Status()
}

// decideAccess asks the PEP and draws the answer: the page's title, its body
// and the decision's HTTP status (200 for a Permit, 403 for anything else).
func decideAccess(sp *saml.ServiceProvider, rcv *saml.SignalsReceiver, sid string, login *saml.SamlLogin,
	action, resourceType, resourceID string) (string, string, int) {
	access := pep.Access{}.Of(action, resourceType, resourceID)
	var decision pep.Decision
	if rcv != nil {
		decision = sp.DecideSession(rcv.SessionIndex(), sid, login, access)
	} else if sp.Pep() == nil {
		decision = pep.Unavailable("no pep section is configured")
	} else {
		decision = sp.Decide(login, access)
	}
	title, body := decisionBody(action, resourceType, resourceID, decision)
	return title, body, decision.HTTPStatus()
}

func decisionBody(action, resourceType, resourceID string, decision pep.Decision) (string, string) {
	kind := decision.Kind()
	why := html.EscapeString(decision.Why())
	if resourceType == "attribute-protected" {
		note := `<p><small>The policy permits read on attribute-protected when attr1 is abc123. ` +
			`The PEP asked the PIP; the value is not in the assertion.</small></p>`
		if kind == pep.KindPermit {
			return "Attribute-protected",
				`<h1>Allowed</h1><p class="notice">The PEP permitted it: your <code>attr1</code> is <code>abc123</code>.</p>` + note
		}
		if kind == pep.KindDeny {
			return "Forbidden", `<h1>Not allowed</h1><p class="problem">The PEP denied it: ` + why + `</p>` + note
		}
		return "Forbidden", `<h1>No decision</h1><p class="problem">The PEP could not decide: ` + why + `</p>`
	}
	shown := html.EscapeString(resourceID)
	act := html.EscapeString(action)
	if kind == pep.KindPermit {
		return "Order " + resourceID, `<h1>Order ` + shown + `</h1><p>The PEP permitted <code>` + act + `</code>.</p>`
	}
	if kind == pep.KindDeny {
		return "Forbidden", `<h1>Not allowed</h1><p class="problem">The PEP denied <code>` + act +
			`</code> on order ` + shown + `: ` + why + `</p>`
	}
	return "Forbidden", `<h1>No decision</h1><p class="problem">The PEP could not decide.</p>`
}
