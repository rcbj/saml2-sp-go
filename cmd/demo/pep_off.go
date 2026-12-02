// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build !iyapep

package main

import (
	"net/http"

	saml "github.com/rcbj/saml2-sp-go"
)

// A demo built without the iyapep tag has no PEP: its protected pages are
// 403, and a pep section in its configuration is refused at load.

func attachPep(*saml.SignalsReceiver, *saml.ServiceProvider) {}

func pepStatusOf(*saml.ServiceProvider) map[string]any {
	return map[string]any{"running": false, "lastError": "this build has no embedded PEP (build with -tags iyapep)"}
}

func pepObject(*saml.ServiceProvider) any { return nil }

func decideAccess(*saml.ServiceProvider, *saml.SignalsReceiver, string, *saml.SamlLogin,
	string, string, string) (string, string, int) {
	return "Forbidden", `<h1>No decision</h1><p class="problem">This build has no embedded PEP.</p>`, http.StatusForbidden
}
