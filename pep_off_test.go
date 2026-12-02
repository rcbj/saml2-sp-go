// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build !iyapep

package saml

import (
	"strings"
	"testing"
)

// Without the iyapep tag a pep section is refused at load, with a message
// naming the tag, and a configuration without one works and links no PEP.
func TestAPepSectionWithoutTheTagIsRefused(t *testing.T) {
	_, err := Create(testConfig(map[string]any{
		"pep": map[string]any{"name": "pep-saml-demo", "assertionKey": "/nowhere/pep.pem"},
	}, ""), "", nil)
	if err == nil || !strings.Contains(err.Error(), "-tags iyapep") {
		t.Fatalf("a pep section was not refused: %v", err)
	}
	sp := mustSP(t, nil, "")
	if sp.pep != nil {
		t.Fatal("a build without the tag holds a PEP")
	}
	sp.StopPep()
}
