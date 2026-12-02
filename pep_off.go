// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build !iyapep

package saml

// pepMissingMessage refuses a pep section in a build without the embedded
// PEP, and says how to get one.
const pepMissingMessage = "pep is configured, and this build has no embedded PEP: build with -tags " +
	pepTag + " (github.com/rcbj/iya-pep-go)"

// startPep: without the iyapep tag a pep section is refused at load, never
// ignored, because ignoring it would leave the routes it guards open.
func (sp *ServiceProvider) startPep() error {
	if len(sp.Config.Pep) == 0 {
		return nil
	}
	return errCode("config", pepMissingMessage)
}
