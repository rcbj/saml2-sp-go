// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rcbj/saml2-sp-go"
)

func TestMetadataIgnoresAMissingSsfClient(t *testing.T) {
	dir := t.TempDir()
	pair, err := saml.CreateSelfSignedKeyPair("sp", 1, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sp.key"), []byte(pair.PrivateKeyPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sp.crt"), []byte(pair.CertificatePEM), 0o644); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, "saml.json")
	raw, err := json.Marshal(map[string]any{
		"entityId":    "http://localhost:3000/saml/metadata",
		"acsUrl":      "http://localhost:3000/saml/acs",
		"privateKey":  "sp.key",
		"certificate": "sp.crt",
		"idpMetadata": "https://idp.example/metadata",
		"ssf": map[string]any{
			"clientKey":         "generated/missing.key",
			"clientCertificate": "generated/missing.crt",
			"pollIntervalMs":    3000,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "sp-metadata.xml")
	if err := writeMetadata(map[string]string{"config": config, "out": out}); err != nil {
		t.Fatal(err)
	}
	xml, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(xml), "EntityDescriptor") {
		t.Fatalf("metadata: %s", xml)
	}
	saved, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(saved, &parsed); err != nil {
		t.Fatal(err)
	}
	ssf, _ := parsed["ssf"].(map[string]any)
	if ssf["pollIntervalMs"] != float64(3000) {
		t.Fatalf("ssf: %v", parsed["ssf"])
	}
}
