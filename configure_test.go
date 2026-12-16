// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package saml

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestConfigureScriptSignals(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "saml.json")
	if err := os.WriteFile(base, []byte(`{
		"entityId": "http://localhost:3000/saml/metadata",
		"acsUrl": "http://localhost:3000/saml/acs",
		"privateKey": "generated/sp.key",
		"certificate": "generated/sp.crt",
		"idpMetadata": "generated/idp-metadata.xml",
		"idpCa": "generated/idp-ca.pem"
	}`), 0o644); err != nil {
		t.Fatal(err)
	}
	script := `import importlib.util, json, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("configure_iya_sts", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
folder = Path(sys.argv[2])
raw = json.loads((folder / "saml.json").read_text())
with_ssf = folder / "saml-ssf.json"
with_ssf.write_text(json.dumps({**raw, "ssf": {"transmitter": "https://localhost:8081"}}))
files = mod.files_of(str(with_ssf))
assert files.ssf_transmitter == "https://localhost:8081", files.ssf_transmitter
calls = mod.ssf_calls(files, "https://localhost:8081")
paths = [call["path"].replace("https://localhost:8081/admin-api", "") for call in calls]
assert paths == ["/applications/add", "/roles/add-member"], paths
assert calls[0]["body"] == {"application": "http://localhost:3000/saml/metadata", "attribute": "oauthAllowedScope", "value": "ssf.manage"}
assert calls[1]["body"] == {"role": "SSF_MANAGE", "kind": "application", "member": "http://localhost:3000/saml/metadata"}
planned = mod.plan_for(files, "https://localhost:8081", "", "x")
assert any(call["path"].endswith("/applications/issue-tls-client-certificate") for call in planned), planned
assert not any(call["path"].endswith("/applications/add-certificate") for call in planned), planned
plain = mod.files_of(str(folder / "saml.json"))
plain_plan = mod.plan_for(plain, "https://localhost:8081", "", "x")
assert not any(call["path"].endswith("/applications/add-certificate") for call in plain_plan)
assert not any(call["path"].endswith("/applications/issue-tls-client-certificate") for call in plain_plan)
lines = mod.pep_plan(files, "https://localhost:8081", mod.PEP_NAME, "local")
assert any("issue-pep-credential" in line for line in lines), lines
assert any("subject.acr" in line and "urn:example:acr" in line for line in lines), lines
key = folder / "pep-key.pem"
mod.make_pep_key(key)
csr = mod.pep_csr(key, mod.PEP_NAME)
csr_path = folder / "pep.csr"
csr_path.write_text(csr)
import subprocess
subject = subprocess.check_output(["openssl", "req", "-in", str(csr_path), "-noout", "-subject"], text=True)
assert mod.PEP_NAME == "pep-saml2-sp-go-demo" and mod.PEP_NAME in subject, subject
assert "localhost" not in subject.lower(), subject
off = folder / "saml-signals-off.json"
off.write_text(json.dumps({**raw, "signals": False, "ssf": {"transmitter": "https://localhost:8081"}}))
files = mod.files_of(str(off))
assert files.ssf_transmitter is None
assert files.entity_id == "http://localhost:3000/saml/metadata"
import re
def re_path(path):
    return re.search(r"/applications/add$|/roles/add-member|/tls/trust/add|/applications/add-certificate", path) is not None
assert not any(re_path(call["path"]) for call in mod.plan_for(files, "https://localhost:8081", "", "x"))
bare = folder / "saml-signals-off-no-tx.json"
bare.write_text(json.dumps({**raw, "signals": False, "ssf": {}}))
assert mod.files_of(str(bare)).ssf_transmitter is None
bad = folder / "saml-signals-bad.json"
bad.write_text(json.dumps({**raw, "signals": "no", "ssf": {"transmitter": "https://localhost:8081"}}))
try:
    mod.files_of(str(bad))
except SystemExit as err:
    assert "signals must be true or false" in str(err)
else:
    raise SystemExit("signals no was accepted")
`
	cmd := exec.Command("python3", "-c", script, "scripts/configure_iya_sts.py", dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// TestConfigureScriptTransactionIdentifiers runs the install script's Iya-Transaction-ID unit
// tests (scripts/test_admin_transactions.py) against a stubbed HTTP layer.
func TestConfigureScriptTransactionIdentifiers(t *testing.T) {
	cmd := exec.Command("python3", "-m", "unittest", "-v", "test_admin_transactions")
	cmd.Dir = "scripts"
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
