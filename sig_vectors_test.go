// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package saml

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The interop vectors in testdata/sig-interop were signed by iya-sts (see the
// README there). JWS vectors go through the Security Event Token receiver
// (VerifyCompactJWS); XML vectors through verifySigned, the check every signed
// SAML Response and Assertion passes.

type jwsVector struct {
	file      string
	Alg       string `json:"alg"`
	Variant   string `json:"variant"`
	Token     string `json:"token"`
	Expect    string `json:"expect"`
	Payload   map[string]any
	JWKS      struct{ Keys []map[string]any } `json:"jwks"`
	Composite *struct {
		Label    string `json:"label"`
		MHex     string `json:"message_representative_hex"`
		MLDSA    string `json:"ml_dsa"`
		Prehash  string `json:"prehash"`
		Trad     string `json:"traditional"`
		SplitSig any    `json:"signature_split"`
	} `json:"composite"`
}

func loadJWSVectors(t *testing.T) []jwsVector {
	t.Helper()
	dir := filepath.Join("testdata", "sig-interop")
	raw, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	var index struct {
		Vectors []struct {
			File string `json:"file"`
			Kind string `json:"kind"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &index); err != nil {
		t.Fatal(err)
	}
	var out []jwsVector
	for _, entry := range index.Vectors {
		if entry.Kind != "jws" {
			continue
		}
		body, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(entry.File)))
		if err != nil {
			t.Fatal(err)
		}
		var v jwsVector
		if err := json.Unmarshal(body, &v); err != nil {
			t.Fatalf("%s: %v", entry.File, err)
		}
		v.file = entry.File
		out = append(out, v)
	}
	if len(out) < 100 {
		t.Fatalf("only %d JWS vectors were found", len(out))
	}
	return out
}

func onList(list []string, alg string) bool {
	for _, item := range list {
		if item == alg {
			return true
		}
	}
	return false
}

func TestInteropVectorsThroughTheSETReceiver(t *testing.T) {
	for _, v := range loadJWSVectors(t) {
		t.Run(v.file, func(t *testing.T) {
			_, payload, err := VerifyCompactJWS(v.Token, v.JWKS.Keys)
			switch {
			case !onList(supportedJWSAlgs, v.Alg):
				// HMAC: a Security Event Token is never verified with a shared secret.
				if err == nil || !strings.Contains(err.Error(), "which this receiver does not verify") {
					t.Fatalf("%s should be refused as an algorithm, got %v", v.Alg, err)
				}
			case v.Expect == "valid":
				if err != nil {
					t.Fatalf("a valid %s vector was refused: %v", v.Alg, err)
				}
				if payload["jti"] != v.Payload["jti"] {
					t.Fatalf("payload jti %v, want %v", payload["jti"], v.Payload["jti"])
				}
			default:
				if err == nil {
					t.Fatalf("an invalid %s vector verified", v.Alg)
				}
				if !strings.Contains(err.Error(), "does not verify against the transmitter's keys") {
					t.Fatalf("an invalid %s vector failed with %v, not the signature error", v.Alg, err)
				}
			}
		})
	}
}

func TestEveryListedJWSAlgorithmHasAPassingVector(t *testing.T) {
	passed := map[string]bool{}
	for _, v := range loadJWSVectors(t) {
		if v.Expect != "valid" {
			continue
		}
		if _, _, err := VerifyCompactJWS(v.Token, v.JWKS.Keys); err == nil {
			passed[v.Alg+"/"+v.Variant] = true
			passed[v.Alg] = true
		}
	}
	// iya-sts never signs a JWS with the RFC 9864 name Ed25519; prove it here.
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	header := b64e([]byte(`{"alg":"Ed25519","kid":"fs"}`))
	body := b64e([]byte(`{"jti":"fully-specified"}`))
	token := header + "." + body + "." + b64e(ed25519.Sign(private, []byte(header+"."+body)))
	jwk := map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": "fs", "x": b64e(public)}
	if _, _, err := VerifyCompactJWS(token, []map[string]any{jwk}); err == nil {
		passed["Ed25519"] = true
	}
	for _, alg := range supportedJWSAlgs {
		if !passed[alg] {
			t.Errorf("%s is on the allow-list but no vector for it verifies", alg)
		}
	}
	for alg := range jwsAlgs {
		if !passed[alg] {
			t.Errorf("%s is in jwsAlgs but no vector for it verifies", alg)
		}
	}
	for _, variant := range []string{"EdDSA/ed25519", "EdDSA/ed448"} {
		if !passed[variant] {
			t.Errorf("%s does not verify", variant)
		}
	}
}

type xmlVector struct {
	file          string
	Method        string `json:"method"`
	MethodURI     string `json:"method_uri"`
	SignedElement string `json:"signed_element"`
	CertPEM       string `json:"certificate_pem"`
	Assertion     string `json:"assertion_xml"`
	Response      string `json:"response_xml"`
	Expect        string `json:"expect"`
}

func loadXMLVectors(t *testing.T) []xmlVector {
	t.Helper()
	dir := filepath.Join("testdata", "sig-interop")
	raw, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	var index struct {
		Vectors []struct {
			File string `json:"file"`
			Kind string `json:"kind"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &index); err != nil {
		t.Fatal(err)
	}
	var out []xmlVector
	for _, entry := range index.Vectors {
		if entry.Kind != "xml" {
			continue
		}
		body, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(entry.File)))
		if err != nil {
			t.Fatal(err)
		}
		var v xmlVector
		if err := json.Unmarshal(body, &v); err != nil {
			t.Fatalf("%s: %v", entry.File, err)
		}
		v.file = entry.File
		out = append(out, v)
	}
	if len(out) < 30 {
		t.Fatalf("only %d XML vectors were found", len(out))
	}
	return out
}

func verifyXMLVector(t *testing.T, v xmlVector) error {
	t.Helper()
	// The certificate is read the way metadata and configuration read it.
	cert, err := loadCertificate(v.CertPEM)
	if err != nil {
		t.Fatalf("%s: the certificate does not load: %v", v.file, err)
	}
	text := v.Assertion
	if v.SignedElement == "Response" {
		text = v.Response
	}
	root, err := parseXML(text, "the vector")
	if err != nil {
		t.Fatalf("%s: %v", v.file, err)
	}
	_, err = verifySigned(root, []*x509.Certificate{cert}, "the assertion")
	return err
}

func TestInteropXMLVectors(t *testing.T) {
	for _, v := range loadXMLVectors(t) {
		t.Run(v.file, func(t *testing.T) {
			err := verifyXMLVector(t, v)
			if v.Expect == "valid" {
				if err != nil {
					t.Fatalf("a valid %s signature was refused: %v", v.Method, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("an invalid %s signature verified", v.Method)
			}
			if !strings.Contains(err.Error(), "does not verify against the identity provider's certificate") {
				t.Fatalf("an invalid %s signature failed with %v, not the signature error", v.Method, err)
			}
		})
	}
}

func TestEveryAcceptedXMLSignatureMethodHasAPassingVector(t *testing.T) {
	passed := map[string]bool{}
	for _, v := range loadXMLVectors(t) {
		if v.Expect == "valid" && verifyXMLVector(t, v) == nil {
			passed[v.MethodURI] = true
		}
	}
	for uri := range xmlSignatureMethods {
		if !passed[uri] {
			t.Errorf("%s is accepted but no vector for it verifies", uri)
		}
	}
	if len(xmlSignatureMethodURIs) != len(xmlSignatureMethods) {
		t.Fatal("xmlSignatureMethodURIs and xmlSignatureMethods differ")
	}
}

// An ECDSA SignatureValue may also be DER (iya-sts accepts it; XML Signature
// 1.1 says raw r || s), and an ECDSA key on a curve below P-256 is refused.
func TestXMLECDSAAcceptsDERAndRefusesWeakCurves(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{PublicKey: &key.PublicKey}
	signed := []byte("<SignedInfo/>")
	digest := sigSum256(signed)
	der, err := ecdsa.SignASN1(rand.Reader, key, digest)
	if err != nil {
		t.Fatal(err)
	}
	if !verifyXMLSignatureValue(xmlECDSASHA256, cert, signed, der) {
		t.Fatal("a DER ECDSA SignatureValue was refused")
	}
	if verifyXMLSignatureValue(xmlECDSASHA256, cert, []byte("<other/>"), der) {
		t.Fatal("a DER ECDSA SignatureValue verified other octets")
	}
	weak, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	weakDER, _ := ecdsa.SignASN1(rand.Reader, weak, digest)
	if verifyXMLSignatureValue(xmlECDSASHA256, &x509.Certificate{PublicKey: &weak.PublicKey}, signed, weakDER) {
		t.Fatal("a P-224 key was accepted")
	}
}

func TestCompositeMessageRepresentativeMatchesVectors(t *testing.T) {
	count := 0
	for _, v := range loadJWSVectors(t) {
		if v.Composite == nil || v.Composite.MHex == "" {
			continue
		}
		parts := strings.Split(v.Token, ".")
		got := hex.EncodeToString(compositeMessageFor(v.Alg, []byte(parts[0]+"."+parts[1])))
		if got != strings.ToLower(v.Composite.MHex) {
			t.Errorf("%s: M' differs from the vector's", v.file)
		}
		count++
	}
	if count < 7 {
		t.Fatalf("only %d composite vectors carry M'", count)
	}
}

func vectorByFile(t *testing.T, name string) jwsVector {
	t.Helper()
	for _, v := range loadJWSVectors(t) {
		if v.file == "jws/"+name {
			return v
		}
	}
	t.Fatalf("no vector %s", name)
	return jwsVector{}
}

func cloneKey(key map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range key {
		out[k] = v
	}
	return out
}

func TestTheKeyMustFitTheAlgorithm(t *testing.T) {
	// An AKP key bound to another algorithm is not used.
	v := vectorByFile(t, "ML-DSA-44.json")
	key := cloneKey(v.JWKS.Keys[0])
	key["alg"] = "ML-DSA-65"
	if _, _, err := VerifyCompactJWS(v.Token, []map[string]any{key}); err == nil || !strings.Contains(err.Error(), "no AKP signing key") {
		t.Fatalf("an ML-DSA-65 key verified an ML-DSA-44 token: %v", err)
	}
	// An AKP key without alg is not used either (RFC 9964 requires it).
	delete(key, "alg")
	if _, _, err := VerifyCompactJWS(v.Token, []map[string]any{key}); err == nil {
		t.Fatal("an AKP key without alg was used")
	}
	// EdDSA runs the curve the key names: an Ed448 key labelled Ed25519 fails.
	v = vectorByFile(t, "EdDSA-ed448.json")
	key = cloneKey(v.JWKS.Keys[0])
	key["crv"] = "Ed25519"
	if _, _, err := VerifyCompactJWS(v.Token, []map[string]any{key}); err == nil {
		t.Fatal("an Ed448 key labelled Ed25519 verified")
	}
	// The fully specified Ed25519 name never runs Ed448.
	v = vectorByFile(t, "EdDSA-ed448.json")
	key = cloneKey(v.JWKS.Keys[0])
	delete(key, "alg")
	if verifyJWS(mustKey(t, key), "Ed25519", jwsAlgs["Ed25519"], []byte("x"), make([]byte, 114)) {
		t.Fatal("Ed25519 ran on an Ed448 key")
	}
	// ES256K needs a secp256k1 key, and ES256 a P-256 one.
	v = vectorByFile(t, "ES256K.json")
	key = cloneKey(v.JWKS.Keys[0])
	key["crv"] = "P-256"
	if _, _, err := VerifyCompactJWS(v.Token, []map[string]any{key}); err == nil {
		t.Fatal("an ES256K token verified with a key labelled P-256")
	}
}

func mustKey(t *testing.T, jwk map[string]any) any {
	t.Helper()
	key, err := keyForJWK(jwk)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func b64e(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

// The HTTP-Redirect binding's SigAlg takes the same methods: an ECDSA
// signature over the query (raw r || s) verifies, and a changed query does not.
func TestRedirectBindingVerifiesECDSA(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{PublicKey: &key.PublicKey}
	deflated, err := deflateRaw([]byte(`<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r"/>`))
	if err != nil {
		t.Fatal(err)
	}
	signed := "SAMLRequest=" + uriEscape(base64.StdEncoding.EncodeToString(deflated)) + "&SigAlg=" + uriEscape(xmlECDSASHA256)
	r, s, err := ecdsa.Sign(rand.Reader, key, sigSum256([]byte(signed)))
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	query := signed + "&Signature=" + uriEscape(base64.StdEncoding.EncodeToString(raw))
	message, err := readRedirect(query, "SAMLRequest", []*x509.Certificate{cert})
	if err != nil || !message.Signed {
		t.Fatalf("an ECDSA redirect signature was refused: %v", err)
	}
	other := strings.Replace(query, "SigAlg=", "RelayState=x&SigAlg=", 1)
	if _, err := readRedirect(other, "SAMLRequest", []*x509.Certificate{cert}); err == nil {
		t.Fatal("a changed query verified")
	}
}

// SPEC finding 1: iya-sts's ECDSA signer lists only the enveloped-signature
// Transform, so the reference is inclusive Canonical XML 1.0, which carries the
// namespaces in scope from the enclosing element. Inside a Response that
// declares xmlns:samlp the digest therefore no longer matches, while the
// RSA-signed assertion (exclusive c14n listed) still verifies. Exclusive c14n
// is never assumed.
func TestEmbeddedAssertionUsesTheListedCanonicalization(t *testing.T) {
	for method, want := range map[string]bool{"rsa-sha256": true, "ecdsa-sha256": false} {
		var v xmlVector
		for _, candidate := range loadXMLVectors(t) {
			if candidate.file == "xml/"+method+".json" {
				v = candidate
			}
		}
		cert, err := loadCertificate(v.CertPEM)
		if err != nil {
			t.Fatal(err)
		}
		wrapped := `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_outer">` + v.Assertion + `</samlp:Response>`
		root, err := parseXML(wrapped, "the vector")
		if err != nil {
			t.Fatal(err)
		}
		_, err = verifySigned(root.ChildElements()[0], []*x509.Certificate{cert}, "the assertion")
		if (err == nil) != want {
			t.Fatalf("%s embedded in a Response: verified=%v, want %v (%v)", method, err == nil, want, err)
		}
	}
}
