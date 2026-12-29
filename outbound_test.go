// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package saml

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/beevik/etree"
)

// verifyWithJWK verifies with the library's own JWS verifier (signkeys_test.go).
func verifyWithJWK(t *testing.T, jwk map[string]any, alg string, msg, sig []byte) bool {
	t.Helper()
	key, err := keyForJWK(jwk)
	if err != nil {
		t.Fatalf("the public JWK cannot be read: %v", err)
	}
	return verifyJWS(key, alg, jwsAlgs[alg], msg, sig)
}

// writeArtifact writes one iya-sts harness input (OUTBOUND_SPEC.md section
// 11) when OUTBOUND_ARTIFACTS names a directory.
func writeArtifact(t *testing.T, name string, artifact map[string]any) {
	dir := os.Getenv("OUTBOUND_ARTIFACTS")
	if dir == "" {
		return
	}
	raw, err := json.MarshalIndent(artifact, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func xmlKeyFile(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "xml-keys", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// xmlSigningCases: every offered method and the test key that makes it.
var xmlSigningCases = []struct{ method, key string }{
	{xmlRSASHA256, "rsa-3072"}, {xmlRSASHA384, "rsa-3072"}, {xmlRSASHA512, "rsa-3072"},
	{xmlECDSASHA256, "ec-p256"}, {xmlECDSASHA384, "ec-p384"}, {xmlECDSASHA512, "ec-p521"},
	{xmlMLDSA44, "ml-dsa-44"}, {xmlMLDSA65, "ml-dsa-65"}, {xmlMLDSA87, "ml-dsa-87"},
	{xmlSLHDSASHA2128s, "slh-dsa-sha2-128s"}, {xmlSLHDSASHAKE128s, "slh-dsa-shake-128s"},
}

func testXMLSigner(t *testing.T, keyName, method string) *xmlSigner {
	t.Helper()
	key, err := parseSigningKeyPEM(xmlKeyFile(t, keyName+".key"))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := loadCertificate(xmlKeyFile(t, keyName+".crt"))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := newXMLSigner(key, cert, method)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// checkEnveloped verifies an enveloped signature: the library's verifier
// for the methods it verifies, otherwise the digest and the primitive.
func checkEnveloped(t *testing.T, signer *xmlSigner, signed string) {
	t.Helper()
	root, err := parseXML(signed, "signed")
	if err != nil {
		t.Fatal(err)
	}
	sig := children(root, nsDsig, "Signature")[0]
	signedInfo := children(sig, nsDsig, "SignedInfo")[0]
	if got := algorithmOf(signedInfo, "SignatureMethod"); got != signer.method {
		t.Fatalf("SignatureMethod %s", got)
	}
	ref := children(signedInfo, nsDsig, "Reference")[0]
	if got := algorithmOf(ref, "DigestMethod"); got != xmlSignSpecs[signer.method].digestURI {
		t.Fatalf("DigestMethod %s", got)
	}
	if _, ok := xmlSignatureMethods[signer.method]; ok {
		if _, err := verifySigned(root, []*x509.Certificate{signer.cert}, "the request"); err != nil {
			t.Fatalf("the library's verifier refused its own %s signature: %v", shortMethod(signer.method), err)
		}
		return
	}
	octets, err := canonicalize(signedInfo, excC14N, "")
	if err != nil {
		t.Fatal(err)
	}
	value, _ := base64.StdEncoding.DecodeString(textOf(children(sig, nsDsig, "SignatureValue")[0]))
	jose := xmlSignSpecs[signer.method].jose
	if !verifyWithJWK(t, publicJWKAny(signer.key, jose), jose, octets, value) {
		t.Fatalf("%s: the signature does not verify", shortMethod(signer.method))
	}
	root.RemoveChild(sig)
	reference, err := canonicalize(root, excC14N, "")
	if err != nil {
		t.Fatal(err)
	}
	h := xmlSignSpecs[signer.method].digest.New()
	h.Write(reference)
	if base64.StdEncoding.EncodeToString(h.Sum(nil)) != textOf(children(ref, nsDsig, "DigestValue")[0]) {
		t.Fatal("the DigestValue is wrong")
	}
}

// TestSignEveryOfferedXMLMethod signs an AuthnRequest (HTTP-POST and
// HTTP-Redirect) and an ArtifactResolve with every method, verifies each,
// and writes the iya-sts harness artifacts.
func TestSignEveryOfferedXMLMethod(t *testing.T) {
	seen := map[string]bool{}
	for _, tc := range xmlSigningCases {
		name := shortMethod(tc.method)
		t.Run(name, func(t *testing.T) {
			signer := testXMLSigner(t, tc.key, tc.method)
			certPEM := xmlKeyFile(t, tc.key+".crt")
			authn := `<samlp:AuthnRequest xmlns:samlp="` + nsSamlp + `" xmlns:saml="` + nsSaml + `" ID="_req-` + name + `" Version="2.0" IssueInstant="2026-12-12T00:00:00Z" Destination="https://as.example.test/saml2/sso" AssertionConsumerServiceURL="https://sp.example.test/acs" ProtocolBinding="` + bindingPost + `" IsPassive="true"><saml:Issuer>https://sp.example.test</saml:Issuer><samlp:NameIDPolicy AllowCreate="true"/></samlp:AuthnRequest>`
			signed, err := signEnvelopedWith(authn, "_req-"+name, signer)
			if err != nil {
				t.Fatal(err)
			}
			checkEnveloped(t, signer, signed)
			writeArtifact(t, "saml-post--authnrequest--"+name, map[string]any{"kind": "saml_post", "method": name, "sig_alg": tc.method, "description": "saml2-sp-go AuthnRequest, HTTP-POST, " + name, "xml": signed, "root": "AuthnRequest", "sp_certificate_pem": certPEM, "expect": "accepted"})

			resolve := `<samlp:ArtifactResolve xmlns:samlp="` + nsSamlp + `" xmlns:saml="` + nsSaml + `" ID="_ar-` + name + `" Version="2.0" IssueInstant="2026-12-12T00:00:00Z" Destination="https://as.example.test/saml2/artifact"><saml:Issuer>https://sp.example.test</saml:Issuer><samlp:Artifact>AAQAAMh48/1oXIM+sDo7Dh2qMp1HM4IF5DaRNmDj6RdUmllwn9jJHyEgIi8=</samlp:Artifact></samlp:ArtifactResolve>`
			signedResolve, err := signEnvelopedWith(resolve, "_ar-"+name, signer)
			if err != nil {
				t.Fatal(err)
			}
			checkEnveloped(t, signer, signedResolve)
			writeArtifact(t, "saml-post--artifactresolve--"+name, map[string]any{"kind": "saml_post", "method": name, "sig_alg": tc.method, "description": "saml2-sp-go ArtifactResolve (SOAP body), " + name, "xml": signedResolve, "root": "ArtifactResolve", "sp_certificate_pem": certPEM, "expect": "accepted"})

			relay := "state-1"
			query, err := redirectQueryWith("SAMLRequest", authn, &relay, signer)
			if err != nil {
				t.Fatal(err)
			}
			cut := strings.LastIndex(query, "&Signature=")
			octets := query[:cut]
			if !strings.HasSuffix(octets, "&SigAlg="+uriEscape(tc.method)) {
				t.Fatalf("query %s", octets)
			}
			sigText, _ := uriUnescape(query[cut+len("&Signature="):])
			sig, err := base64.StdEncoding.DecodeString(sigText)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := xmlSignatureMethods[tc.method]; ok {
				if _, err := readRedirect(query, "SAMLRequest", []*x509.Certificate{signer.cert}); err != nil {
					t.Fatalf("the library's Redirect verifier refused its own query: %v", err)
				}
			} else {
				jose := xmlSignSpecs[tc.method].jose
				if !verifyWithJWK(t, publicJWKAny(signer.key, jose), jose, []byte(octets), sig) {
					t.Fatal("the Redirect signature does not verify")
				}
			}
			writeArtifact(t, "saml-redirect--authnrequest--"+name, map[string]any{"kind": "saml_redirect", "method": name, "sig_alg": tc.method, "description": "saml2-sp-go AuthnRequest, HTTP-Redirect, " + name, "query": query, "message_field": "SAMLRequest", "root": "AuthnRequest", "sp_certificate_pem": certPEM, "expect": "accepted"})
			seen[tc.method] = true
		})
	}
	for _, method := range offeredXMLSignatureMethods {
		if !seen[method] {
			t.Errorf("%s is offered but has no passing signing test", method)
		}
	}
}

// TestXMLSigningKeyChoice: the method follows the key; signatureAlgorithm
// picks another the key makes, and one it cannot make is refused.
func TestXMLSigningKeyChoice(t *testing.T) {
	for key, want := range map[string]string{"rsa-3072": xmlRSASHA256, "ec-p384": xmlECDSASHA384, "ml-dsa-65": xmlMLDSA65, "slh-dsa-shake-128s": xmlSLHDSASHAKE128s} {
		if got := testXMLSigner(t, key, "").method; got != want {
			t.Fatalf("%s signs %s", key, got)
		}
	}
	if got := testXMLSigner(t, "rsa-3072", "rsa-sha512").method; got != xmlRSASHA512 {
		t.Fatalf("signatureAlgorithm rsa-sha512 gave %s", got)
	}
	key, _ := parseSigningKeyPEM(xmlKeyFile(t, "rsa-3072.key"))
	cert, _ := loadCertificate(xmlKeyFile(t, "rsa-3072.crt"))
	for _, method := range []string{"ecdsa-sha256", "ml-dsa-44", "rsa-sha1"} {
		if _, err := newXMLSigner(key, cert, method); err == nil {
			t.Fatalf("%s with an RSA key was accepted", method)
		}
	}
	other, _ := loadCertificate(xmlKeyFile(t, "ml-dsa-44.crt"))
	if _, err := newXMLSigner(key, other, ""); err == nil || !strings.Contains(err.Error(), "not for the private key") {
		t.Fatalf("a certificate for another key: %v", err)
	}
	ed, _ := generateSigningKey("EdDSA")
	if _, err := newXMLSigner(ed, cert, ""); err == nil {
		t.Fatal("an Ed25519 key was accepted for XML signing")
	}
}

// TestSPKeyRefusals: the SP signing key must be 2048-bit RSA or more, and
// an EC key's curve is named by OID (P-224, brainpool and X25519 refused).
func TestSPKeyRefusals(t *testing.T) {
	for _, file := range []string{"rsa1024.pem", "P-224.pem", "brainpoolP256r1.pem", "X25519.pem"} {
		_, err := Create(testConfig(map[string]any{"privateKey": readTestKey(t, file)}, ""), "", nil)
		if err == nil {
			t.Fatalf("%s was accepted as the SP key", file)
		}
	}
	_, err := Create(testConfig(map[string]any{"signatureAlgorithm": "ml-dsa-65"}, ""), "", nil)
	if err == nil || !strings.Contains(err.Error(), "does not fit the private key") {
		t.Fatalf("signatureAlgorithm ml-dsa-65 with an RSA key: %v", err)
	}
}

// TestIsPassiveIsWellFormed: IsPassive is the attribute IsPassive="true"
// (it was written ` Is passive="true"`, which is not XML).
func TestIsPassiveIsWellFormed(t *testing.T) {
	sp := mustSP(t, nil, "")
	request, err := sp.Login(LoginOptions{IsPassive: true})
	if err != nil {
		t.Fatal(err)
	}
	root, err := parseXML(request.XML, "the AuthnRequest")
	if err != nil {
		t.Fatalf("the passive AuthnRequest is not XML: %v", err)
	}
	if attrOr(root, "IsPassive") != "true" {
		t.Fatalf("IsPassive is %q", attrOr(root, "IsPassive"))
	}
}

// TestLoginSignsWithTheKeysMethod: an ML-DSA-65 SP signs its POST and
// Redirect AuthnRequests with ml-dsa-65.
func TestLoginSignsWithTheKeysMethod(t *testing.T) {
	sp := mustSP(t, map[string]any{"privateKey": xmlKeyFile(t, "ml-dsa-65.key"), "certificate": xmlKeyFile(t, "ml-dsa-65.crt")}, "")
	if sp.Config.SignatureMethod != xmlMLDSA65 || sp.Config.PrivateKey != nil {
		t.Fatalf("%s", sp.Config.SignatureMethod)
	}
	post, err := sp.Login(LoginOptions{RequestBinding: "post"})
	if err != nil {
		t.Fatal(err)
	}
	root, _ := parseXML(post.XML, "post")
	if _, err := verifySigned(root, []*x509.Certificate{sp.Config.Certificate}, "the request"); err != nil {
		t.Fatal(err)
	}
	redirect, err := sp.Login(LoginOptions{RequestBinding: "redirect"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(redirect.URL, "SigAlg="+uriEscape(xmlMLDSA65)) {
		t.Fatal(redirect.URL)
	}
	if _, err := readRedirect(redirect.URL[strings.IndexByte(redirect.URL, '?')+1:], "SAMLRequest", []*x509.Certificate{sp.Config.Certificate}); err != nil {
		t.Fatal(err)
	}
}

type xmlEncVector struct {
	file      string
	Recipient string `json:"recipient"`
	Cipher    string `json:"cipher"`
	CertPEM   string `json:"recipient_certificate_pem"`
	KeyPEM    string `json:"recipient_private_key_pem"`
	Encrypted string `json:"encrypted_xml"`
	Plaintext string `json:"plaintext_xml"`
	Expect    string `json:"expect"`
}

func otherKeyLike(t *testing.T, key *xmlDecryptKey) *xmlDecryptKey {
	t.Helper()
	switch key.kind {
	case "rsa":
		other, err := parseXMLDecryptKey(xmlKeyFile(t, "rsa-3072.key"))
		if err != nil {
			t.Fatal(err)
		}
		return other
	case "ec":
		other, err := parseXMLDecryptKey(xmlKeyFile(t, "ec-p256.key"))
		if err != nil {
			t.Fatal(err)
		}
		return other
	}
	seed := make([]byte, 64)
	_, _ = rand.Read(seed)
	other, err := newMLKEMDecryptKey(key.set, seed)
	if err != nil {
		t.Fatal(err)
	}
	return other
}

// TestXMLEncVectors: every iya-sts EncryptedAssertion vector decrypts to its
// plaintext with its key, its certificate is the key's, and a key of the same
// type that is not the recipient's fails with the one decryption error;
// every accepted key transport has a passing vector.
func TestXMLEncVectors(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("testdata", "outbound", "xmlenc", "*.json"))
	if len(files) < 7 {
		t.Fatalf("only %d vectors", len(files))
	}
	passed := map[string]bool{}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var v xmlEncVector
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		t.Run(filepath.Base(file), func(t *testing.T) {
			key, err := parseXMLDecryptKey(v.KeyPEM)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := loadCertificate(v.CertPEM)
			if err != nil || !key.matchesCertificate(cert) {
				t.Fatalf("the recipient certificate is not the key's: %v", err)
			}
			doc := etree.NewDocument()
			if err := doc.ReadFromString(v.Encrypted); err != nil {
				t.Fatal(err)
			}
			plain, err := decryptElement(doc.Root(), xmlDecryptOptions{keys: []*xmlDecryptKey{key}})
			if err != nil {
				t.Fatal(err)
			}
			if plain != v.Plaintext {
				t.Fatal("the plaintext differs")
			}
			_, err = decryptElement(doc.Root(), xmlDecryptOptions{keys: []*xmlDecryptKey{otherKeyLike(t, key)}})
			if err == nil || !strings.Contains(err.Error(), errDecryptMessage) {
				t.Fatalf("the wrong key gave %v, not the uniform error", err)
			}
			method := xencAlgorithm(xencChild(xencDescendants(doc.Root(), xencNS, "EncryptedKey")[0], xencNS, "EncryptionMethod"))
			passed[method] = true
			if xencKeyWraps[method] != 0 {
				passed[xencECDHES] = true
			}
		})
	}
	for _, method := range []string{xencRSAOAEP11, xencRSAOAEPMGF1P, xencECDHES, xencMLKEM512, xencMLKEM768, xencMLKEM1024} {
		if !passed[method] {
			t.Errorf("%s is accepted but has no passing vector", method)
		}
	}
}

// encryptedWith builds an EncryptedAssertion around content encrypted with
// cipherURI under an RSA-OAEP-wrapped key.
func encryptedWith(t *testing.T, pub *rsa.PublicKey, plain []byte, cipherURI, transport string, opts *rsa.OAEPOptions, method string, cbcPad []byte) string {
	t.Helper()
	spec := xencCiphers[cipherURI]
	cek := make([]byte, spec.keyLen)
	_, _ = rand.Read(cek)
	block, _ := aes.NewCipher(cek)
	var blob []byte
	if spec.gcm {
		gcm, _ := cipher.NewGCM(block)
		iv := make([]byte, 12)
		_, _ = rand.Read(iv)
		blob = gcm.Seal(iv, iv, plain, nil)
	} else {
		padded := append(append([]byte(nil), plain...), cbcPad...)
		iv := make([]byte, 16)
		_, _ = rand.Read(iv)
		out := make([]byte, len(padded))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
		blob = append(iv, out...)
	}
	wrapped, err := rsa.EncryptOAEPWithOptions(rand.Reader, pub, cek, opts)
	if err != nil {
		t.Fatal(err)
	}
	return `<saml:EncryptedAssertion xmlns:saml="` + nsSaml + `"><xenc:EncryptedData xmlns:xenc="` + xencNS + `" Type="http://www.w3.org/2001/04/xmlenc#Element"><xenc:EncryptionMethod Algorithm="` + cipherURI + `"/><ds:KeyInfo xmlns:ds="` + xencDsigNS + `"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="` + transport + `">` + method + `</xenc:EncryptionMethod><xenc:CipherData><xenc:CipherValue>` + base64.StdEncoding.EncodeToString(wrapped) + `</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>` + base64.StdEncoding.EncodeToString(blob) + `</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion>`
}

func openTest(t *testing.T, xml string, key *xmlDecryptKey, allowCBC bool) (string, error) {
	t.Helper()
	doc := etree.NewDocument()
	if err := doc.ReadFromString(xml); err != nil {
		t.Fatal(err)
	}
	return decryptElement(doc.Root(), xmlDecryptOptions{keys: []*xmlDecryptKey{key}, allowCBC: allowCBC})
}

// TestOAEPDigestIsIndependentOfTheMGF: rsa-oaep-mgf1p with a SHA-256 digest
// (MGF1 SHA-1), and xmlenc11#rsa-oaep with SHA-256 and MGF1 SHA-1, decrypt.
func TestOAEPDigestIsIndependentOfTheMGF(t *testing.T) {
	key, _ := parseXMLDecryptKey(xmlKeyFile(t, "rsa-3072.key"))
	plain := []byte("<saml:Assertion/>")
	digest := `<ds:DigestMethod xmlns:ds="` + xencDsigNS + `" Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>`
	mgf1p := encryptedWith(t, &key.rsa.PublicKey, plain, xencAES256GCM, xencRSAOAEPMGF1P, &rsa.OAEPOptions{Hash: crypto.SHA256, MGFHash: crypto.SHA1}, digest, nil)
	if got, err := openTest(t, mgf1p, key, false); err != nil || got != string(plain) {
		t.Fatalf("rsa-oaep-mgf1p with SHA-256: %v", err)
	}
	mixed := encryptedWith(t, &key.rsa.PublicKey, plain, xencAES192GCM, xencRSAOAEP11, &rsa.OAEPOptions{Hash: crypto.SHA256, MGFHash: crypto.SHA1}, digest+`<xenc11:MGF xmlns:xenc11="`+xenc11NS+`" Algorithm="http://www.w3.org/2009/xmlenc11#mgf1sha1"/>`, nil)
	if got, err := openTest(t, mixed, key, false); err != nil || got != string(plain) {
		t.Fatalf("rsa-oaep SHA-256 / MGF1 SHA-1: %v", err)
	}
}

// TestCBCFollowsXMLEncryptionPadding: CBC is refused unless allowed; the
// padding octets before the last are arbitrary; a bad last octet fails with
// the same error as a wrong key (no padding oracle).
func TestCBCFollowsXMLEncryptionPadding(t *testing.T) {
	key, _ := parseXMLDecryptKey(xmlKeyFile(t, "rsa-3072.key"))
	plain := []byte("<saml:Assertion>0123456789</saml:Assertion>") // 43 octets
	oaep := &rsa.OAEPOptions{Hash: crypto.SHA1, MGFHash: crypto.SHA1}
	arbitrary := encryptedWith(t, &key.rsa.PublicKey, plain, xencAES128CBC, xencRSAOAEPMGF1P, oaep, "", []byte{0x9f, 0x00, 0x41, 0x05, 5})
	if _, err := openTest(t, arbitrary, key, false); err == nil || !strings.Contains(err.Error(), "AES-CBC is refused") {
		t.Fatalf("CBC without the opt-in: %v", err)
	}
	if got, err := openTest(t, arbitrary, key, true); err != nil || got != string(plain) {
		t.Fatalf("arbitrary padding octets: %v %q", err, got)
	}
	bad := encryptedWith(t, &key.rsa.PublicKey, plain, xencAES128CBC, xencRSAOAEPMGF1P, oaep, "", []byte{1, 2, 3, 4, 0})
	_, badErr := openTest(t, bad, key, true)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	stranger, _ := xmlDecryptKeyOf(rsaKey)
	_, wrongErr := openTest(t, arbitrary, stranger, true)
	if badErr == nil || wrongErr == nil || badErr.Error() != wrongErr.Error() {
		t.Fatalf("bad padding %v, wrong key %v: not the same error", badErr, wrongErr)
	}
	if !errors.Is(func() error {
		_, err := xmlDecrypt(mustRoot(t, bad), xmlDecryptOptions{keys: []*xmlDecryptKey{key}, allowCBC: true})
		return err
	}(), errXMLDecrypt) {
		t.Fatal("bad padding is not errXMLDecrypt")
	}
}

func mustRoot(t *testing.T, xml string) *etree.Element {
	doc := etree.NewDocument()
	if err := doc.ReadFromString(xml); err != nil {
		t.Fatal(err)
	}
	return doc.Root()
}

// TestDecryptionKeyRefusals: an RSA decryption key under 2048 bits and an
// encryptionCertificate for another key are refused.
func TestDecryptionKeyRefusals(t *testing.T) {
	if _, err := parseXMLDecryptKey(readTestKey(t, "rsa1024.pem")); err == nil || !strings.Contains(err.Error(), "2048") {
		t.Fatalf("RSA-1024: %v", err)
	}
	_, err := Create(testConfig(map[string]any{"encryptionKey": xmlKeyFile(t, "ml-kem-768.key"), "encryptionCertificate": xmlKeyFile(t, "ml-kem-512.crt")}, ""), "", nil)
	if err == nil || !strings.Contains(err.Error(), "not for encryptionKey") {
		t.Fatalf("mismatched encryption certificate: %v", err)
	}
	if _, err := Create(testConfig(map[string]any{"allowCbcDecryption": "yes"}, ""), "", nil); err == nil {
		t.Fatal("a non-boolean allowCbcDecryption was accepted")
	}
}

// TestMetadataPublishesTheEncryptionKeyByType: the encryption KeyDescriptor
// holds the RSA signing certificate (RSA-OAEP), or an ML-KEM
// encryptionCertificate (its ml-kem URI); an EC encryptionCertificate is not
// published (rcbj/iya-sts#2710); an ML-DSA SP without an encryption key
// publishes none; AES-CBC is listed only when allowed.
func TestMetadataPublishesTheEncryptionKeyByType(t *testing.T) {
	encBlock := func(xml string) string {
		i := strings.Index(xml, `use="encryption"`)
		if i < 0 {
			return ""
		}
		return xml[i : i+strings.Index(xml[i:], "</md:KeyDescriptor>")]
	}
	// The method URIs are matched with a character base64 never holds, so a
	// random certificate's text cannot match them.
	rsaSP := mustSP(t, nil, "")
	block := encBlock(MetadataDocument(rsaSP.Config))
	if !strings.Contains(block, pemBody(rsaSP.Config.CertificatePEM)) || !strings.Contains(block, xencRSAOAEP11) || strings.Contains(block, "-cbc\"") || strings.Contains(block, "#ml-kem-") {
		t.Fatalf("RSA SP: %s", block)
	}
	cbcBlock := encBlock(MetadataDocument(mustSP(t, map[string]any{"allowCbcDecryption": true}, "").Config))
	if !strings.Contains(cbcBlock, xencAES256CBC) {
		t.Fatal("CBC allowed but not listed")
	}
	kem := mustSP(t, map[string]any{"encryptionKey": xmlKeyFile(t, "ml-kem-768.key"), "encryptionCertificate": xmlKeyFile(t, "ml-kem-768.crt")}, "")
	block = encBlock(MetadataDocument(kem.Config))
	if !strings.Contains(block, pemBody(kem.Config.EncryptionCertificatePEM)) || !strings.Contains(block, xencMLKEM768) || strings.Contains(block, "#rsa-oaep") {
		t.Fatalf("ML-KEM SP: %s", block)
	}
	pq := mustSP(t, map[string]any{"privateKey": xmlKeyFile(t, "ml-dsa-44.key"), "certificate": xmlKeyFile(t, "ml-dsa-44.crt")}, "")
	if encBlock(MetadataDocument(pq.Config)) != "" {
		t.Fatal("an ML-DSA SP without an encryption key published one")
	}
	ec := mustSP(t, map[string]any{"privateKey": xmlKeyFile(t, "ml-dsa-44.key"), "certificate": xmlKeyFile(t, "ml-dsa-44.crt"), "encryptionKey": xmlKeyFile(t, "ec-p256.key"), "encryptionCertificate": xmlKeyFile(t, "ec-p256.crt")}, "")
	if encBlock(MetadataDocument(ec.Config)) != "" {
		t.Fatal("an EC encryption certificate was published (iya-sts refuses it until rcbj/iya-sts#2710)")
	}
}

// TestMLKEMEncryptedAssertionThroughAcs: an ML-KEM-768 SP decrypts an
// assertion iya-sts encrypted, through the decryption the ACS uses.
func TestMLKEMEncryptedAssertionThroughAcs(t *testing.T) {
	raw, _ := os.ReadFile(filepath.Join("testdata", "outbound", "xmlenc", "ml-kem-768__aes256-gcm.json"))
	var v xmlEncVector
	_ = json.Unmarshal(raw, &v)
	sp := mustSP(t, map[string]any{"encryptionKey": v.KeyPEM, "encryptionCertificate": v.CertPEM}, "")
	plain, err := decryptElement(mustRoot(t, v.Encrypted), xmlDecryptOptions{keys: sp.Config.decryption})
	if err != nil || plain != v.Plaintext {
		t.Fatalf("%v", err)
	}
	if !bytes.Contains([]byte(MetadataDocument(sp.Config)), []byte(xencMLKEM768)) {
		t.Fatal("metadata")
	}
}
