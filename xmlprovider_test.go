// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package saml

import (
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/beevik/etree"
	"github.com/crewjam/saml/xmlenc"
)

// Every iya XML row names the library release it waits for: this list is the
// checklist for moving them, and it fails when a row is added or moved
// without updating it.
func TestXMLIyaRowsAndWhatTheyWaitFor(t *testing.T) {
	want := []string{
		xmlECDSASHA256, xmlECDSASHA384, xmlECDSASHA512,
		xencKWAES128, xencKWAES192, xencKWAES256,
		xmlMLDSA44, xmlMLDSA65, xmlMLDSA87,
		xencMLKEM1024, xencMLKEM512, xencMLKEM768,
		xmlSLHDSASHA2128s, xmlSLHDSASHAKE128s,
	}
	var got []string
	for uri, row := range xmlProviders {
		switch row.provider {
		case joseIya:
			if row.pending == "" {
				t.Errorf("the iya row %s does not say what it waits for", uri)
			}
			got = append(got, uri)
			t.Logf("iya %s waits for %s", uri, row.pending)
		case joseStandard:
			if row.pending != "" {
				t.Errorf("the standard row %s still names %q", uri, row.pending)
			}
		default:
			t.Errorf("%s has the provider %q", uri, row.provider)
		}
	}
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("the iya rows are %v, want %v", got, want)
	}
	// Every method the library verifies, signs, unwraps or decrypts has a row.
	for uri := range xmlSignatureMethods {
		if xmlProviderOf(uri) == "" {
			t.Errorf("the verified method %s has no provider", uri)
		}
	}
	for uri := range xmlSignSpecs {
		if xmlProviderOf(uri) == "" {
			t.Errorf("the signing method %s has no provider", uri)
		}
	}
	for uri := range xencCiphers {
		if xmlProviderOf(uri) == "" {
			t.Errorf("the content cipher %s has no provider", uri)
		}
	}
}

// The standard rows go through goxmldsig: every valid RSA vector verifies
// with xmlVerifyStandard itself, and every tampered or wrong-certificate one
// is refused there.
func TestXMLStandardRowsVerifyThroughGoxmldsig(t *testing.T) {
	seen := map[string]bool{}
	for _, v := range loadXMLVectors(t) {
		if xmlProviderOf(v.MethodURI) != joseStandard {
			continue
		}
		cert, err := loadCertificate(v.CertPEM)
		if err != nil {
			t.Fatal(err)
		}
		text := v.Assertion
		if v.SignedElement == "Response" {
			text = v.Response
		}
		root, err := parseXML(text, "the vector")
		if err != nil {
			t.Fatal(err)
		}
		sigEl, err := child(root, nsDsig, "Signature")
		if err != nil || sigEl == nil {
			t.Fatalf("%s: no signature", v.file)
		}
		_, err = xmlVerifyStandard(root, sigEl, cert, "ID", true)
		if v.Expect == "valid" && err != nil {
			t.Errorf("%s: goxmldsig refused a valid vector: %v", v.file, err)
		}
		if v.Expect != "valid" && err == nil {
			t.Errorf("%s: goxmldsig verified a bad vector", v.file)
		}
		if v.Expect == "valid" && err == nil {
			seen[v.MethodURI] = true
		}
	}
	for uri, row := range xmlProviders {
		if _, verified := xmlSignatureMethods[uri]; verified && row.provider == joseStandard && !seen[uri] {
			t.Errorf("no vector verified %s through goxmldsig", uri)
		}
	}
}

// A second signature in the element that also refers to it is refused
// before goxmldsig could pick it.
func TestXMLStandardRefusesASecondSignatureForTheElement(t *testing.T) {
	for _, v := range loadXMLVectors(t) {
		if v.MethodURI != xmlRSASHA256 || v.Expect != "valid" || v.SignedElement != "Assertion" {
			continue
		}
		cert, err := loadCertificate(v.CertPEM)
		if err != nil {
			t.Fatal(err)
		}
		probe, err := parseXML(v.Assertion, "the vector")
		if err != nil {
			t.Fatal(err)
		}
		id := probe.SelectAttrValue("ID", "")
		// Every URI goxmldsig would take as naming the element.
		for _, uri := range []string{"#" + id, "", "x" + id} {
			root, _ := parseXML(v.Assertion, "the vector")
			sigEl, _ := child(root, nsDsig, "Signature")
			decoy := sigEl.Copy()
			for _, ref := range xencDescendants(decoy, nsDsig, "Reference") {
				ref.CreateAttr("URI", uri)
			}
			holder := root.CreateElement("saml:Advice")
			holder.AddChild(decoy)
			if _, err := xmlVerifyStandard(root, sigEl, cert, "ID", true); err == nil || !strings.Contains(err.Error(), "another signature") {
				t.Fatalf("a second signature with the URI %q was not refused: %v", uri, err)
			}
		}
		return
	}
	t.Fatal("no rsa-sha256 assertion vector")
}

// Standard and iya rows, signatures and decryption, from many goroutines at
// once (started together by a barrier): every answer is the one a single
// call gives. Run with -race.
func TestXMLProviderConcurrently(t *testing.T) {
	type sigCase struct {
		root  *etree.Element
		cert  *x509.Certificate
		valid bool
	}
	var sigs []sigCase
	for _, v := range loadXMLVectors(t) {
		cert, err := loadCertificate(v.CertPEM)
		if err != nil {
			t.Fatal(err)
		}
		text := v.Assertion
		if v.SignedElement == "Response" {
			text = v.Response
		}
		root, err := parseXML(text, "the vector")
		if err != nil {
			t.Fatal(err)
		}
		sigs = append(sigs, sigCase{root, cert, v.Expect == "valid"})
	}
	type encCase struct {
		root  *etree.Element
		key   *xmlDecryptKey
		plain string
	}
	var encs []encCase
	files, _ := filepath.Glob(filepath.Join("testdata", "outbound", "xmlenc", "*.json"))
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var v xmlEncVector
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		key, err := parseXMLDecryptKey(v.KeyPEM)
		if err != nil {
			t.Fatal(err)
		}
		doc := etree.NewDocument()
		if err := doc.ReadFromString(v.Encrypted); err != nil {
			t.Fatal(err)
		}
		encs = append(encs, encCase{doc.Root(), key, v.Plaintext})
	}
	if len(sigs) < 30 || len(encs) < 7 {
		t.Fatalf("%d signature and %d encryption vectors", len(sigs), len(encs))
	}
	const workers = 12
	start := make(chan struct{})
	var ready, done sync.WaitGroup
	errs := make(chan string, workers*(len(sigs)+len(encs)))
	for w := 0; w < workers; w++ {
		ready.Add(1)
		done.Add(1)
		go func(w int) {
			defer done.Done()
			ready.Done()
			<-start
			for i := range sigs {
				c := sigs[(i+w)%len(sigs)]
				_, err := verifySigned(c.root, []*x509.Certificate{c.cert}, "the assertion")
				if (err == nil) != c.valid {
					errs <- "a signature vector answered " + errText(err)
				}
			}
			for i := range encs {
				c := encs[(i+w)%len(encs)]
				plain, err := decryptElement(c.root, xmlDecryptOptions{keys: []*xmlDecryptKey{c.key}})
				if err != nil || plain != c.plain {
					errs <- "an encryption vector answered " + errText(err)
				}
			}
		}(w)
	}
	ready.Wait()
	close(start)
	done.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}

func errText(err error) string {
	if err == nil {
		return "success"
	}
	return err.Error()
}

// crewjam/saml/xmlenc's decrypter registry is process-wide; this library
// does not go through it. With every content cipher and RSA key transport
// unregistered (as another package in the program may do), a CBC and a GCM
// assertion still decrypt, and a decrypter registered under one of those
// URIs is never given a key.
func TestXMLDecryptionDoesNotUseXMLEncsRegistry(t *testing.T) {
	key, err := parseXMLDecryptKey(xmlKeyFile(t, "rsa-3072.key"))
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("<saml:Assertion/>")
	pad := append(make([]byte, 14), 15)
	opts := &rsa.OAEPOptions{Hash: crypto.SHA1, MGFHash: crypto.SHA1}
	cbc := encryptedWith(t, &key.rsa.PublicKey, plain, xencAES128CBC, xencRSAOAEPMGF1P, opts, "", pad)
	gcm := encryptedWith(t, &key.rsa.PublicKey, plain, xencAES256GCM, xencRSAOAEPMGF1P, opts, "", nil)
	removed := []xmlenc.Decrypter{
		xmlenc.AES128CBC, xmlenc.AES192CBC, xmlenc.AES256CBC,
		xmlenc.AES128GCM, xmlenc.AES192GCM, xmlenc.AES256GCM,
		xmlenc.OAEP(), xmlenc.OAEP_SHA256(),
	}
	for _, d := range removed {
		xmlenc.UnregisterDecrypter(d.Algorithm())
	}
	t.Cleanup(func() {
		for _, d := range removed {
			xmlenc.RegisterDecrypter(d)
		}
	})
	if got, err := openTest(t, cbc, key, true); err != nil || got != string(plain) {
		t.Fatalf("CBC with the registry emptied: %q %v", got, err)
	}
	if got, err := openTest(t, gcm, key, false); err != nil || got != string(plain) {
		t.Fatalf("GCM with the registry emptied: %q %v", got, err)
	}
	spy := &xmlSpyDecrypter{uri: xencAES128CBC}
	xmlenc.RegisterDecrypter(spy)
	if got, err := openTest(t, cbc, key, true); err != nil || got != string(plain) || spy.called {
		t.Fatalf("with a foreign CBC decrypter registered: %q %v (called %v)", got, err, spy.called)
	}
}

type xmlSpyDecrypter struct {
	uri    string
	called bool
}

func (s *xmlSpyDecrypter) Algorithm() string { return s.uri }

func (s *xmlSpyDecrypter) Decrypt(any, *etree.Element) ([]byte, error) {
	s.called = true
	return nil, errors.New("spy")
}

// A SignedInfo whose exclusive CanonicalizationMethod lists an
// InclusiveNamespaces PrefixList is verified with that list applied. goxmldsig
// ignores the list there, so such a signature is verified by this library's
// own code; goxmldsig is shown to refuse it.
func TestXMLSignedInfoPrefixListIsHonoured(t *testing.T) {
	signer := testXMLSigner(t, "rsa-3072", xmlRSASHA256)
	assertion := `<saml:Assertion xmlns:saml="` + nsSaml + `" xmlns:xs="http://www.w3.org/2001/XMLSchema" ID="_pl" Version="2.0" IssueInstant="2026-12-12T00:00:00Z"><saml:Issuer>https://idp.example.test</saml:Issuer></saml:Assertion>`
	signed, err := signEnvelopedWith(assertion, "_pl", signer)
	if err != nil {
		t.Fatal(err)
	}
	root, err := parseXML(signed, "the vector")
	if err != nil {
		t.Fatal(err)
	}
	sigEl, _ := child(root, nsDsig, "Signature")
	info, _ := child(sigEl, nsDsig, "SignedInfo")
	method, _ := child(info, nsDsig, "CanonicalizationMethod")
	inclusive := method.CreateElement("ec:InclusiveNamespaces")
	inclusive.CreateAttr("xmlns:ec", excC14N)
	inclusive.CreateAttr("PrefixList", "xs saml")
	octets, err := canonicalize(info, excC14N, "xs saml")
	if err != nil {
		t.Fatal(err)
	}
	value, err := signer.signOctets(octets)
	if err != nil {
		t.Fatal(err)
	}
	sigValue, _ := child(sigEl, nsDsig, "SignatureValue")
	sigValue.SetText(base64.StdEncoding.EncodeToString(value))
	if _, err := verifySigned(root, []*x509.Certificate{signer.cert}, "the assertion"); err != nil {
		t.Fatalf("a SignedInfo PrefixList signature: %v", err)
	}
	if _, err := xmlVerifyStandard(root, sigEl, signer.cert, "ID", true); err == nil {
		t.Fatal("goxmldsig verified a SignedInfo PrefixList signature; the iya route is no longer needed")
	}
	// The list is part of what is signed: without it the signature fails.
	method.RemoveChild(inclusive)
	if _, err := verifySigned(root, []*x509.Certificate{signer.cert}, "the assertion"); err == nil {
		t.Fatal("the signature verified with the PrefixList removed")
	}
}
