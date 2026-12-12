// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package saml

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"
)

// The HTTP-Redirect binding verifies SigAlg + Signature over the raw query
// with the rules of the XML signature path: the same methods, each only with
// a key of its own kind, and RSA of 2048 bits or more. Every case goes through
// ServiceProvider.Acs on a GET query, with the signer's certificate in the
// identity provider's metadata next to the usual RSA one (which signs the
// assertion inside the Response).

// redirectSigner signs a query with one method and holds the certificate the
// identity provider's metadata publishes for that key.
type redirectSigner struct {
	method string
	cert   *x509.Certificate
	sign   func(data []byte) []byte
}

func selfSigned(t *testing.T, pub crypto.PublicKey, priv crypto.Signer) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "redirect-signer.idp.test"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func digestOf(hash crypto.Hash, data []byte) []byte {
	h := hash.New()
	h.Write(data)
	return h.Sum(nil)
}

func rsaRedirectSigner(t *testing.T, method string, hash crypto.Hash, bits int) redirectSigner {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return redirectSigner{method: method, cert: selfSigned(t, &key.PublicKey, key), sign: func(data []byte) []byte {
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, hash, digestOf(hash, data))
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}}
}

// ecdsaRedirectSigner signs with raw r || s (XML Signature 1.1) or DER.
func ecdsaRedirectSigner(t *testing.T, method string, hash crypto.Hash, curve elliptic.Curve, der bool) redirectSigner {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return redirectSigner{method: method, cert: selfSigned(t, &key.PublicKey, key), sign: func(data []byte) []byte {
		digest := digestOf(hash, data)
		if der {
			sig, err := ecdsa.SignASN1(rand.Reader, key, digest)
			if err != nil {
				t.Fatal(err)
			}
			return sig
		}
		r, s, err := ecdsa.Sign(rand.Reader, key, digest)
		if err != nil {
			t.Fatal(err)
		}
		field := (curve.Params().BitSize + 7) / 8
		raw := make([]byte, 2*field)
		r.FillBytes(raw[:field])
		s.FillBytes(raw[field:])
		return raw
	}}
}

// mldsaRedirectSigner signs pure ML-DSA with an empty context (crypto/mldsa).
func mldsaRedirectSigner(t *testing.T, method string, params mldsa.Parameters) redirectSigner {
	t.Helper()
	key, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	return redirectSigner{method: method, cert: selfSigned(t, key.PublicKey(), key), sign: func(data []byte) []byte {
		sig, err := key.Sign(rand.Reader, data, &mldsa.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}}
}

// slhdsaRedirectSigner signs pure SLH-DSA-SHA2-128s with an empty context
// (cloudflare/circl). Go's x509 cannot write an SLH-DSA certificate, so the
// self-signed certificate (RFC 9909: id-slh-dsa-sha2-128s, parameters absent)
// is put together with encoding/asn1.
func slhdsaRedirectSigner(t *testing.T) redirectSigner {
	t.Helper()
	pub, priv, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(data []byte) []byte {
		sig, err := slhdsa.SignRandomized(&priv, rand.Reader, slhdsa.NewMessage(data), nil)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	rawPub, err := pub.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return redirectSigner{method: xmlSLHDSASHA2128s, cert: asn1Certificate(t, oidSLHDSASHA2128s, rawPub, sign), sign: sign}
}

func asn1Certificate(t *testing.T, oid asn1.ObjectIdentifier, rawPub []byte, sign func([]byte) []byte) *x509.Certificate {
	t.Helper()
	name, err := asn1.Marshal(pkix.Name{CommonName: "redirect-signer.idp.test"}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	alg := pkix.AlgorithmIdentifier{Algorithm: oid}
	type validity struct{ NotBefore, NotAfter time.Time }
	type spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	tbs, err := asn1.Marshal(struct {
		Version  int `asn1:"explicit,tag:0"`
		Serial   *big.Int
		SigAlg   pkix.AlgorithmIdentifier
		Issuer   asn1.RawValue
		Validity validity
		Subject  asn1.RawValue
		Key      spki
	}{
		Version:  2,
		Serial:   big.NewInt(time.Now().UnixNano()),
		SigAlg:   alg,
		Issuer:   asn1.RawValue{FullBytes: name},
		Validity: validity{time.Now().Add(-time.Minute).UTC(), time.Now().Add(24 * time.Hour).UTC()},
		Subject:  asn1.RawValue{FullBytes: name},
		Key:      spki{Algorithm: alg, PublicKey: asn1.BitString{Bytes: rawPub, BitLength: 8 * len(rawPub)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sig := sign(tbs)
	der, err := asn1.Marshal(struct {
		TBS    asn1.RawValue
		SigAlg pkix.AlgorithmIdentifier
		Sig    asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, alg, asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)}})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// spTrusting builds a service provider whose identity provider metadata
// publishes cert next to the RSA certificate that signs the assertion.
func spTrusting(t *testing.T, cert *x509.Certificate) *ServiceProvider {
	t.Helper()
	extra := `<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` +
		base64.StdEncoding.EncodeToString(cert.Raw) + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`
	metadata := strings.Replace(idpMetadata(""), "<md:ArtifactResolutionService", extra+"<md:ArtifactResolutionService", 1)
	return mustSP(t, map[string]any{"idpMetadata": metadata}, "")
}

// signedRedirectQuery is a SAMLResponse query labelled with method and signed
// by sign over the octets the binding defines.
func signedRedirectQuery(method string, sign func([]byte) []byte) string {
	signed := "SAMLResponse=" + uriEscape(base64.StdEncoding.EncodeToString(mustDeflate(responseXML(responseOpt{inResponseTo: "_r"})))) +
		"&RelayState=" + uriEscape("/after") + "&SigAlg=" + uriEscape(method)
	return signed + "&Signature=" + uriEscape(base64.StdEncoding.EncodeToString(sign([]byte(signed))))
}

func acsRedirect(sp *ServiceProvider, query string) error {
	_, err := sp.Acs("GET", "/saml/acs?"+query, nil, []string{"_r"})
	return err
}

func refusesQuery(t *testing.T, sp *ServiceProvider, query string) {
	t.Helper()
	rejects(t, func() error { return acsRedirect(sp, query) }, "signature", "query")
}

func TestRedirectBindingVerifiesEveryXMLMethodWithItsOwnKey(t *testing.T) {
	signers := []redirectSigner{
		rsaRedirectSigner(t, xmlRSASHA256, crypto.SHA256, 2048),
		rsaRedirectSigner(t, xmlRSASHA384, crypto.SHA384, 3072),
		rsaRedirectSigner(t, xmlRSASHA512, crypto.SHA512, 2048),
		ecdsaRedirectSigner(t, xmlECDSASHA256, crypto.SHA256, elliptic.P256(), false),
		ecdsaRedirectSigner(t, xmlECDSASHA384, crypto.SHA384, elliptic.P384(), false),
		mldsaRedirectSigner(t, xmlMLDSA44, mldsa.MLDSA44()),
		mldsaRedirectSigner(t, xmlMLDSA65, mldsa.MLDSA65()),
		mldsaRedirectSigner(t, xmlMLDSA87, mldsa.MLDSA87()),
		slhdsaRedirectSigner(t),
	}
	covered := map[string]bool{}
	for _, signer := range signers {
		sp := spTrusting(t, signer.cert)
		who, err := sp.Acs("GET", "/saml/acs?"+signedRedirectQuery(signer.method, signer.sign), nil, []string{"_r"})
		if err != nil || who.Binding != "redirect" || who.RelayState == nil || *who.RelayState != "/after" {
			t.Fatalf("%s: %v %v", signer.method, err, who)
		}
		covered[signer.method] = true
	}
	for _, method := range xmlSignatureMethodURIs {
		if !covered[method] {
			t.Errorf("the redirect binding accepts %s but no test signs with it", method)
		}
	}
}

func TestRedirectBindingRefusesRSAUnder2048Bits(t *testing.T) {
	for _, bits := range []int{1024, 1536} {
		signer := rsaRedirectSigner(t, xmlRSASHA256, crypto.SHA256, bits)
		refusesQuery(t, spTrusting(t, signer.cert), signedRedirectQuery(xmlRSASHA256, signer.sign))
	}
}

// A query labelled rsa-sha256 never verifies with an EC key, whichever
// encoding the ECDSA signature uses, even though that key's certificate is
// trusted and the same signature verifies under its own label.
func TestRedirectBindingRefusesRSALabelOverECDSA(t *testing.T) {
	for _, der := range []bool{true, false} {
		signer := ecdsaRedirectSigner(t, xmlECDSASHA256, crypto.SHA256, elliptic.P256(), der)
		sp := spTrusting(t, signer.cert)
		refusesQuery(t, sp, signedRedirectQuery(xmlRSASHA256, signer.sign))
		if err := acsRedirect(sp, signedRedirectQuery(xmlECDSASHA256, signer.sign)); err != nil {
			t.Fatalf("der=%v: the ECDSA signature under its own label was refused: %v", der, err)
		}
	}
}

func TestRedirectBindingRefusesAMethodKeyMismatch(t *testing.T) {
	cases := []struct {
		name   string
		label  string
		signer redirectSigner
	}{
		{"ml-dsa-44 label, ML-DSA-65 key", xmlMLDSA44, mldsaRedirectSigner(t, xmlMLDSA65, mldsa.MLDSA65())},
		{"ml-dsa-87 label, ML-DSA-44 key", xmlMLDSA87, mldsaRedirectSigner(t, xmlMLDSA44, mldsa.MLDSA44())},
		{"ecdsa-sha256 label, RSA key", xmlECDSASHA256, rsaRedirectSigner(t, xmlRSASHA256, crypto.SHA256, 2048)},
		{"rsa-sha256 label, ML-DSA-44 key", xmlRSASHA256, mldsaRedirectSigner(t, xmlMLDSA44, mldsa.MLDSA44())},
		{"ml-dsa-44 label, SLH-DSA key", xmlMLDSA44, slhdsaRedirectSigner(t)},
		{"slh-dsa label, ML-DSA-44 key", xmlSLHDSASHA2128s, mldsaRedirectSigner(t, xmlMLDSA44, mldsa.MLDSA44())},
		{"ecdsa-sha384 label over an ecdsa-sha256 signature", xmlECDSASHA384, ecdsaRedirectSigner(t, xmlECDSASHA256, crypto.SHA256, elliptic.P256(), false)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			refusesQuery(t, spTrusting(t, c.signer.cert), signedRedirectQuery(c.label, c.signer.sign))
		})
	}
}

func TestRedirectBindingRefusesMethodsOffTheXMLList(t *testing.T) {
	signer := rsaRedirectSigner(t, xmlRSASHA256, crypto.SHA256, 2048)
	sp := spTrusting(t, signer.cert)
	for _, method := range []string{"http://www.w3.org/2000/09/xmldsig#rsa-sha1", "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512", "urn:example:unknown"} {
		refusesQuery(t, sp, signedRedirectQuery(method, signer.sign))
	}
}
