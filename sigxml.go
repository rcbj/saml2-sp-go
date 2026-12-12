// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package saml

// XML Signature methods: RSA PKCS#1 v1.5 and ECDSA (RFC 9231), ML-DSA and
// SLH-DSA (draft-eastlake-rfc9231bis-xmlsec-uris-11). The ML-DSA and SLH-DSA
// key comes from the certificate's subjectPublicKeyInfo (RFC 9881, RFC 9909),
// read here with encoding/asn1.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"

	"github.com/cloudflare/circl/sign/slhdsa"
)

const (
	xmlRSASHA256       = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	xmlRSASHA384       = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"
	xmlRSASHA512       = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"
	xmlECDSASHA256     = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
	xmlECDSASHA384     = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"
	xmlMLDSA44         = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44"
	xmlMLDSA65         = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65"
	xmlMLDSA87         = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87"
	xmlSLHDSASHA2128s  = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s"
	xmlMinRSABits      = 2048
	xmlSLHDSAPublicLen = 32
)

type xmlMethod struct {
	kind string // rsa, ecdsa, ml-dsa, slh-dsa
	hash crypto.Hash
	oid  asn1.ObjectIdentifier
	set  *mldsaSet
	slh  slhdsa.ID
}

var (
	oidMLDSA44        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	oidMLDSA65        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidMLDSA87        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
	oidSLHDSASHA2128s = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20}
)

// xmlSignatureMethods are the SignatureMethod URIs this library verifies.
// SHA-1 is not among them.
var xmlSignatureMethods = map[string]xmlMethod{
	xmlRSASHA256:      {kind: "rsa", hash: crypto.SHA256},
	xmlRSASHA384:      {kind: "rsa", hash: crypto.SHA384},
	xmlRSASHA512:      {kind: "rsa", hash: crypto.SHA512},
	xmlECDSASHA256:    {kind: "ecdsa", hash: crypto.SHA256},
	xmlECDSASHA384:    {kind: "ecdsa", hash: crypto.SHA384},
	xmlMLDSA44:        {kind: "ml-dsa", oid: oidMLDSA44, set: &mldsa44},
	xmlMLDSA65:        {kind: "ml-dsa", oid: oidMLDSA65, set: &mldsa65},
	xmlMLDSA87:        {kind: "ml-dsa", oid: oidMLDSA87, set: &mldsa87},
	xmlSLHDSASHA2128s: {kind: "slh-dsa", oid: oidSLHDSASHA2128s, slh: slhdsa.SHA2_128s},
}

// xmlSignatureMethodURIs lists xmlSignatureMethods in a fixed order, for
// messages and documentation.
var xmlSignatureMethodURIs = []string{
	xmlRSASHA256, xmlRSASHA384, xmlRSASHA512, xmlECDSASHA256, xmlECDSASHA384,
	xmlMLDSA44, xmlMLDSA65, xmlMLDSA87, xmlSLHDSASHA2128s,
}

// spkiKey returns the raw subjectPublicKey of a certificate whose
// AlgorithmIdentifier is oid with parameters absent (RFC 9881, RFC 9909).
// Go's x509 is not relied on for keys it may not know.
func spkiKey(cert *x509.Certificate, oid asn1.ObjectIdentifier) ([]byte, bool) {
	var info struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &info)
	if err != nil || len(rest) != 0 {
		return nil, false
	}
	if !info.Algorithm.Algorithm.Equal(oid) || len(info.Algorithm.Parameters.FullBytes) != 0 {
		return nil, false
	}
	if info.PublicKey.BitLength%8 != 0 {
		return nil, false
	}
	return info.PublicKey.Bytes, true
}

// xmlSignatureKeyFits reports whether a certificate's key can make the
// method's signatures, so a misconfigured certificate is named as such.
func xmlSignatureKeyFits(method string, cert *x509.Certificate) bool {
	spec, ok := xmlSignatureMethods[method]
	if !ok || cert == nil {
		return false
	}
	switch spec.kind {
	case "rsa":
		pub, ok := cert.PublicKey.(*rsa.PublicKey)
		return ok && pub.N.BitLen() >= xmlMinRSABits
	case "ecdsa":
		pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
		return ok && xmlCurveAccepted(pub.Curve)
	case "ml-dsa":
		raw, ok := spkiKey(cert, spec.oid)
		return ok && len(raw) == spec.set.publicLen
	case "slh-dsa":
		raw, ok := spkiKey(cert, spec.oid)
		return ok && len(raw) == xmlSLHDSAPublicLen
	}
	return false
}

func xmlCurveAccepted(curve elliptic.Curve) bool {
	return curve == elliptic.P256() || curve == elliptic.P384() || curve == elliptic.P521()
}

// verifyXMLSignatureValue checks SignatureValue over the canonical SignedInfo
// octets with the configured certificate's key: RSA PKCS#1 v1.5; ECDSA with
// raw r || s (XML Signature 1.1) or DER; ML-DSA and SLH-DSA pure, empty
// context, over the octets themselves.
func verifyXMLSignatureValue(method string, cert *x509.Certificate, signed, sig []byte) bool {
	spec, ok := xmlSignatureMethods[method]
	if !ok || !xmlSignatureKeyFits(method, cert) {
		return false
	}
	switch spec.kind {
	case "rsa":
		h := spec.hash.New()
		h.Write(signed)
		return rsa.VerifyPKCS1v15(cert.PublicKey.(*rsa.PublicKey), spec.hash, h.Sum(nil), sig) == nil
	case "ecdsa":
		pub := cert.PublicKey.(*ecdsa.PublicKey)
		h := spec.hash.New()
		h.Write(signed)
		digest := h.Sum(nil)
		field := (pub.Curve.Params().BitSize + 7) / 8
		if len(sig) == 2*field {
			return verifyECDSARaw(pub, digest, sig)
		}
		return ecdsa.VerifyASN1(pub, digest, sig)
	case "ml-dsa":
		raw, _ := spkiKey(cert, spec.oid)
		return verifyMLDSA(*spec.set, raw, signed, sig, "")
	case "slh-dsa":
		raw, _ := spkiKey(cert, spec.oid)
		return verifySLHDSA(spec.slh, raw, signed, sig)
	}
	return false
}
