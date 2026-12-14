// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package saml

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"strings"
)

// The XML Signature methods the service provider signs with (AuthnRequest on
// HTTP-POST and HTTP-Redirect, ArtifactResolve). The method follows the SP
// key; signatureAlgorithm chooses another the key can make.
const (
	xmlECDSASHA512      = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512"
	xmlSLHDSASHAKE128s  = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128s"
	xmlMethodPrefixMore = "http://www.w3.org/2001/04/xmldsig-more#"
	xmlMethodPrefixPQ   = "http://www.w3.org/2026/08/xmldsig-more#"
)

// xmlSignSpec is one signing method: the JOSE name signkeys.go signs it
// under (the same primitive: RSASSA-PKCS1-v1_5, ECDSA raw r || s, ML-DSA and
// SLH-DSA pure with an empty context) and the digest the Reference uses.
type xmlSignSpec struct {
	jose      string
	digestURI string
	digest    crypto.Hash
}

var xmlSignSpecs = map[string]xmlSignSpec{
	xmlRSASHA256:       {"RS256", digest256, crypto.SHA256},
	xmlRSASHA384:       {"RS384", digest384, crypto.SHA384},
	xmlRSASHA512:       {"RS512", digest512, crypto.SHA512},
	xmlECDSASHA256:     {"ES256", digest256, crypto.SHA256},
	xmlECDSASHA384:     {"ES384", digest384, crypto.SHA384},
	xmlECDSASHA512:     {"ES512", digest512, crypto.SHA512},
	xmlMLDSA44:         {"ML-DSA-44", digest256, crypto.SHA256},
	xmlMLDSA65:         {"ML-DSA-65", digest384, crypto.SHA384},
	xmlMLDSA87:         {"ML-DSA-87", digest512, crypto.SHA512},
	xmlSLHDSASHA2128s:  {"SLH-DSA-SHA2-128s", digest256, crypto.SHA256},
	xmlSLHDSASHAKE128s: {"SLH-DSA-SHAKE-128s", digest256, crypto.SHA256},
}

// offeredXMLSignatureMethods lists xmlSignSpecs in a fixed order.
var offeredXMLSignatureMethods = []string{
	xmlRSASHA256, xmlRSASHA384, xmlRSASHA512,
	xmlECDSASHA256, xmlECDSASHA384, xmlECDSASHA512,
	xmlMLDSA44, xmlMLDSA65, xmlMLDSA87, xmlSLHDSASHA2128s, xmlSLHDSASHAKE128s,
}

// xmlMethodURI accepts a short name (rsa-sha384, ml-dsa-65) or the full URI.
func xmlMethodURI(name string) string {
	name = strings.TrimSpace(name)
	if strings.Contains(name, "#") {
		return name
	}
	for _, uri := range offeredXMLSignatureMethods {
		if strings.HasSuffix(uri, "#"+strings.ToLower(name)) {
			return uri
		}
	}
	return name
}

func shortMethod(uri string) string {
	if i := strings.LastIndexByte(uri, '#'); i >= 0 {
		return uri[i+1:]
	}
	return uri
}

// xmlSigner is the service provider's signing key, its certificate and the
// method it signs with.
type xmlSigner struct {
	key    *signingKey
	cert   *x509.Certificate
	method string
}

// xmlMethodsOf are the methods a key can make, the default first.
func xmlMethodsOf(key *signingKey) []string {
	var out []string
	for _, alg := range key.algorithms() {
		for _, uri := range offeredXMLSignatureMethods {
			if xmlSignSpecs[uri].jose == alg {
				out = append(out, uri)
			}
		}
	}
	return out
}

// newXMLSigner checks the key and certificate belong together and chooses
// the method: the key's default, or method when it is given and the key can
// make it.
func newXMLSigner(key *signingKey, cert *x509.Certificate, method string) (*xmlSigner, error) {
	methods := xmlMethodsOf(key)
	if len(methods) == 0 {
		return nil, errCode("config", "the private key is "+key.describe()+"; the service provider signs with an RSA, EC P-256/P-384/P-521, ML-DSA or SLH-DSA (SHA2-128s, SHAKE-128s) key")
	}
	if !certificateMatches(key, cert) {
		return nil, errCode("config", "the certificate is not for the private key")
	}
	chosen := methods[0]
	if strings.TrimSpace(method) != "" {
		uri := xmlMethodURI(method)
		if _, ok := xmlSignSpecs[uri]; !ok {
			names := make([]string, len(offeredXMLSignatureMethods))
			for i, m := range offeredXMLSignatureMethods {
				names[i] = shortMethod(m)
			}
			return nil, errCode("config", "signatureAlgorithm "+method+" is not one the service provider signs with ("+strings.Join(names, ", ")+")")
		}
		found := false
		for _, own := range methods {
			found = found || own == uri
		}
		if !found {
			names := make([]string, len(methods))
			for i, m := range methods {
				names[i] = shortMethod(m)
			}
			return nil, errCode("config", "signatureAlgorithm "+shortMethod(uri)+" does not fit the private key, a "+key.describe()+" (it signs "+strings.Join(names, ", ")+")")
		}
		chosen = uri
	}
	return &xmlSigner{key: key, cert: cert, method: chosen}, nil
}

// certificateMatches compares the certificate's public key with the key's.
func certificateMatches(key *signingKey, cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	switch key.kind {
	case keyKindRSA:
		pub, ok := cert.PublicKey.(*rsa.PublicKey)
		return ok && pub.Equal(key.rsa.Public())
	case keyKindEC:
		pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
		return ok && pub.Equal(key.ec.Public())
	case keyKindAKP:
		oid, ok := akpOIDOf(key.akp.alg)
		if !ok {
			return false
		}
		raw, ok := spkiKey(cert, oid)
		return ok && bytes.Equal(raw, key.akp.pub)
	}
	return false
}

// signOctets signs octets (a canonical SignedInfo, or a Redirect query).
func (s *xmlSigner) signOctets(data []byte) ([]byte, error) {
	sig, err := s.key.sign(xmlSignSpecs[s.method].jose, data)
	if err != nil {
		return nil, errCause("signature", "the message could not be signed", err)
	}
	return sig, nil
}

// rsaSHA256Signer is an rsa-sha256 signer for an RSA key and certificate.
func rsaSHA256Signer(key *rsa.PrivateKey, cert *x509.Certificate) *xmlSigner {
	return &xmlSigner{key: &signingKey{kind: keyKindRSA, rsa: key}, cert: cert, method: xmlRSASHA256}
}
