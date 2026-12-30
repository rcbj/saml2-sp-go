// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package saml

// The XML provider: the one table that says who verifies, signs and decrypts
// each XML Signature and XML Encryption algorithm (the JWS table is
// joseprovider.go's jwsProviders).
//
//   - standard: github.com/russellhaering/goxmldsig verifies and makes XML
//     Signatures (it digests the Reference, canonicalizes SignedInfo and
//     checks the SignatureValue), and github.com/crewjam/saml/xmlenc
//     transports content keys with RSA-OAEP and decrypts AES-GCM and AES-CBC.
//   - iya: this library's own code (canon.go, sigxml.go, xmlenc.go), for the
//     methods those libraries do not support. goxmldsig's method table is
//     unexported, so the wrapper chooses on the SignatureMethod before
//     goxmldsig is called; the key agreements are chosen on the
//     EncryptedKey's method before crewjam/saml is called (registering them
//     with xmlenc.RegisterDecrypter would change xmlenc for every other user
//     in the process).
//
// Moving an iya row is changing its provider here once the release its
// pending text names ships and passes the interop vectors;
// xmlprovider_test.go lists every iya row. The checks above both providers
// stay in the wrapper and do not change: the method, digest, transform and
// canonicalization allow-lists, exactly one Reference and it names the
// element being consumed, no duplicate IDs, only the configured
// certificates (a KeyInfo certificate is never trusted), RSA of 2048 bits or
// more, PKCS #1 v1.5 key transport refused, CBC only when allowed, and one
// error for every decryption failure.

import (
	"crypto/x509"
	"encoding/base64"
	"errors"

	"github.com/beevik/etree"
	"github.com/crewjam/saml/xmlenc"
	dsig "github.com/russellhaering/goxmldsig"
)

const (
	xmlPendingECDSA = "raw r || s ECDSA (XML Signature 1.1) in goxmldsig; v1.6.2 verifies and signs ASN.1 DER only, and iya-sts signs raw"
	xmlPendingPQSig = "ML-DSA and SLH-DSA SignatureMethods in goxmldsig (v1.6.2 has none, and its method table cannot be extended)"
	xmlPendingECDH  = "ECDH-ES key agreement with ConcatKDF and AES key wrap in github.com/crewjam/saml/xmlenc (v0.6.5 has none)"
	xmlPendingMLKEM = "ML-KEM with HKDF key encapsulation in github.com/crewjam/saml/xmlenc (v0.6.5 has none)"
)

// xmlProviders is the only place an XML provider is chosen: SignatureMethod
// URIs (verified and made), EncryptedKey methods and content ciphers.
var xmlProviders = map[string]joseRow{
	xmlRSASHA256:       {joseStandard, ""},
	xmlRSASHA384:       {joseStandard, ""},
	xmlRSASHA512:       {joseStandard, ""},
	xmlECDSASHA256:     {joseIya, xmlPendingECDSA},
	xmlECDSASHA384:     {joseIya, xmlPendingECDSA},
	xmlECDSASHA512:     {joseIya, xmlPendingECDSA},
	xmlMLDSA44:         {joseIya, xmlPendingPQSig},
	xmlMLDSA65:         {joseIya, xmlPendingPQSig},
	xmlMLDSA87:         {joseIya, xmlPendingPQSig},
	xmlSLHDSASHA2128s:  {joseIya, xmlPendingPQSig},
	xmlSLHDSASHAKE128s: {joseIya, xmlPendingPQSig},
	xencRSAOAEPMGF1P:   {joseStandard, ""},
	xencRSAOAEP11:      {joseStandard, ""},
	xencKWAES128:       {joseIya, xmlPendingECDH},
	xencKWAES192:       {joseIya, xmlPendingECDH},
	xencKWAES256:       {joseIya, xmlPendingECDH},
	xencMLKEM512:       {joseIya, xmlPendingMLKEM},
	xencMLKEM768:       {joseIya, xmlPendingMLKEM},
	xencMLKEM1024:      {joseIya, xmlPendingMLKEM},
	xencAES128GCM:      {joseStandard, ""},
	xencAES192GCM:      {joseStandard, ""},
	xencAES256GCM:      {joseStandard, ""},
	xencAES128CBC:      {joseStandard, ""},
	xencAES192CBC:      {joseStandard, ""},
	xencAES256CBC:      {joseStandard, ""},
}

func xmlProviderOf(uri string) string {
	return xmlProviders[uri].provider
}

// xmlVerifyStandard verifies el's enveloped signature, the direct child
// sigEl the wrapper has already checked, with goxmldsig against one
// configured certificate, and returns the element goxmldsig verified (its
// canonical form, the signature removed). idAttr is the attribute the
// Reference names (ID in SAML 2.0).
//
// goxmldsig is given a copy that holds what the wrapper decided: the
// namespaces in scope on el (so a nested element digests as it does in its
// document), no KeyInfo (only the configured certificate is used; goxmldsig
// would otherwise take the KeyInfo certificate and look it up), comments
// removed when no canonicalization Transform is listed (inclusive Canonical
// XML 1.0 without comments then applies, XML Signature section 4.4.3.2,
// where goxmldsig would serialize them), and a clock inside the
// certificate's validity (the configured certificate is trusted as given,
// expired or not, as before).
func xmlVerifyStandard(el, sigEl *etree.Element, cert *x509.Certificate, idAttr string, listsC14N bool) (*etree.Element, error) {
	copied := cloneForC14N(el)
	index := -1
	for i, token := range el.Child {
		if token == sigEl {
			index = i
		}
	}
	if index < 0 {
		return nil, errors.New("the signature is not a child of the element")
	}
	own, ok := copied.Child[index].(*etree.Element)
	if !ok {
		return nil, errors.New("the signature is not a child of the element")
	}
	// A second signature that also refers to the element (or to the whole
	// document) could be the one goxmldsig picks: refuse it.
	elementID := el.SelectAttrValue(idAttr, "")
	for _, other := range xencDescendants(copied, nsDsig, "Signature") {
		if other == own {
			continue
		}
		for _, ref := range xencDescendants(other, nsDsig, "Reference") {
			// goxmldsig's own rule for the Reference it takes: an empty
			// URI, or one whose text after the first character is the ID.
			uri := ref.SelectAttrValue("URI", "")
			if uri == "" || uri == "#"+elementID || uri[1:] == elementID {
				return nil, errors.New("another signature refers to the element")
			}
		}
	}
	for _, info := range xencChildren(own, nsDsig, "KeyInfo") {
		own.RemoveChild(info)
	}
	if !listsC14N {
		xmlRemoveComments(copied)
	}
	ctx := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}})
	ctx.IdAttribute = idAttr
	ctx.Clock = dsig.NewFakeClockAt(cert.NotBefore)
	return ctx.Validate(copied)
}

func xmlRemoveComments(el *etree.Element) {
	kept := el.Child[:0]
	for _, token := range el.Child {
		if _, isComment := token.(*etree.Comment); isComment {
			continue
		}
		if child, ok := token.(*etree.Element); ok {
			xmlRemoveComments(child)
		}
		kept = append(kept, token)
	}
	el.Child = kept
}

// xmlSignStandard makes target's enveloped signature with goxmldsig: Exclusive
// XML Canonicalization for SignedInfo and the Reference, enveloped-signature
// then exc-c14n Transforms, the method's digest, one Reference #<ID>, and a
// KeyInfo with the certificate. The caller places it (after saml:Issuer).
func xmlSignStandard(target *etree.Element, signer *xmlSigner) (*etree.Element, error) {
	if signer.key.kind != keyKindRSA {
		return nil, errors.New("goxmldsig signs only with the RSA rows")
	}
	ctx, err := dsig.NewSigningContext(signer.key.rsa, [][]byte{signer.cert.Raw})
	if err != nil {
		return nil, err
	}
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	ctx.IdAttribute = "ID"
	ctx.Prefix = "ds"
	if err := ctx.SetSignatureMethod(signer.method); err != nil {
		return nil, err
	}
	// goxmldsig canonicalizes the element it is given in place, so it is
	// given a copy (with the namespaces in scope), and the message is left
	// as it was.
	return ctx.ConstructSignature(cloneForC14N(target), true)
}

// xmlUnwrapOAEP transports a content key with RSA-OAEP through
// crewjam/saml/xmlenc. The wrapper has read and accepted the method, digest,
// MGF and OAEPparams; xmlenc is given a fresh EncryptedKey that states them
// as XML Encryption 1.1's rsa-oaep with an explicit MGF (rsa-oaep-mgf1p is
// rsa-oaep with MGF1-SHA-1, and SHA-1 is 1.1's default), so xmlenc's
// fallback to an undeclared MGF is never taken and what decrypts is exactly
// what did before.
func xmlUnwrapOAEP(key *xmlDecryptKey, digestURI, mgfURI string, label, wrapped []byte) ([]byte, error) {
	encryptedKey := etree.NewElement("EncryptedKey")
	method := encryptedKey.CreateElement("EncryptionMethod")
	method.CreateAttr("Algorithm", xencRSAOAEP11)
	method.CreateElement("DigestMethod").CreateAttr("Algorithm", digestURI)
	method.CreateElement("MGF").CreateAttr("Algorithm", mgfURI)
	if len(label) > 0 {
		method.CreateElement("OAEPparams").SetText(base64.StdEncoding.EncodeToString(label))
	}
	encryptedKey.CreateElement("CipherData").CreateElement("CipherValue").SetText(base64.StdEncoding.EncodeToString(wrapped))
	// RSA.Decrypt reads the method's parameters from the element and is
	// called directly, never through xmlenc's process-wide decrypter
	// registry, which another package can change.
	return xmlenc.OAEP_SHA256().Decrypt(key.rsa, encryptedKey)
}

// xmlContentCiphers are crewjam/saml/xmlenc's content ciphers this library
// uses, by URI. They are called directly, never through xmlenc's
// process-wide registry: another package's UnregisterDecrypter cannot take
// one away, and a decrypter another package registers under one of these
// URIs never receives a content key.
var xmlContentCiphers = map[string]xmlenc.Decrypter{
	xencAES128GCM: xmlenc.AES128GCM,
	xencAES192GCM: xmlenc.AES192GCM,
	xencAES256GCM: xmlenc.AES256GCM,
	xencAES128CBC: xmlenc.AES128CBC,
	xencAES192CBC: xmlenc.AES192CBC,
	xencAES256CBC: xmlenc.AES256CBC,
}

// xmlOpenContent decrypts the content with crewjam/saml/xmlenc: AES-GCM
// (IV || ciphertext || tag), or AES-CBC (IV || ciphertext; only the last
// padding octet is defined). The cipher is the one the wrapper accepted, and
// xmlenc is given a fresh EncryptedData without KeyInfo, so it uses the
// content key the wrapper recovered and nothing else.
func xmlOpenContent(cipherURI string, contentKey, blob []byte) ([]byte, error) {
	cipher, ok := xmlContentCiphers[cipherURI]
	if !ok {
		return nil, errors.New("the content cipher is not a standard row")
	}
	data := etree.NewElement("EncryptedData")
	data.CreateElement("EncryptionMethod").CreateAttr("Algorithm", cipherURI)
	data.CreateElement("CipherData").CreateElement("CipherValue").SetText(base64.StdEncoding.EncodeToString(blob))
	return cipher.Decrypt(contentKey, data)
}
