// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package saml

// XML Encryption decryption (shared, apart from the package line, by
// saml2-sp-go and wsfed-caep-go): the content key comes from RSA-OAEP
// (rsa-oaep-mgf1p, xmlenc11#rsa-oaep, digest and MGF1 hash independent),
// ECDH-ES with ConcatKDF and AES key wrap (XML Encryption 1.1), or ML-KEM-512/
// 768/1024 with HKDF (draft-eastlake-rfc9231bis-xmlsec-uris; nothing is
// wrapped, the HKDF output is the content key). Content: AES-GCM; AES-CBC only
// when allowed, with XML Encryption's padding rule (only the last octet is
// defined). Every cryptographic failure is the one error errXMLDecrypt, so no
// failure tells padding from key from tag.

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"strings"

	"github.com/beevik/etree"
	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
)

// errXMLDecrypt is the one error for every cryptographic decryption failure.
var errXMLDecrypt = errors.New("the encrypted element cannot be decrypted with this key")

// xmlDecryptRefusal is a refusal made before any cryptography: an algorithm
// that is not accepted, or a structure that is not XML Encryption's.
type xmlDecryptRefusal struct{ message string }

func (e *xmlDecryptRefusal) Error() string { return e.message }

func xencRefuse(format string, args ...any) error {
	return &xmlDecryptRefusal{message: fmt.Sprintf(format, args...)}
}

const (
	xencNS       = "http://www.w3.org/2001/04/xmlenc#"
	xenc11NS     = "http://www.w3.org/2009/xmlenc11#"
	xencDsigNS   = "http://www.w3.org/2000/09/xmldsig#"
	xencDsig11NS = "http://www.w3.org/2009/xmldsig11#"
	xencMoreNS   = "http://www.w3.org/2021/04/xmldsig-more#"

	xencRSAOAEPMGF1P = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"
	xencRSAOAEP11    = "http://www.w3.org/2009/xmlenc11#rsa-oaep"
	xencRSA15        = "http://www.w3.org/2001/04/xmlenc#rsa-1_5"
	xencECDHES       = "http://www.w3.org/2009/xmlenc11#ECDH-ES"
	xencConcatKDF    = "http://www.w3.org/2009/xmlenc11#ConcatKDF"
	xencHKDF         = "http://www.w3.org/2021/04/xmldsig-more#hkdf"
	xencMLKEM512     = "http://www.w3.org/2026/08/xmldsig-more#ml-kem-512"
	xencMLKEM768     = "http://www.w3.org/2026/08/xmldsig-more#ml-kem-768"
	xencMLKEM1024    = "http://www.w3.org/2026/08/xmldsig-more#ml-kem-1024"
	xencKWAES128     = "http://www.w3.org/2001/04/xmlenc#kw-aes128"
	xencKWAES192     = "http://www.w3.org/2001/04/xmlenc#kw-aes192"
	xencKWAES256     = "http://www.w3.org/2001/04/xmlenc#kw-aes256"
	xencAES128GCM    = "http://www.w3.org/2009/xmlenc11#aes128-gcm"
	xencAES192GCM    = "http://www.w3.org/2009/xmlenc11#aes192-gcm"
	xencAES256GCM    = "http://www.w3.org/2009/xmlenc11#aes256-gcm"
	xencAES128CBC    = "http://www.w3.org/2001/04/xmlenc#aes128-cbc"
	xencAES192CBC    = "http://www.w3.org/2001/04/xmlenc#aes192-cbc"
	xencAES256CBC    = "http://www.w3.org/2001/04/xmlenc#aes256-cbc"
	xencMinRSABits   = 2048
)

type xencCipher struct {
	gcm    bool
	keyLen int
}

var xencCiphers = map[string]xencCipher{
	xencAES128GCM: {true, 16}, xencAES192GCM: {true, 24}, xencAES256GCM: {true, 32},
	xencAES128CBC: {false, 16}, xencAES192CBC: {false, 24}, xencAES256CBC: {false, 32},
}

// xencContentCiphers lists the content ciphers in a fixed order (GCM first).
var xencContentCiphers = []string{xencAES256GCM, xencAES192GCM, xencAES128GCM, xencAES256CBC, xencAES192CBC, xencAES128CBC}

var xencDigests = map[string]crypto.Hash{
	"http://www.w3.org/2000/09/xmldsig#sha1":        crypto.SHA1,
	"http://www.w3.org/2001/04/xmlenc#sha256":       crypto.SHA256,
	"http://www.w3.org/2001/04/xmldsig-more#sha384": crypto.SHA384,
	"http://www.w3.org/2001/04/xmlenc#sha512":       crypto.SHA512,
}

var xencMGFs = map[string]crypto.Hash{
	"http://www.w3.org/2009/xmlenc11#mgf1sha1":   crypto.SHA1,
	"http://www.w3.org/2009/xmlenc11#mgf1sha224": crypto.SHA224,
	"http://www.w3.org/2009/xmlenc11#mgf1sha256": crypto.SHA256,
	"http://www.w3.org/2009/xmlenc11#mgf1sha384": crypto.SHA384,
	"http://www.w3.org/2009/xmlenc11#mgf1sha512": crypto.SHA512,
}

var xencPRFs = map[string]func() hash.Hash{
	"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256": sha256.New,
	"http://www.w3.org/2001/04/xmldsig-more#hmac-sha384": sha512.New384,
	"http://www.w3.org/2001/04/xmldsig-more#hmac-sha512": sha512.New,
}

var xencKeyWraps = map[string]int{xencKWAES128: 16, xencKWAES192: 24, xencKWAES256: 32}

var xencMLKEMs = map[string]int{xencMLKEM512: 512, xencMLKEM768: 768, xencMLKEM1024: 1024}

var (
	xencOIDRSA      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	xencOIDEC       = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	xencOIDMLKEM512 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 1}
	xencOIDMLKEM768 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	xencOIDMLKEM1K  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}
)

// xmlDecryptKey is a private key that decrypts: RSA (2048 bits or more), EC
// P-256/P-384/P-521, or ML-KEM-512/768/1024 (the 64-octet seed).
type xmlDecryptKey struct {
	kind  string // rsa, ec, ml-kem
	rsa   *rsa.PrivateKey
	ec    *ecdh.PrivateKey
	curve string // the EC key's curve OID, urn:oid: form
	set   int    // ML-KEM parameter set
	seed  []byte
	pub   []byte // the ML-KEM encapsulation key
}

// describe names the key type: RSA, EC P-256, ML-KEM-768.
func (k *xmlDecryptKey) describe() string {
	switch k.kind {
	case "rsa":
		return fmt.Sprintf("RSA %d", k.rsa.N.BitLen())
	case "ec":
		return "EC " + map[string]string{"urn:oid:1.2.840.10045.3.1.7": "P-256", "urn:oid:1.3.132.0.34": "P-384", "urn:oid:1.3.132.0.35": "P-521"}[k.curve]
	}
	return fmt.Sprintf("ML-KEM-%d", k.set)
}

// keyTransports are the EncryptedKey methods the key decrypts.
func (k *xmlDecryptKey) keyTransports() []string {
	switch k.kind {
	case "rsa":
		return []string{xencRSAOAEP11, xencRSAOAEPMGF1P}
	case "ec":
		return []string{xencKWAES256, xencKWAES192, xencKWAES128}
	}
	for uri, set := range xencMLKEMs {
		if set == k.set {
			return []string{uri}
		}
	}
	return nil
}

// parseXMLDecryptKey reads a PEM private key (PKCS #8; PKCS #1 and SEC 1 for
// RSA and EC).
func parseXMLDecryptKey(pemText string) (*xmlDecryptKey, error) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return nil, fmt.Errorf("no PEM block")
	}
	var info struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}
	if _, err := asn1.Unmarshal(block.Bytes, &info); err == nil {
		set := 0
		switch {
		case info.Algorithm.Algorithm.Equal(xencOIDMLKEM512):
			set = 512
		case info.Algorithm.Algorithm.Equal(xencOIDMLKEM768):
			set = 768
		case info.Algorithm.Algorithm.Equal(xencOIDMLKEM1K):
			set = 1024
		}
		if set != 0 {
			seed, err := xencMLKEMSeed(info.PrivateKey)
			if err != nil {
				return nil, err
			}
			return newMLKEMDecryptKey(set, seed)
		}
		if !info.Algorithm.Algorithm.Equal(xencOIDRSA) && !info.Algorithm.Algorithm.Equal(xencOIDEC) {
			return nil, fmt.Errorf("the key's algorithm %s does not decrypt (RSA, EC P-256/P-384/P-521 or ML-KEM)", info.Algorithm.Algorithm)
		}
	}
	var parsed any
	var err error
	if parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes); err != nil {
		if parsed, err = x509.ParsePKCS1PrivateKey(block.Bytes); err != nil {
			if parsed, err = x509.ParseECPrivateKey(block.Bytes); err != nil {
				return nil, fmt.Errorf("the private key cannot be read")
			}
		}
	}
	return xmlDecryptKeyOf(parsed)
}

// xmlDecryptKeyOf takes an RSA or EC private key.
func xmlDecryptKeyOf(key any) (*xmlDecryptKey, error) {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if k.N.BitLen() < xencMinRSABits {
			return nil, fmt.Errorf("the RSA key has %d bits; at least %d are required", k.N.BitLen(), xencMinRSABits)
		}
		return &xmlDecryptKey{kind: "rsa", rsa: k}, nil
	case *ecdsa.PrivateKey:
		ec, err := k.ECDH()
		if err != nil {
			return nil, fmt.Errorf("the EC key's curve is not P-256, P-384 or P-521")
		}
		curve := map[ecdh.Curve]string{ecdh.P256(): "urn:oid:1.2.840.10045.3.1.7", ecdh.P384(): "urn:oid:1.3.132.0.34", ecdh.P521(): "urn:oid:1.3.132.0.35"}[ec.Curve()]
		if curve == "" {
			return nil, fmt.Errorf("the EC key's curve is not P-256, P-384 or P-521")
		}
		return &xmlDecryptKey{kind: "ec", ec: ec, curve: curve}, nil
	}
	return nil, fmt.Errorf("a %T key does not decrypt (RSA, EC P-256/P-384/P-521 or ML-KEM)", key)
}

// xencMLKEMSeed takes the 64-octet seed from an ML-KEM PKCS #8 privateKey
// (RFC 9935): seed [0], or the SEQUENCE of seed and expanded key. An
// expanded key alone is refused.
func xencMLKEMSeed(der []byte) ([]byte, error) {
	if len(der) == 66 && der[0] == 0x80 && der[1] == 0x40 {
		return der[2:], nil
	}
	if len(der) > 0 && der[0] == 0x30 {
		var both struct {
			Seed     []byte
			Expanded []byte
		}
		if _, err := asn1.Unmarshal(der, &both); err == nil && len(both.Seed) == 64 {
			return both.Seed, nil
		}
	}
	return nil, fmt.Errorf("the ML-KEM private key holds no 64-octet seed (an expanded key alone is not read)")
}

func newMLKEMDecryptKey(set int, seed []byte) (*xmlDecryptKey, error) {
	key := &xmlDecryptKey{kind: "ml-kem", set: set, seed: seed}
	switch set {
	case 512:
		pub, _ := mlkem512.NewKeyFromSeed(seed)
		raw, err := pub.MarshalBinary()
		if err != nil {
			return nil, err
		}
		key.pub = raw
	case 768:
		dk, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return nil, err
		}
		key.pub = dk.EncapsulationKey().Bytes()
	case 1024:
		dk, err := mlkem.NewDecapsulationKey1024(seed)
		if err != nil {
			return nil, err
		}
		key.pub = dk.EncapsulationKey().Bytes()
	}
	return key, nil
}

// matchesCertificate reports whether cert carries the key's public key.
func (k *xmlDecryptKey) matchesCertificate(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	switch k.kind {
	case "rsa":
		pub, ok := cert.PublicKey.(*rsa.PublicKey)
		return ok && pub.Equal(k.rsa.Public())
	case "ec":
		pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			return false
		}
		ec, err := pub.ECDH()
		return err == nil && ec.Equal(k.ec.PublicKey())
	}
	oid := map[int]asn1.ObjectIdentifier{512: xencOIDMLKEM512, 768: xencOIDMLKEM768, 1024: xencOIDMLKEM1K}[k.set]
	var info struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if rest, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &info); err != nil || len(rest) != 0 {
		return false
	}
	return info.Algorithm.Algorithm.Equal(oid) && bytes.Equal(info.PublicKey.Bytes, k.pub)
}

// xmlDecryptOptions are the keys to try and whether AES-CBC is admitted.
type xmlDecryptOptions struct {
	keys     []*xmlDecryptKey
	allowCBC bool
}

func xencIs(el *etree.Element, ns, local string) bool {
	return el != nil && el.Tag == local && el.NamespaceURI() == ns
}

func xencChildren(el *etree.Element, ns, local string) []*etree.Element {
	var out []*etree.Element
	if el == nil {
		return out
	}
	for _, c := range el.ChildElements() {
		if xencIs(c, ns, local) {
			out = append(out, c)
		}
	}
	return out
}

func xencChild(el *etree.Element, ns, local string) *etree.Element {
	if found := xencChildren(el, ns, local); len(found) == 1 {
		return found[0]
	}
	return nil
}

func xencDescendants(el *etree.Element, ns, local string) []*etree.Element {
	var out []*etree.Element
	if el == nil {
		return out
	}
	for _, c := range el.ChildElements() {
		if xencIs(c, ns, local) {
			out = append(out, c)
		}
		out = append(out, xencDescendants(c, ns, local)...)
	}
	return out
}

func xencAlgorithm(el *etree.Element) string {
	if el == nil {
		return ""
	}
	return el.SelectAttrValue("Algorithm", "")
}

func xencBase64(el *etree.Element) ([]byte, error) {
	if el == nil {
		return nil, errXMLDecrypt
	}
	var text strings.Builder
	for _, token := range el.Child {
		if data, ok := token.(*etree.CharData); ok {
			text.WriteString(data.Data)
		}
	}
	raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(text.String()), ""))
	if err != nil {
		return nil, errXMLDecrypt
	}
	return raw, nil
}

func xencCipherValue(el *etree.Element) ([]byte, error) {
	return xencBase64(xencChild(xencChild(el, xencNS, "CipherData"), xencNS, "CipherValue"))
}

func orNoneText(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

// xmlDecrypt decrypts the xenc:EncryptedData in container (container itself,
// or its child, as in saml:EncryptedAssertion) with the first EncryptedKey
// one of the keys opens. It returns a *xmlDecryptRefusal for an algorithm or
// structure it does not accept, and errXMLDecrypt for every other failure.
func xmlDecrypt(container *etree.Element, opts xmlDecryptOptions) ([]byte, error) {
	data := container
	if !xencIs(container, xencNS, "EncryptedData") {
		found := xencChildren(container, xencNS, "EncryptedData")
		if len(found) != 1 {
			return nil, xencRefuse("<%s> must hold one xenc:EncryptedData", container.Tag)
		}
		data = found[0]
	}
	methods := xencChildren(data, xencNS, "EncryptionMethod")
	if len(methods) != 1 {
		return nil, xencRefuse("the EncryptedData names no content cipher")
	}
	cipherURI := xencAlgorithm(methods[0])
	spec, ok := xencCiphers[cipherURI]
	if !ok {
		return nil, xencRefuse("the content is encrypted with %s, which is not accepted (AES-GCM; AES-CBC only when allowed)", orNoneText(cipherURI))
	}
	if !spec.gcm && !opts.allowCBC {
		return nil, xencRefuse("the content is encrypted with %s; AES-CBC is refused unless it is allowed", cipherURI)
	}
	encryptedKeys := xencDescendants(container, xencNS, "EncryptedKey")
	if len(encryptedKeys) == 0 {
		return nil, xencRefuse("the EncryptedData carries no xenc:EncryptedKey")
	}
	ciphertext, err := xencCipherValue(data)
	if err != nil {
		return nil, errXMLDecrypt
	}
	tried := false
	var refusal error
	for _, encryptedKey := range encryptedKeys {
		for _, key := range opts.keys {
			contentKey, err := xencContentKey(encryptedKey, key, cipherURI, spec.keyLen)
			var refused *xmlDecryptRefusal
			if errors.As(err, &refused) {
				refusal = err
				continue
			}
			tried = true
			if err != nil {
				continue
			}
			plain, err := xencOpen(spec, contentKey, ciphertext)
			if err == nil {
				return plain, nil
			}
		}
	}
	if !tried && refusal != nil {
		return nil, refusal
	}
	return nil, errXMLDecrypt
}

// xencContentKey recovers the content key from one EncryptedKey with one
// key. A method the key cannot open is a refusal; everything after that is
// errXMLDecrypt.
func xencContentKey(encryptedKey *etree.Element, key *xmlDecryptKey, cipherURI string, keyLen int) ([]byte, error) {
	method := xencChild(encryptedKey, xencNS, "EncryptionMethod")
	alg := xencAlgorithm(method)
	switch {
	case alg == xencRSAOAEPMGF1P || alg == xencRSAOAEP11:
		if key.kind != "rsa" {
			return nil, xencRefuse("the content key is wrapped with RSA-OAEP, and no RSA key is configured")
		}
		return xencOAEP(encryptedKey, method, alg, key, keyLen)
	case xencKeyWraps[alg] != 0:
		if key.kind != "ec" {
			return nil, xencRefuse("the content key is wrapped with an ECDH-ES key, and no EC key is configured")
		}
		return xencECDH(encryptedKey, alg, key, keyLen)
	case xencMLKEMs[alg] != 0:
		if key.kind != "ml-kem" || key.set != xencMLKEMs[alg] {
			return nil, xencRefuse("the content key is encapsulated with %s, and no ML-KEM-%d key is configured", alg, xencMLKEMs[alg])
		}
		return xencMLKEM(encryptedKey, method, alg, key, cipherURI, keyLen)
	case alg == xencRSA15:
		return nil, xencRefuse("the content key is wrapped with RSA PKCS #1 v1.5 (rsa-1_5), which is refused")
	}
	return nil, xencRefuse("the content key is wrapped with %s, which is not accepted (RSA-OAEP, ECDH-ES with AES key wrap, ML-KEM)", orNoneText(alg))
}

// xencOAEP is RSA-OAEP: the digest from DigestMethod (default SHA-1), the
// MGF1 hash from xenc11:MGF for xmlenc11#rsa-oaep (default SHA-1; always
// SHA-1 for rsa-oaep-mgf1p), each independent of the other.
func xencOAEP(encryptedKey, method *etree.Element, alg string, key *xmlDecryptKey, keyLen int) ([]byte, error) {
	digest := crypto.SHA1
	if dm := xencChild(method, xencDsigNS, "DigestMethod"); dm != nil {
		found, ok := xencDigests[xencAlgorithm(dm)]
		if !ok {
			return nil, xencRefuse("the OAEP digest %s is not accepted", orNoneText(xencAlgorithm(dm)))
		}
		digest = found
	}
	mgf := crypto.SHA1
	if alg == xencRSAOAEP11 {
		if m := xencChild(method, xenc11NS, "MGF"); m != nil {
			found, ok := xencMGFs[xencAlgorithm(m)]
			if !ok {
				return nil, xencRefuse("the OAEP mask generation function %s is not accepted", orNoneText(xencAlgorithm(m)))
			}
			mgf = found
		}
	}
	var label []byte
	if p := xencChild(method, xencNS, "OAEPparams"); p != nil {
		raw, err := xencBase64(p)
		if err != nil {
			return nil, errXMLDecrypt
		}
		label = raw
	}
	wrapped, err := xencCipherValue(encryptedKey)
	if err != nil {
		return nil, errXMLDecrypt
	}
	plain, err := key.rsa.Decrypt(rand.Reader, wrapped, &rsa.OAEPOptions{Hash: digest, MGFHash: mgf, Label: label})
	if err != nil || len(plain) != keyLen {
		return nil, errXMLDecrypt
	}
	return plain, nil
}

// xencECDH is ECDH-ES (XML Encryption 1.1 section 5.6.2) with ConcatKDF and
// AES key wrap: Z from the originator's key, KEK = ConcatKDF(Z, OtherInfo =
// AlgorithmID || PartyUInfo || PartyVInfo, each without its padding-bits
// octet), content key = AES-KW-unwrap(KEK, CipherValue).
func xencECDH(encryptedKey *etree.Element, wrapAlg string, key *xmlDecryptKey, keyLen int) ([]byte, error) {
	keyInfo := xencChild(encryptedKey, xencDsigNS, "KeyInfo")
	agreement := xencChild(keyInfo, xencNS, "AgreementMethod")
	if xencAlgorithm(agreement) != xencECDHES {
		return nil, xencRefuse("the key agreement is %s; only ECDH-ES is accepted", orNoneText(xencAlgorithm(agreement)))
	}
	kdf := xencChild(agreement, xenc11NS, "KeyDerivationMethod")
	if xencAlgorithm(kdf) != xencConcatKDF {
		return nil, xencRefuse("the key derivation is %s; only ConcatKDF is accepted", orNoneText(xencAlgorithm(kdf)))
	}
	params := xencChild(kdf, xenc11NS, "ConcatKDFParams")
	digest, ok := xencDigests[xencAlgorithm(xencChild(params, xencDsigNS, "DigestMethod"))]
	if params == nil || !ok || digest == crypto.SHA1 {
		return nil, xencRefuse("ConcatKDF needs a SHA-256, SHA-384 or SHA-512 DigestMethod")
	}
	var other []byte
	for _, name := range []string{"AlgorithmID", "PartyUInfo", "PartyVInfo"} {
		raw, err := hex.DecodeString(params.SelectAttrValue(name, ""))
		if err != nil || len(raw) == 0 || raw[0] != 0 {
			return nil, xencRefuse("ConcatKDFParams %s is not a whole-octet hexBinary bit string", name)
		}
		other = append(other, raw[1:]...)
	}
	ecValue := xencChild(xencChild(xencChild(agreement, xencNS, "OriginatorKeyInfo"), xencDsigNS, "KeyValue"), xencDsig11NS, "ECKeyValue")
	curve := xencChild(ecValue, xencDsig11NS, "NamedCurve").SelectAttrValue("URI", "")
	if ecValue == nil || curve == "" {
		return nil, xencRefuse("the originator's key is not a dsig11:ECKeyValue with a NamedCurve")
	}
	if curve != key.curve {
		return nil, xencRefuse("the originator's curve %s is not the configured EC key's", curve)
	}
	point, err := xencBase64(xencChild(ecValue, xencDsig11NS, "PublicKey"))
	if err != nil {
		return nil, errXMLDecrypt
	}
	peer, err := key.ec.Curve().NewPublicKey(point)
	if err != nil {
		return nil, errXMLDecrypt
	}
	z, err := key.ec.ECDH(peer)
	if err != nil {
		return nil, errXMLDecrypt
	}
	kekLen := xencKeyWraps[wrapAlg]
	var kek []byte
	for counter := uint32(1); len(kek) < kekLen; counter++ {
		h := digest.New()
		h.Write(binary.BigEndian.AppendUint32(nil, counter))
		h.Write(z)
		h.Write(other)
		kek = h.Sum(kek)
	}
	wrapped, err := xencCipherValue(encryptedKey)
	if err != nil {
		return nil, errXMLDecrypt
	}
	plain, err := xencKeyUnwrap(kek[:kekLen], wrapped)
	if err != nil || len(plain) != keyLen {
		return nil, errXMLDecrypt
	}
	return plain, nil
}

// xencMLKEM decapsulates and derives the content key with HKDF (salt
// absent, info the decoded Info, length KeyLength, which must be the
// cipher's key length).
func xencMLKEM(encryptedKey, method *etree.Element, alg string, key *xmlDecryptKey, cipherURI string, keyLen int) ([]byte, error) {
	kdf := xencChild(method, xenc11NS, "KeyDerivationMethod")
	if xencAlgorithm(kdf) != xencHKDF {
		return nil, xencRefuse("ML-KEM needs the HKDF KeyDerivationMethod (%s)", xencHKDF)
	}
	params := xencChild(kdf, xencMoreNS, "HKDFParams")
	prf, ok := xencPRFs[xencAlgorithm(xencChild(params, xencMoreNS, "PRF"))]
	if params == nil || !ok {
		return nil, xencRefuse("HKDFParams needs a PRF of hmac-sha256, hmac-sha384 or hmac-sha512")
	}
	lengthEl := xencChild(params, xencMoreNS, "KeyLength")
	if lengthEl == nil || strings.TrimSpace(lengthEl.Text()) != fmt.Sprint(keyLen) {
		return nil, xencRefuse("HKDF KeyLength must be %d octets, the content cipher's key", keyLen)
	}
	var info []byte
	if infoEl := xencChild(params, xencMoreNS, "Info"); infoEl != nil {
		raw, err := xencBase64(infoEl)
		if err != nil {
			return nil, errXMLDecrypt
		}
		info = raw
	}
	var salt []byte
	if saltEl := xencChild(params, xencMoreNS, "Salt"); saltEl != nil {
		raw, err := xencBase64(saltEl)
		if err != nil {
			return nil, errXMLDecrypt
		}
		salt = raw
	}
	ct, err := xencCipherValue(encryptedKey)
	if err != nil {
		return nil, errXMLDecrypt
	}
	var ss []byte
	switch key.set {
	case 512:
		if len(ct) != mlkem512.CiphertextSize {
			return nil, errXMLDecrypt
		}
		_, dk := mlkem512.NewKeyFromSeed(key.seed)
		ss = make([]byte, mlkem512.SharedKeySize)
		dk.DecapsulateTo(ss, ct)
	case 768:
		dk, err := mlkem.NewDecapsulationKey768(key.seed)
		if err != nil {
			return nil, errXMLDecrypt
		}
		if ss, err = dk.Decapsulate(ct); err != nil {
			return nil, errXMLDecrypt
		}
	case 1024:
		dk, err := mlkem.NewDecapsulationKey1024(key.seed)
		if err != nil {
			return nil, errXMLDecrypt
		}
		if ss, err = dk.Decapsulate(ct); err != nil {
			return nil, errXMLDecrypt
		}
	}
	out, err := hkdf.Key(prf, ss, salt, string(info), keyLen)
	if err != nil {
		return nil, errXMLDecrypt
	}
	return out, nil
}

// xencKeyUnwrap is AES Key Unwrap (RFC 3394).
func xencKeyUnwrap(kek, wrapped []byte) ([]byte, error) {
	if len(wrapped) < 24 || len(wrapped)%8 != 0 {
		return nil, errXMLDecrypt
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, errXMLDecrypt
	}
	n := len(wrapped)/8 - 1
	a := append([]byte(nil), wrapped[:8]...)
	r := append([]byte(nil), wrapped[8:]...)
	buf := make([]byte, 16)
	for j := 5; j >= 0; j-- {
		for i := n; i >= 1; i-- {
			copy(buf, a)
			t := binary.BigEndian.Uint64(buf[:8]) ^ uint64(n*j+i)
			binary.BigEndian.PutUint64(buf[:8], t)
			copy(buf[8:], r[8*(i-1):8*i])
			block.Decrypt(buf, buf)
			copy(a, buf[:8])
			copy(r[8*(i-1):8*i], buf[8:])
		}
	}
	if subtle.ConstantTimeCompare(a, []byte{0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6}) != 1 {
		return nil, errXMLDecrypt
	}
	return r, nil
}

// xencOpen decrypts the content: GCM is IV(12) || ciphertext || tag(16);
// CBC is IV(16) || ciphertext, and only the last octet of the padding (its
// length, 1 to 16) is defined (XML Encryption 1.1 section 5.2).
func xencOpen(spec xencCipher, contentKey, blob []byte) ([]byte, error) {
	if len(contentKey) != spec.keyLen {
		return nil, errXMLDecrypt
	}
	block, err := aes.NewCipher(contentKey)
	if err != nil {
		return nil, errXMLDecrypt
	}
	if spec.gcm {
		if len(blob) < 12+16 {
			return nil, errXMLDecrypt
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, errXMLDecrypt
		}
		plain, err := gcm.Open(nil, blob[:12], blob[12:], nil)
		if err != nil {
			return nil, errXMLDecrypt
		}
		return plain, nil
	}
	if len(blob) < 32 || len(blob)%16 != 0 {
		return nil, errXMLDecrypt
	}
	plain := make([]byte, len(blob)-16)
	cipher.NewCBCDecrypter(block, blob[:16]).CryptBlocks(plain, blob[16:])
	pad := int(plain[len(plain)-1])
	if pad < 1 || pad > 16 {
		return nil, errXMLDecrypt
	}
	return plain[:len(plain)-pad], nil
}
