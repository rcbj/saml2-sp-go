// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package saml

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
)

// jwsAlg is the key type an algorithm is verified with. Who verifies it is
// jwsProviders (joseprovider.go).
type jwsAlg struct {
	kty string
}

var jwsAlgs = map[string]jwsAlg{
	"RS256":   {"RSA"},
	"RS384":   {"RSA"},
	"RS512":   {"RSA"},
	"PS256":   {"RSA"},
	"PS384":   {"RSA"},
	"PS512":   {"RSA"},
	"ES256":   {"EC"},
	"ES384":   {"EC"},
	"ES512":   {"EC"},
	"ES256K":  {"EC"},
	"EdDSA":   {"OKP"},
	"Ed25519": {"OKP"},
}

// pqJWSAlgs are verified with an AKP key (RFC 9964): ML-DSA (FIPS 204),
// SLH-DSA (FIPS 205) and composite ML-DSA (draft-ietf-jose-pq-composite-sigs).
var pqJWSAlgs = []string{
	"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s",
	"ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
	"ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448",
}

func init() {
	for _, alg := range pqJWSAlgs {
		jwsAlgs[alg] = jwsAlg{"AKP"}
	}
}

// supportedJWSAlgs are the algorithms a Security Event Token may use.
var supportedJWSAlgs = []string{
	"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "ES256K", "EdDSA", "Ed25519",
	"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s",
	"ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
	"ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448",
}

func supportedJWS() string {
	return strings.Join(supportedJWSAlgs, ", ")
}

// minRSABits is the smallest RSA modulus a signature is accepted from.
const minRSABits = 2048

var b64urlRE = regexp.MustCompile(`^[A-Za-z0-9_-]*$`)

func b64urlDecode(value, what string) ([]byte, error) {
	if !b64urlRE.MatchString(value) {
		return nil, errCode("signature", "the SET's "+what+" is not base64url")
	}
	pad := strings.Repeat("=", (4-len(value)%4)%4)
	// Strict: unused trailing bits must be zero, so one token has one
	// encoding.
	out, err := base64.URLEncoding.Strict().DecodeString(value + pad)
	if err != nil {
		return nil, errCode("signature", "the SET's "+what+" is not base64url")
	}
	return out, nil
}

// keyForJWK reads a transmitter's public JWK for the provider of its
// algorithm (jwsProviders): jwx imports the standard keys (RSA, EC on
// P-256/384/521, OKP Ed25519, AKP ML-DSA); an EC secp256k1 key, an OKP Ed448
// key and an AKP SLH-DSA or composite key are read here, for the iya
// verifier.
func keyForJWK(jwk map[string]any) (any, error) {
	kty := stringOf(jwk["kty"])
	kid := stringOf(jwk["kid"])
	cannot := func(why string) error {
		return errCode("signature", "the transmitter's key "+kid+" cannot be read: "+why)
	}
	switch {
	case kty == "OKP" && stringOf(jwk["crv"]) == "Ed448":
		raw, err := b64urlDecode(stringOf(jwk["x"]), "key")
		if err != nil {
			return nil, err
		}
		key, err := ed448FromX(raw)
		if err != nil {
			return nil, cannot(err.Error())
		}
		return key, nil
	case kty == "EC" && stringOf(jwk["crv"]) == "secp256k1":
		key, err := joseSecp256k1Key(jwk)
		if err != nil {
			return nil, cannot(err.Error())
		}
		return key, nil
	case kty == "AKP" && jwsProviderOf(stringOf(jwk["alg"]), "") == joseIya:
		key, err := akpFromJWK(jwk)
		if err != nil {
			return nil, cannot(err.Error())
		}
		return key, nil
	case kty == "AKP":
		if _, err := akpFromJWK(jwk); err != nil {
			return nil, cannot(err.Error())
		}
	case kty == "OKP" && stringOf(jwk["crv"]) != "Ed25519",
		kty == "EC" && !containsText([]string{"P-256", "P-384", "P-521", "secp256k1"}, stringOf(jwk["crv"])):
		return nil, cannot("unsupported curve")
	case kty != "RSA" && kty != "EC" && kty != "OKP":
		return nil, cannot("unsupported kty " + kty)
	}
	// The key members are base64url, decoded strictly, before jwx sees them.
	for _, member := range []string{"n", "e", "x", "y"} {
		if text, ok := jwk[member].(string); ok {
			if _, err := b64urlDecode(text, "key"); err != nil {
				return nil, err
			}
		}
	}
	key, err := joseStandardKey(jwk, 0)
	if err != nil {
		return nil, cannot(err.Error())
	}
	return key, nil
}

// verifyJWS checks a signature over a JWS signing input with a key from
// keyForJWK: jwx's verifier for a standard key (RSA of 2048 bits or more),
// sigalgs.go for an iya one.
func verifyJWS(key any, alg string, spec jwsAlg, data, sig []byte) bool {
	switch pub := key.(type) {
	case ed448PublicKey:
		// EdDSA runs the curve the key names (RFC 8037); Ed25519 only Ed25519.
		return alg == "EdDSA" && verifyEd448(pub, data, sig)
	case joseIyaVerifier:
		return pub.VerifyJOSE(alg, data, sig)
	case jwk.Key:
		if pub.KeyType().String() != spec.kty || !joseKeyFits(alg, pub, minRSABits) {
			return false
		}
		algorithm, err := joseAlgorithm(alg)
		if err != nil {
			return false
		}
		verifier, err := jws.VerifierFor(algorithm)
		return err == nil && verifier.Verify(pub, data, sig) == nil
	}
	return false
}

// VerifyCompactJWS checks a Security Event Token against the transmitter's keys.
func VerifyCompactJWS(token string, keys []map[string]any) (map[string]any, map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, nil, errCode("signature", "the SET is not a compact JWS")
	}
	headerRaw, err := b64urlDecode(parts[0], "header")
	if err != nil {
		return nil, nil, err
	}
	payloadRaw, err := b64urlDecode(parts[1], "payload")
	if err != nil {
		return nil, nil, err
	}
	var header any
	var payload any
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		return nil, nil, errCause("signature", "the SET's header or payload is not JSON", err)
	}
	if err := json.Unmarshal(payloadRaw, &payload); err != nil {
		return nil, nil, errCause("signature", "the SET's header or payload is not JSON", err)
	}
	headerObj, okH := header.(map[string]any)
	payloadObj, okP := payload.(map[string]any)
	if !okH || !okP {
		return nil, nil, errCode("signature", "the SET's header or payload is not a JSON object")
	}
	alg := stringOf(headerObj["alg"])
	spec, ok := jwsAlgs[alg]
	if !ok {
		shown := alg
		if shown == "" {
			shown = "(no alg)"
		}
		return nil, nil, errCode("signature", "the SET is signed with "+shown+", which this receiver does not verify ("+supportedJWS()+")")
	}
	if _, crit := headerObj["crit"]; crit {
		return nil, nil, errCode("signature", "the SET's header has a crit member this receiver does not understand")
	}
	kid := ""
	if text, ok := headerObj["kid"].(string); ok {
		kid = text
	}
	var candidates []map[string]any
	for _, key := range keys {
		if kid != "" && stringOf(key["kid"]) != kid {
			continue
		}
		// The key type, curve and (for AKP) bound algorithm must fit alg.
		if !jwkFitsAlg(alg, key) {
			continue
		}
		if use := stringOf(key["use"]); use != "" && use != "sig" {
			continue
		}
		if keyAlg := stringOf(key["alg"]); keyAlg != "" && keyAlg != alg {
			continue
		}
		candidates = append(candidates, key)
	}
	if len(candidates) == 0 {
		which := ""
		if kid != "" {
			which = " with kid " + kid
		}
		return nil, nil, errCode("signature", "the transmitter publishes no "+spec.kty+" signing key"+which)
	}
	data := []byte(parts[0] + "." + parts[1])
	signature, err := b64urlDecode(parts[2], "signature")
	if err != nil {
		return nil, nil, err
	}
	for _, jwk := range candidates {
		key, err := keyForJWK(jwk)
		if err != nil {
			continue
		}
		verified, ok := joseVerifyToken(token, alg, key, minRSABits, data, signature)
		if !ok {
			continue
		}
		if verified != nil {
			// Only what jwx verified is returned.
			var fromJWX map[string]any
			if err := json.Unmarshal(verified, &fromJWX); err != nil || fromJWX == nil {
				continue
			}
			payloadObj = fromJWX
		}
		return headerObj, payloadObj, nil
	}
	return nil, nil, errCode("signature", "the SET's signature does not verify against the transmitter's keys")
}
