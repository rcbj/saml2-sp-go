# saml2-sp

Server-side SAML 2.0 service provider for Go. It sends a signed `AuthnRequest` on HTTP-Redirect or HTTP-POST, accepts a `Response` on HTTP-POST, HTTP-Redirect, or HTTP-Artifact, verifies XML signatures, decrypts encrypted assertions, and can poll a Shared Signals transmitter for CAEP and RISC events.

License: MIT. `develop` and `main` are one commit. A release happens when the library's files changed since the last release's tag: `release.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published.

## Usage

```go
sp, err := saml.FromFile("saml.json", nil, nil)
relay := "/home"
request, err := sp.Login(saml.LoginOptions{RelayState: &relay})
who, err := sp.Acs(method, rawURL, body, []string{request.ID})
```

The module is `github.com/rcbj/saml2-sp-go` and the package is `saml`. `saml.json` uses the same keys as the Python service provider: `entityId`, `acsUrl`, `privateKey`, `certificate`, `idpMetadata`, and the optional `requestBinding`, `responseBinding`, `idpCa`, `idpEntityId`, `nameIdFormat`, `clockSkewSeconds`, `wantAssertionsSigned`, `wantAssertionsEncrypted`, `allowUnsolicited`, and `signals`. A value may be PEM text, a file path, or an `env:` / `file:` placeholder. `signals` omitted or `true` leaves the Shared Signals receiver available and is omitted from the resolved configuration. `false` turns it off, does not require transmitter metadata, and is stored as `signals: false`. Any other value is a configuration error: `signals must be true or false`. SAML does not send OAuth scopes, so the flag does not change the `AuthnRequest`.

`Login` returns a redirect URL or `PostFormHTML` fields. `Acs` accepts a POST body as a string or a map. Artifact resolution is a signed SOAP `ArtifactResolve`. What it signs, verifies and decrypts, and with which algorithms, is under [Signature algorithms](#signature-algorithms) and [Encryption algorithms](#encryption-algorithms). Success is `urn:oasis:names:tc:SAML:2.0:status:Success`.

```sh
docker compose build
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/app/demo" \
  saml2-sp-go-demo \
  saml2-sp generate-keys --config demo/saml.json
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/app/demo" \
  saml2-sp-go-demo \
  saml2-sp metadata --config demo/saml.json
```

## Shared Signals

```go
receiver, err := saml.NewSignalsReceiver(saml.ReceiverOptions{
    Transmitter: "https://idp.example",
    OnEndSessions: func(ids []string, event *saml.SignalEvent) error { return nil },
})
receiver.Track(localID, login, nil)
err = receiver.Start()
receiver.Stop()
```

The receiver discovers the transmitter, keeps one poll stream (`urn:ietf:rfc:8936`), and verifies each Security Event Token against the published JWKS. `Stop` waits until a poll already running has finished. By default a session ends on `session-revoked`, `account-disabled`, `account-purged`, `credential-compromise`, and `sessions-revoked`.

## Embedded PEP

A `pep` object asks iya-sts whether a signed-in person may use a resource. The module is `github.com/rcbj/iya-pep-go` (package `pep`). **The PEP is optional, and compiled only with the `iyapep` build tag** (`go build -tags iyapep`), as Rust's library has an optional `pep` feature. Without the tag nothing links iya-pep-go, `Pep`, `Decide`, `DecideSession`, `SetPep` and `StatusMap` do not exist, and a configuration with a `pep` section is refused at load: `pep is configured, and this build has no embedded PEP: build with -tags iyapep (github.com/rcbj/iya-pep-go)`. `go.mod` requires the module by its released version (`v0.1.0`), never by a commit. The test stage runs the suite without the tag and with it, the demo is built with it, and the PEP tests do not skip. `docs/remote-pep.md` is the guide.

The application's name is this service provider's `entityId`. `pdpUrl` defaults to the identity provider's entityID. Only a Permit is HTTP 200. A Deny and every PEP failure are 403. Add Subject and Remove Subject are on unless `ssf.addSubjects` is false: the person is added at sign-in and removed when their last sign-in ends, and a refusal is reported once and does not fail the sign-in. The application itself is added as an opaque subject and is never removed. `scripts/configure_iya_sts.py --pep` issues the receiver's TLS client certificate (`ssf.clientCertificate` and `ssf.clientKey`) and writes the section. The PEP's key is not the SP key and not `ssf.clientKey`.

## Signature algorithms

Every signature an iya-sts identity provider can put on what this library receives is verified: JWS on Security Event Tokens (`sigalgs.go`, `jws.go`) and XML Signature on SAML Responses, assertions and ArtifactResponses, and on HTTP-Redirect query strings (`sigxml.go`, `canon.go`, `bindings.go`). The verifier takes the algorithm from its own list and the key, never from the token alone.

### Verified

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | JWS, RSASSA-PKCS1-v1_5 with SHA-256 | Security Event Tokens (`VerifyCompactJWS`) | RSA key of 2048 bits or more |
| `RS384` | JWS, RSASSA-PKCS1-v1_5 with SHA-384 | Security Event Tokens (`VerifyCompactJWS`) | RSA key of 2048 bits or more |
| `RS512` | JWS, RSASSA-PKCS1-v1_5 with SHA-512 | Security Event Tokens (`VerifyCompactJWS`) | RSA key of 2048 bits or more |
| `PS256` | JWS, RSASSA-PSS with SHA-256 | Security Event Tokens (`VerifyCompactJWS`) | RSA key of 2048 bits or more; salt length = hash length |
| `PS384` | JWS, RSASSA-PSS with SHA-384 | Security Event Tokens (`VerifyCompactJWS`) | RSA key of 2048 bits or more; salt length = hash length |
| `PS512` | JWS, RSASSA-PSS with SHA-512 | Security Event Tokens (`VerifyCompactJWS`) | RSA key of 2048 bits or more; salt length = hash length |
| `ES256` | JWS, ECDSA P-256 with SHA-256 | Security Event Tokens (`VerifyCompactJWS`) | `EC` key on `P-256`; fixed-width `r \|\| s`, never DER |
| `ES384` | JWS, ECDSA P-384 with SHA-384 | Security Event Tokens (`VerifyCompactJWS`) | `EC` key on `P-384`; fixed-width `r \|\| s` |
| `ES512` | JWS, ECDSA P-521 with SHA-512 | Security Event Tokens (`VerifyCompactJWS`) | `EC` key on `P-521`; fixed-width `r \|\| s` |
| `ES256K` | JWS, ECDSA secp256k1 with SHA-256 (RFC 8812) | Security Event Tokens (`VerifyCompactJWS`) | `EC` key on `secp256k1` |
| `EdDSA` | JWS, EdDSA (RFC 8037): Ed25519 or Ed448 | Security Event Tokens (`VerifyCompactJWS`) | `OKP` key; its `crv` (`Ed25519` or `Ed448`) decides the curve. Ed448 with an empty context |
| `Ed25519` | JWS, Ed25519 (RFC 9864 name) | Security Event Tokens (`VerifyCompactJWS`) | `OKP` key on `Ed25519` only. iya-sts never signs with this name; the test proves it with a locally made token |
| `ML-DSA-44` | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key whose `alg` is `ML-DSA-44`; pure, empty context |
| `ML-DSA-65` | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key whose `alg` is `ML-DSA-65`; pure, empty context |
| `ML-DSA-87` | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key whose `alg` is `ML-DSA-87`; pure, empty context |
| `SLH-DSA-SHA2-128s` | JWS, SLH-DSA (FIPS 205) | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; pure, empty context; draft name |
| `SLH-DSA-SHAKE-128s` | JWS, SLH-DSA (FIPS 205) | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; pure, empty context; draft name |
| `ML-DSA-44-ES256` | JWS, composite ML-DSA-44 + ECDSA P-256 | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; -03 and -07; draft name |
| `ML-DSA-65-ES256` | JWS, composite ML-DSA-65 + ECDSA P-256 | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; -03 and -07; draft name |
| `ML-DSA-65-ES384` | JWS, composite ML-DSA-65 + ECDSA P-384 | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; -07; draft name |
| `ML-DSA-87-ES384` | JWS, composite ML-DSA-87 + ECDSA P-384 | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; -03 and -07; draft name |
| `ML-DSA-44-Ed25519` | JWS, composite ML-DSA-44 + Ed25519 | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; -03 and -07; draft name |
| `ML-DSA-65-Ed25519` | JWS, composite ML-DSA-65 + Ed25519 | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; -03 name (dropped from -07) |
| `ML-DSA-87-Ed448` | JWS, composite ML-DSA-87 + Ed448 | Security Event Tokens (`VerifyCompactJWS`) | `AKP` key; -03 name (dropped from -07); SHAKE256 pre-hash, 64 octets |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` | XML Signature, RSA PKCS#1 v1.5 with SHA-256 (RFC 9231) | Response, Assertion, ArtifactResponse; HTTP-Redirect `SAMLResponse` query | RSA certificate key of 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha384` | XML Signature, RSA PKCS#1 v1.5 with SHA-384 (RFC 9231) | Response, Assertion, ArtifactResponse; HTTP-Redirect `SAMLResponse` query | RSA certificate key of 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha512` | XML Signature, RSA PKCS#1 v1.5 with SHA-512 (RFC 9231) | Response, Assertion, ArtifactResponse; HTTP-Redirect `SAMLResponse` query | RSA certificate key of 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256` | XML Signature, ECDSA with SHA-256 (RFC 9231) | Response, Assertion, ArtifactResponse; HTTP-Redirect `SAMLResponse` query | EC certificate key on P-256, P-384 or P-521; raw `r \|\| s` (XML Signature 1.1), DER also read. See rcbj/iya-sts#2692 below |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384` | XML Signature, ECDSA with SHA-384 (RFC 9231) | Response, Assertion, ArtifactResponse; HTTP-Redirect `SAMLResponse` query | As ecdsa-sha256 |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44` | XML Signature, ML-DSA-44 | Response, Assertion, ArtifactResponse; HTTP-Redirect `SAMLResponse` query | Certificate key id-ml-dsa-44 (RFC 9881); pure, empty context; draft URI |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65` | XML Signature, ML-DSA-65 | Response, Assertion, ArtifactResponse; HTTP-Redirect `SAMLResponse` query | Certificate key id-ml-dsa-65 (RFC 9881); pure, empty context; draft URI |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87` | XML Signature, ML-DSA-87 | Response, Assertion, ArtifactResponse; HTTP-Redirect `SAMLResponse` query | Certificate key id-ml-dsa-87 (RFC 9881); pure, empty context; draft URI |
| `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s` | XML Signature, SLH-DSA-SHA2-128s | Response, Assertion, ArtifactResponse; HTTP-Redirect `SAMLResponse` query | Certificate key id-slh-dsa-sha2-128s (RFC 9909); pure, empty context; draft URI |

- **Certificate keys (XML).** The signing key is the identity provider's certificate from the configuration or its metadata; a KeyInfo certificate is never trusted on its own. Accepted keys: RSA of 2048 bits or more, EC on P-256, P-384 or P-521, ML-DSA-44/65/87 (`2.16.840.1.101.3.4.3.17`-`.19`) and SLH-DSA-SHA2-128s (`2.16.840.1.101.3.4.3.20`), parameters absent; the post-quantum subjectPublicKeyInfo is read with `encoding/asn1`. A certificate whose key does not fit the SignatureMethod never verifies. The DigestMethod is SHA-256, SHA-384 or SHA-512, read from the Reference.
- **HTTP-Redirect binding.** An identity provider's signed `SAMLResponse` query (`SigAlg` and `Signature` over the raw `SAMLResponse=...&RelayState=...&SigAlg=...` octets) is verified by `readRedirect` with the same rules as an XML signature, through the same `verifyXMLSignatureValue`: the same method set (every XML method above; `rsa-sha1` and any other URI are refused), the key type bound to the method (rsa-sha* only with an RSA key of 2048 bits or more, ecdsa-sha256/384 only with an EC key on P-256, P-384 or P-521 with raw `r || s` or DER, each ML-DSA URI only with a certificate key of that exact parameter set, slh-dsa-sha2-128s only with an id-slh-dsa-sha2-128s key), and only the identity provider's configured or metadata certificates. `redirect_sigalg_test.go` proves each through `Acs`. No inbound binding is narrower. What this service provider signs itself is under [Signed by the library](#signed-by-the-library).
- **Composites.** draft-ietf-jose-pq-composite-sigs-07 and the -03 encodings (raw ECDSA public key `x || y` and signature `r || s`) are both accepted; both the ML-DSA half and the traditional half must verify. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names that -07 dropped. Registered names: `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (RFC 9964), `ES256K` (RFC 8812), `EdDSA` (RFC 8037), `Ed25519` (RFC 9864); the SLH-DSA names and the seven composite names are draft names. The post-quantum XML URIs come from an individual Internet-Draft, draft-eastlake-rfc9231bis-xmlsec-uris-11, and may change.
- **Keys (JWS).** The key comes from the transmitter's JWKS, chosen by `kid` (every key that fits when the token has none). It must fit the algorithm (`jwkFitsAlg`): `RSA` for RS*/PS*, `EC` on the algorithm's curve, `OKP` on Ed25519 or Ed448 for `EdDSA` and on Ed25519 for `Ed25519`, an `AKP` key whose `alg` names the algorithm. A key with `use` other than `sig`, or an `alg` other than the token's, is skipped. RSA under 2048 bits is refused.
- **Refused.** A token with no `alg`, `none`, `HS256`/`HS384`/`HS512` (a Security Event Token is never verified with a shared secret), any other name not in the table (including the RFC 9864 names `Ed448`, `ESP256`, `ESP384`, `ESP512`), a `crit` header, SHA-1 XML methods and digests (`rsa-sha1`), and any canonicalization or Transform other than enveloped-signature, Canonical XML 1.0 and Exclusive XML Canonicalization (with or without comments).
- **Canonicalization.** When a Reference lists no canonicalization Transform (only enveloped-signature, or none), the reference is serialized with inclusive Canonical XML 1.0, as XML Signature section 4.4.3.2 requires. Exclusive canonicalization is never assumed.
- **rcbj/iya-sts#2692.** Until it is fixed, an ECDSA-signed assertion from iya-sts fails its digest once it is nested in a Response, because iya-sts omits the exclusive-c14n Transform on its ECDSA signatures and the inclusive form then carries the Response's namespaces. An ECDSA-signed assertion that is the document root, as in the vectors, verifies. This library follows XML Signature and does not work around it.
- **Runtime.** Go 1.27 or later (`go.mod`; the images use `golang:1.27`). RSA, ECDSA on the NIST curves, Ed25519 and ML-DSA (`crypto/mldsa`) are Go's standard library. Ed448 and SLH-DSA come from [`github.com/cloudflare/circl`](https://github.com/cloudflare/circl) v1.6.5 (BSD-3-Clause) and secp256k1 from [`github.com/decred/dcrd/dcrec/secp256k1/v4`](https://github.com/decred/dcrd) v4.4.1 (ISC); the standard library has neither. Canonicalization is [`github.com/russellhaering/goxmldsig`](https://github.com/russellhaering/goxmldsig) v1.6.1 (Apache-2.0).
- **Interop.** `testdata/sig-interop` holds vectors produced by iya-sts's own signer (data only). `sig_vectors_test.go` runs every one through the Security Event Token receiver or the XML signature check, and fails if an algorithm on either allow-list has no vector that verifies.

### Signed by the library

Everything the service provider signs, it signs with the one RSA key in `privateKey` (PKCS#8 or PKCS#1 PEM; any other key type is refused with `an RSA key is required`), which must match `certificate`. The algorithm is fixed: there is no configuration option for it, and no build tag changes it. The library does not enforce a minimum size on a configured key; `CreateSelfSignedKeyPair` and `saml2-sp generate-keys` make 3072-bit keys by default (`--bits` 2048, 3072 or 4096).

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| `AuthnRequest` on HTTP-POST (enveloped XML Signature, inserted after `saml:Issuer`) | SignatureMethod `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` (RSASSA-PKCS1-v1_5); DigestMethod `http://www.w3.org/2001/04/xmlenc#sha256`; CanonicalizationMethod and Reference Transforms `http://www.w3.org/2000/09/xmldsig#enveloped-signature` then `http://www.w3.org/2001/10/xml-exc-c14n#` (exclusive, no InclusiveNamespaces); `KeyInfo` carries the `certificate` | rsa-sha256 (the only one) | RSA (`privateKey`) | always signed when `requestBinding` (or `LoginOptions.RequestBinding`) is `post`; not configurable |
| `AuthnRequest` on HTTP-Redirect (query signature over `SAMLRequest`, `RelayState`, `SigAlg`) | `SigAlg` `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` (RSASSA-PKCS1-v1_5 over the raw query octets); the XML itself carries no signature | rsa-sha256 (the only one) | RSA (`privateKey`) | always signed when `requestBinding` is `redirect` (the default); not configurable |
| `ArtifactResolve` (SOAP, HTTP-Artifact response binding) | as the HTTP-POST `AuthnRequest`: rsa-sha256, SHA-256 digest, exclusive C14N | rsa-sha256 (the only one) | RSA (`privateKey`) | always signed when `responseBinding` is `artifact` |
| Embedded PEP's RFC 7523 client assertion and DPoP proofs (build tag `iyapep` only) | `ES256` or `RS256`, signed by `github.com/rcbj/iya-pep-go`, not by this module | follows the key | `pep.assertionKey`: EC P-256 (`ES256`) or RSA (`RS256`); it must differ from `privateKey` and `ssf.clientKey` | the type of `pep.assertionKey` |

Not signed: the SP metadata (`saml2-sp metadata`, `MetadataDocument`) carries no `ds:Signature`; it declares `AuthnRequestsSigned="true"`. The library sends no LogoutRequest or LogoutResponse (it has no Single Logout). The Shared Signals receiver signs nothing: it authenticates by mutual TLS. `CreateSelfSignedKeyPair` self-signs the SP certificate with SHA256-RSA (`crypto/x509`'s default for an RSA key).

## Encryption algorithms

The library encrypts nothing. It decrypts what the identity provider encrypts to it, with the same RSA `privateKey`, in `encryption.go` (`decryptElement`, `unwrapKey`), for `saml:EncryptedAssertion` in a Response, `saml:EncryptedID` in the assertion's Subject, and `saml:EncryptedAttribute` in an AttributeStatement. A bare `xenc:EncryptedData` anywhere else is not decrypted. The `xenc:EncryptedKey` may sit in the `EncryptedData`'s `KeyInfo` or beside it; the first one found is used.

**Decrypted**

| What | Key management (key transport) | Content encryption | Refused | Config |
|---|---|---|---|---|
| `EncryptedAssertion`, `EncryptedID`, `EncryptedAttribute` | RSA-OAEP: `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p` (MGF1 with SHA-1) and `http://www.w3.org/2009/xmlenc11#rsa-oaep`. OAEP DigestMethod `http://www.w3.org/2000/09/xmldsig#sha1` (the default when absent), `http://www.w3.org/2001/04/xmlenc#sha256`, `http://www.w3.org/2001/04/xmldsig-more#sha384` or `http://www.w3.org/2001/04/xmlenc#sha512`; with xmlenc11 `rsa-oaep`, MGF `http://www.w3.org/2009/xmlenc11#mgf1sha1` (the default when absent) / `#mgf1sha256` / `#mgf1sha384` / `#mgf1sha512`. The digest and the MGF hash must be the same, so `rsa-oaep-mgf1p` (MGF1-SHA1) works only with the SHA-1 digest. No OAEPparams label. | `http://www.w3.org/2009/xmlenc11#aes128-gcm`, `#aes192-gcm`, `#aes256-gcm` (12-octet IV, 128-bit tag); `http://www.w3.org/2001/04/xmlenc#aes128-cbc`, `#aes192-cbc`, `#aes256-cbc` (XML Encryption padding checked). The unwrapped key must be the cipher's length. | RSA PKCS#1 v1.5 key transport (`http://www.w3.org/2001/04/xmlenc#rsa-1_5`) and any other key transport or key agreement (no ECDH-ES, no key wrap); OAEP whose digest and MGF differ (`rsa-oaep-mgf1p` with a SHA-256 digest included); any other content algorithm (Triple DES included); no `EncryptedKey` | `privateKey` is the decryption key. `wantAssertionsEncrypted` (default `false`) refuses an unencrypted assertion; it does not narrow the algorithms. |

**Encryption keys in SP metadata.** `MetadataDocument` publishes the SP `certificate` twice, in a `KeyDescriptor use="signing"` and a `KeyDescriptor use="encryption"`; the encryption one lists, in order of preference, `EncryptionMethod` `http://www.w3.org/2009/xmlenc11#aes256-gcm`, `http://www.w3.org/2009/xmlenc11#aes128-gcm`, `http://www.w3.org/2009/xmlenc11#rsa-oaep`, `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p` (`encryptionMethods` in `metadata.go`). AES-CBC is accepted on input but not advertised. iya-sts, as the install script sets it up, encrypts with AES-256-GCM and RSA-OAEP.

TLS (identity provider metadata, `ArtifactResolve`, the Shared Signals calls) is the platform's: Go's `crypto/tls`, TLS 1.2 at least. No JWE is read or produced. All of the above is Go's standard library (`crypto/rsa`, `crypto/aes`, `crypto/cipher`).

**Other cryptography.** AuthnRequest and ArtifactResolve IDs are 160 random bits from `crypto/rand` (`newID`). An HTTP-Artifact's SourceID is checked as the SHA-1 of the identity provider's entityID, as SAML Bindings 3.6.4 defines it (an identifier, not a signature). The replay cache keys on the assertion ID as received, unhashed. With the `iyapep` tag, keys are compared by RFC 7638 JWK thumbprint (SHA-256). Session cookies belong to the host application (the demo), not the library.

## Goroutine safety

- **Share one `*ServiceProvider` across every request goroutine.** `Login`, `Acs`, `Metadata`, the logout calls and `Decide` may run at once. A Response's assertion is accepted once, whichever goroutine delivers it first (the `MemoryReplayCache` records each assertion id under a lock).
- **`RefreshMetadata` may run while requests are served.** The identity provider's metadata is published atomically: each request reads one whole document, old or new. `sp.Idp()` returns the document in use; it is never changed in place, so do not change it either.
- **`sp.Config` is read-only after `Create` or `FromFile`.** Every request reads it; build a new `ServiceProvider` to change the configuration.
- **Share one `*SignalsReceiver`.** `Track`, `Untrack`, `PollOnce`, `Stream`, `Verify` and `Stop` may run at once with the background poll. A person's Add Subject and Remove Subject are decided under one lock with the session index, so concurrent sign-ins and sign-outs of the same person leave them subscribed exactly while a session is tracked. `Stream()` returns a copy.
- **Configure before `Start`.** `On` and `SetAddSubjects` are called before `Start` and before the first `Track`. `OnEndSessions` and the handlers run on the poll goroutine; take your own lock for state they share with request handlers, as the demo does.
- **`MemorySessionIndex` and `MemoryReplayCache` are safe for concurrent use.**

## Tests

```bash
docker build --target test .
```

The suite runs in a container.

Signatures and decryption are real (`crypto/rsa`, exclusive XML canonicalization). The stub identity provider is in the test files. No live iya-sts. Keys are generated in the test.

`concurrency_test.go` and `cmd/demo/concurrency_test.go` (`TestConcurrency…`) start goroutines together and repeat: sixteen users signing in at once, a Response consumed once, `RefreshMetadata` while requests are served, the replay cache and the session index under concurrent use, track and untrack of one person, a session-revoked for one user ending only theirs, poll against stop, and the demo's `/live-status` for eight users at once. The image runs the whole suite under `go test -race`, with and without `-tags iyapep`.

`python3 scripts/live_iya_sts.py` is the live half. It builds this demo image, starts the latest main branch of iya-sts in memory mode with persistence and clustering off when `IYA_STS_URL` is unset (`IYA_STS_IMAGE` uses an image already built), copies the checkout (without `demo/generated`) to a scratch build context, builds the demo image there, runs `scripts/configure_iya_sts.py` inside it (which writes the trust chain where `idpCa` names it), builds the demo image again so it carries that chain, checks the image's copy matches, runs the demo with the key pair and the IdP metadata mounted, and the receiver's `ssf-client.key` and `ssf-client.crt` once they are readable (the script waits for them), signs in, and requires a credential-change event and a session-revoked event on `GET /live-status`. The second event ends the local session. It needs only Docker and the host's standard-library `python3`; Go never runs on the host. Its ports are 18522 (iya-sts) and 18622 (the demo), replaced by `LIVE_STS_PORT` and `LIVE_DEMO_PORT`; it never binds 3000, 8081, or 18481 to 18495. Always use a fresh iya-sts: a second registration of the same SP fails. The nightly workflow (`.github/workflows/nightly.yml`, 07:26 UTC) runs the unit suite and this script once every 24 hours. Push CI stays the unit suite.

## Demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events** (**Ask for a verification event**), and **Policy enforcement** (four panes: Decisions, Cached policy, The PEP, and Control plane). [docs/remote-pep.md](docs/remote-pep.md) describes them.

`docker compose up --build`. `GET /healthz` is `200` with body `ok` and does not dial an identity provider. Pages: sign-in, `/login` (redirect or POST form), `/saml/acs`, and logout. With a `pep` object every page links `/`, `/attribute-protected`, and `/orders/42`. Those two are 401 signed out. After a sign-in the status is the PEP's: 200 for a Permit and 403 otherwise. The page shows the username. `GET /live-status` is JSON: `signedIn` (true when any local session exists), `subject` (that username), the receiver state, and the Shared Signals events this process has accepted (`type` and `jti` only). No assertions. A `pep` object adds the PEP's status under `pep`. If the assertion SessionIndex is not the CAEP session id, the event handler ends this demo's one session and says so, so `session-revoked` leaves `signedIn` false. Loopback entityID and assertion-consumer URLs follow `PORT` (default 3000). Other hosts stay as written. `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. The default `http://localhost:3000` is not an explicit public URL. `demo/saml.json` uses `file:` placeholders and omits `signals`. Do not commit `demo/generated/`.

`scripts/configure_iya_sts.py` is standard-library Python. It calls the `saml2-sp` binary on `PATH` (the demo image has one, plus `python3` and `openssl`) for keys, metadata, and the identity-provider summary, and falls back to `go run ./cmd/saml2-sp`. A generated test-user password is never printed: it goes to `demo/generated/<user>.password` (mode 0600) and the script prints only that path. In the image: `docker run --rm --network host -v "$PWD/demo:/app/demo" -e ADMIN_API_CLIENT_SECRET -e IYA_STS_URL saml2-sp-go-demo python3 scripts/configure_iya_sts.py`. The container `PORT` wins over the shell `PORT`.

## iya-sts trust chain (`idpCa`)

`idpCa` names iya-sts's TLS listener CA trust chain; in `demo/saml.json` it is `file:generated/idp-ca.pem` (relative to `demo/`). The library adds every certificate in that file to its `x509.CertPool` as a root, so a whole chain works, and Go's TLS client still checks that the listener's certificate names the host (DNS or IP SAN); a forged leaf in front of the real CA certificates is refused. The library reads it for the metadata fetch, artifact resolution, and the Shared Signals receiver.

**Plain http.** Identity-provider metadata from a URL, artifact resolution and every Shared Signals transmitter call (configuration, JWKS, stream and poll) use https. A plain `http://` URL is refused before any DNS lookup or connection unless its host is loopback (`127.0.0.0/8`, `::1`, `localhost`), because metadata carries the signing keys, an `ArtifactResolve` returns the assertion, and Shared Signals carry SETs and the bearer token. A redirect to plain http off loopback is refused the same way (Go follows https to http, so this covers an https URL too), a URL with userinfo is never loopback, and a URL containing whitespace or a control character is refused before it is parsed, so two parsers cannot disagree about its host. The error keeps the fetch's code (`metadata`, `artifact`, `ssf`) and names the scheme and host only. There is no opt-out. The service provider's own entityID and ACS URLs may stay http: they are never fetched.

`scripts/configure_iya_sts.py` writes it on every run, through `scripts/trust_chain.py`: the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain the TLS handshake presents when that endpoint is missing. It prints the path, the trust anchor's subject, and its SHA-256; compare the anchor with the Root CA on iya-sts's Server configuration, PKI page. The fetch itself is not verified (trust on first use). `python3 scripts/trust_chain.py --config demo/saml.json --idp <url>` refreshes the file alone.

The demo image build copies that file in: `.dockerignore` admits only `demo/generated/idp-ca.pem` from `demo/generated/` (the key pair and the metadata stay out), and `COPY demo demo`, after the Go build, puts it at `/app/demo/generated/idp-ca.pem`, where `idpCa` names it. A build with no chain file yet (a fresh clone, CI) still succeeds and carries none. Run the install script, then build the image; after running it against a different iya-sts, rebuild (`docker compose up --build`). Compose also mounts `demo/generated` (for the key pair and the metadata), which holds the same file.
