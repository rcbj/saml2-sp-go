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

`Login` returns a redirect URL or `PostFormHTML` fields. `Acs` accepts a POST body as a string or a map. Artifact resolution is a signed SOAP `ArtifactResolve`. The SP signs its HTTP-Redirect queries with RSA-SHA256 (`http://www.w3.org/2001/04/xmldsig-more#rsa-sha256`) and verifies the identity provider's with any method under *Signature algorithms*. Success is `urn:oasis:names:tc:SAML:2.0:status:Success`.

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

`VerifyCompactJWS` (Security Event Tokens) verifies with RS256, RS384, RS512, PS256, PS384, PS512 (an RSA key of at least 2048 bits), ES256, ES384, ES512 (fixed-width `r || s`), ES256K (secp256k1, RFC 8812), `EdDSA` on Ed25519 **and** Ed448 (RFC 8037: the key's `crv` decides, and a key is used only for its own curve), `Ed25519`, ML-DSA-44, ML-DSA-65, ML-DSA-87 (FIPS 204, pure, `kty` `AKP` keys of RFC 9964), SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s (FIPS 205, pure), and the composites ML-DSA-44-ES256, ML-DSA-65-ES256, ML-DSA-65-ES384, ML-DSA-87-ES384 and ML-DSA-44-Ed25519 (draft-ietf-jose-pq-composite-sigs-07; the -03 raw ECDSA encodings, `x || y` and `r || s`, are accepted too) and ML-DSA-65-Ed25519 and ML-DSA-87-Ed448 (-03). Both halves of a composite must verify. The key must fit the algorithm: an AKP key's `alg` must name it, and an EC key's `crv` must be its curve. HMAC and `none` are refused.

ML-DSA is Go's own `crypto/mldsa`. Ed448 and SLH-DSA come from [`github.com/cloudflare/circl`](https://github.com/cloudflare/circl) (BSD-3-Clause), secp256k1 from [`github.com/decred/dcrd/dcrec/secp256k1/v4`](https://github.com/decred/dcrd) (ISC); the standard library has neither.

XML signatures (`SignatureMethod`) verify with `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256`, `#rsa-sha384`, `#rsa-sha512`, `#ecdsa-sha256` and `#ecdsa-sha384` (RFC 9231; raw `r || s` as XML Signature 1.1 says, DER also accepted; P-256, P-384 or P-521), and `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44`, `#ml-dsa-65`, `#ml-dsa-87` and `#slh-dsa-sha2-128s` (draft-eastlake-rfc9231bis-xmlsec-uris-11, an individual draft whose URIs may change; pure, empty context, over the canonical SignedInfo). The key is the configured or metadata certificate's, never KeyInfo's alone; an ML-DSA or SLH-DSA certificate's subjectPublicKeyInfo (RFC 9881, RFC 9909) is read with `encoding/asn1`. SHA-1 is refused. When a Reference lists no canonicalization Transform (iya-sts's ECDSA signer lists only enveloped-signature), the reference is canonicalized with inclusive Canonical XML 1.0, as XMLDSig requires; exclusive is never assumed. An HTTP-Redirect `SigAlg` takes the same methods; the SP itself still signs with rsa-sha256.

`testdata/sig-interop` holds interop vectors signed by iya-sts (data only). `sig_vectors_test.go` runs every one through the Security Event Token receiver or the XML signature check, and fails when an algorithm on an allow-list has no vector that verifies.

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
