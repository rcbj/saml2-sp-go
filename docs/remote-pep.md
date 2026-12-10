# Using the iya-sts embedded PEP

This library can ask iya-sts whether a signed-in person may do something, through an embedded remote PEP. The PEP is the module `github.com/rcbj/iya-pep-go`, package `pep`. This library builds it from the `pep` object in `saml.json`, turns a validated SAML 2.0 sign-in into the PEP's subject, and can hand it policy-change events from the Shared Signals receiver. The design is [iya-sts #1206](https://github.com/rcbj/iya-sts/issues/1206).

A decision is a Permit, a Deny, or Unavailable. Unavailable (no policy held yet, iya-sts unreachable, or a failure while deciding) is a refusal. `Decision.HTTPStatus()` is 200 only for a Permit. A Deny and every PEP failure are 403. Whether the person is signed in (401) is the application's question, asked before the PEP is.

`Decide` and `DecideSession` do not return an error. A failure is an Unavailable decision.

## Choosing a mode

| | `central` | `local` |
|---|---|---|
| Who decides | iya-sts, on each request (`POST /access/v1/evaluation`) | this process, with the policies it has pulled |
| Latency | one HTTPS round trip per decision | none after the first successful pull |
| When iya-sts is down | every decision is Unavailable. A Permit cache, if one is on, is emptied | decisions continue with the policies already held |
| Policy changes | on the next decision | on `pep-policies-changed`, or on the next poll |
| Decision records | written by iya-sts | sent by the PEP to iya-sts's audit log |

`local` is the default. Both modes answer the same request the same way: `local` maps it through the realm's catalogue the way iya-sts does. Use `central` when each decision must see a change at once. Use `local` when decisions are frequent or must survive a short outage.

## Before you start

The service needs an iya-sts release that speaks the embedded PEP. `$API` below is `https://<host>/realm/<realm>/admin-api` (or `https://<host>/admin-api` for the default realm). `scripts/configure_iya_sts.py --pep` does steps 2 to 6 for the demo. `--pep` with no value is `local`. `--pep central` selects the other mode. `--pep-name` defaults to `pep-saml2-sp-go-demo`.

### 1. Register the application

Register the service provider from its metadata. The install script does this. The application's identifier is this library's `entityId`, and that is the PEP's `application` unless the section names one.

### 2. Create the PEP's service account

A directory account with no password, owned by `admin-write`, in the group `remote-peps`.

### 3. Make the PEP's key, certify it, and bind the PEP

An EC P-256 key the PEP alone holds, mode 0600. Certify it from its own certificate request and bind it to the application (`POST /admin-api/xacml/issue-pep-credential`). The certificate request's subject is `/CN=` plus the account name, so the name is readable and is never `CN=localhost`. When the key and the account are both kept, `xacml/set-pep-application` binds the account again.

### 4. Declare the claims the policy reads

The realm's AuthZEN catalogue has one row per claim. Subject claims without a row are dropped. Resource, action, and context members without a row are refused, so the decision is a Deny. The install script writes the row `subject.acr` → `urn:example:acr`, and relies on `urn:sts:xacml:attribute:attr1` for the directory attribute `attr1`.

### 5. Write the policy

The demo writes an ALFA policy onto the application's own fine-grained authorization policy and enforces that policy. It does not call `xacml/set-root`. A policy under another PolicyId is left alone. The script's PolicyId is `urn:saml-sp-demo:samlspdemo:orders`.

`read` on `attribute-protected` is permitted when `attr1` is `abc123`. `read` on an `order` is permitted when the sign-in carried an AuthnContextClassRef. Anything else, including `write` on an order, is denied.

### 6. Let the policy-change event through

If the application's entry restricts its Shared Signals streams with `ssfAllowedEvents`, add `urn:iya:sts:secevent:event-type:pep-policies-changed`. The install script adds it only when the application already restricts events.

## Build: the PEP is optional, and pinned

**The PEP is compiled only with the `iyapep` build tag**, the Go counterpart of the Rust library's optional `pep` feature:

```bash
go build -tags iyapep ./...      # with the embedded PEP
go build ./...                   # without: nothing links iya-pep-go
```

- **Without the tag** this library does not import `github.com/rcbj/iya-pep-go`, so an application that does not want the PEP does not link it (`go list -deps` names no `iya-pep-go` package). `ServiceProvider.Pep`, `Decide`, `DecideSession`, `SignalsReceiver.SetPep` and `StatusMap` exist only with the tag. A configuration with a `pep` section is refused when it is loaded, never ignored, because ignoring it would leave the pages it guards unguarded: `pep is configured, and this build has no embedded PEP: build with -tags iyapep (github.com/rcbj/iya-pep-go)`.
- **One `-tags iyapep` enables it in every rcbj Go library at once**, since a Go build tag is not scoped to a module.
- **The module is required by its released version.** `go.mod` names a tagged release of iya-pep-go (`v0.1.0`), never a commit or a branch; `go.sum` holds its hash. There is no local `replace`. To move it: `GOPROXY=https://proxy.golang.org,direct go get github.com/rcbj/iya-pep-go@<version>`.
- **The images include it.** The Dockerfile's test stage and its demo build stage run `go mod download` before copying sources. The test stage runs `go test ./...` and then `go test -tags iyapep ./...`, and the demo binary is built with the tag. The base image stays `golang:1.27`. Do not run the Go toolchain on the host.

The `pep` section is read with `pep.PepConfig.FromMap`, which takes the section as this library holds it (`map[string]any`), and the subject is handed over the same way (`pep.Subject.UserOf`).

A `pep` section is off only when it is absent or JSON null. A section that names no `mode` is `local`.

## Configure

```json
"pep": {
  "name": "pep-saml2-sp-go-demo",
  "mode": "local",
  "assertionKey": "generated/pep-key.pem"
}
```

| Member | Default here | What it is |
|---|---|---|
| `name` | required | The PEP's service account. 1 to 128 characters of `[A-Za-z0-9._-]`. |
| `mode` | `local` | `local` or `central`. |
| `assertionKey` | required | Path of the PEP's PKCS#8 private key. A relative path is resolved against the configuration file's directory. `env:` and `file:` placeholders expand, at most four deep. The PEP reads the file. |
| `pdpUrl` | the identity provider's entityID | iya-sts. Its SAML entityID is the realm's issuer, so this is the service URL, including `/realm/<id>` when there is a realm. An http(s) URL with no query or fragment. When the entityID is not one, name the service here. |
| `application` | this SP's `entityId` | The application the PEP is bound to. |
| `clientId` | `sts-remote-pep` | The client the PEP's assertion is presented through. |
| `signals` | on when an `ssf` object is present and top-level `signals` is not `false` | Whether a signal stream carries policy-change events. Without one, `local` polls at `pollIntervalMs`. Set only when the key is present; an absent key takes the default. |
| `pollIntervalMs` | 15000 | Poll while no stream is carrying the event. 1000 to 86400000. |
| `fallbackPollMs` | 300000 | Poll while a stream is requested, in case an event is lost. |
| `heartbeatIntervalMs` | 30000 | How often the PEP reports to iya-sts. |
| `permitCacheMs` | 0 | `central` only. Reuse a Permit for this long, at most 60000. A zero stays zero. |
| `supportedObligations` | none | Obligation types this application discharges. |
| `decisionRecords` | `true` | `local`: send each decision to the audit log. |
| `tlsCa` | the `idpCa` PEM, when `idpCa` is set | PEM trust anchors for iya-sts's TLS. |
| `timeoutMs` | 10000 | Per request to iya-sts. 100 to 86400000. |

An unknown member is refused. `Create` and `FromFile` start the PEP after the identity provider metadata is loaded, because the `pdpUrl` default is that entityID. `Start` registers and pulls once before it returns. An unreachable service is retried on the PEP's own thread, and decisions stay Unavailable until a pull succeeds. A thumbprint clash is refused before `Start`, so a mismatched key does not dial.

`ssf.clientCertificate` and `ssf.clientKey` are the receiver's TLS client identity. Give both, or neither to present the SP key pair. Each is a PEM, a path, or a placeholder. The pair must parse as a certificate and a PKCS#8 (`BEGIN PRIVATE KEY`) RSA or EC key. The install script fills them by calling `issue-tls-client-certificate`. It does not upload the SP certificate as the receiver's trust.

## Decide

```go
sp, err := saml.FromFile("saml.json", nil, nil)
access := pep.Access{}.Of("read", "order", orderID)
decision := sp.DecideSession(receiver.SessionIndex(), localID, login, access)
switch {
case decision.IsPermit():
    serve(decision.Obligations())
default:
    http.Error(w, decision.Why(), decision.HTTPStatus())
}
```

`Access.Of` is a method. `HTTPStatus` is 200 for a Permit and 403 otherwise. Without a receiver, call `Decide`.

The subject comes from the sign-in. No request header is read.

- **id.** `(*SamlLogin).Username()`: the first non-empty value of `username`, `preferred_username`, `urn:oid:0.9.2342.19200300.100.1.1`, `uid`, and `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name`. Otherwise the NameID.
- **properties.** Attribute names, sorted. One value is a string. Several values, and an empty list, are an array. A FriendlyName is copied when it is non-empty and not already a key. `amr` is always an array, from `amr` or, if that attribute is absent, from `http://schemas.microsoft.com/claims/authnmethodsreferences`. `acr` is `AuthnContextClassRef` when it is non-empty. `auth_time` is `AuthnInstant` as Unix seconds when that instant is set and the epoch seconds are greater than zero.

Only properties the catalogue declares are sent on.

`DecideSession` checks the session index first. A nil index, an empty local id, or a session that is absent or expired is a Deny (`no signed-in session`). The engine is not asked. `Contains` does not remove an expired session. Sign-out and an ending event take the record out (`Take` removes it even when it has expired) and queue Remove Subject when no other live session still holds that identifier.

With no `pep` section, every decision is Unavailable (`no pep section is configured`). The HTTP status is still 403.

### Obligations

A Permit can carry obligations the application must discharge before it grants the access. The PEP hands over only types listed in `supportedObligations`. A Permit that carries any other obligation becomes a Deny. Advice can be ignored.

## Receive policy-change events

A PEP wants those events when its mode is `local`, or when `permitCacheMs` is greater than zero. Give the receiver the PEP before `Start`:

```go
receiver.SetPep(sp.Pep())
on, err := saml.AddSubjectsSetting(ssfObject)
receiver.SetAddSubjects(on)
err = receiver.Start()
```

`NewSignalsReceiver` turns Add Subject and Remove Subject on. `AddSubjectsSetting` is true when `ssf` is not an object, or when `addSubjects` is absent or null. A non-boolean is an error (`ssf.addSubjects must be true or false`).

`Start` checks the receiver's TLS client key against the PEP's key before discovery. The same thumbprint is refused, and nothing is dialed. It then asks the stream for `urn:iya:sts:secevent:event-type:pep-policies-changed`. A stream that already exists and whose `events_requested` (or, when that is not a list, `events_delivered`) omits a type is updated with PATCH. A refused PATCH is logged and the old stream is kept. When the PATCH body omits `delivery`, the receiver copies it from the stream it already holds.

The receiver tells the PEP how the stream stands. `events_delivered` wins when it is a list, even an empty one. Otherwise `events_requested` is used when it is a list. A list is `requested` only when it contains the policy event, and `excluded` when it does not. When neither value is a list, the state is `requested`. A successful poll restores that state. A failed poll, and `Stop`, set `down`.

People are added at sign-in and removed when their last sign-in ends. Each call is sent once, on the poll thread, and is not retried. A 403 is a warning (`the transmitter may know no active session for it yet`) and is stored on `SubjectError`. It does not fail the sign-in and it does not fail `Start`. Other failures are errors, clipped to 300 characters, and stored the same way. At most 1000 calls wait. The oldest is dropped when another is queued.

When Add Subject is on and the PEP still wants events after that filter, `Start` also adds the application itself, `{"format":"opaque","id":"<entityID>"}`, and never removes it. A PEP that does not want events is dropped from the receiver: no policy event, no application subject, and no stream reporting. Add Subject and Remove Subject for people still run when `addSubjects` is on.

If the stream id is not known yet, the queued calls stay queued.

## Operate it

`(*pep.Pep).Status` reports registration, whether a policy is held, the decision counters, and the current problem. `saml.StatusMap` copies that into a map with camelCase keys. It holds no secret. The demo adds it to `GET /live-status` under `pep` when the file has a `pep` object, and serves it from `GET /pep-status` (401, `{"signedIn":false}`, when nobody is signed in).

In the console the PEP is under Protocols, XACML, Remote PEPs.

To rotate the key, certify the new key with `issue-pep-credential` (add `revokePrevious: true` to retire the old one) and replace the file. The PEP reads it again within 30 seconds, or at once on `sp.Pep().ReloadKey()`. The tokens bound to the old key are dropped.

In `local` mode each decision becomes an audit row. In `central` mode iya-sts records its own.

## Credentials

The SP key pair (`privateKey` / `certificate`) signs AuthnRequests and decrypts assertions. The Shared Signals receiver presents `ssf.clientCertificate` and `ssf.clientKey` when both are set, and otherwise the SP key pair. The PEP uses neither.

`Create` refuses a PEP key whose RFC 7638 thumbprint (`pep.PEMThumbprint`) equals the SP private key, and then refuses one that equals `ssf.clientKey`. The messages name `privateKey` and `ssf.clientKey`. `SignalsReceiver.Start` refuses the same clash with the TLS client key the receiver will present, before discovery. The check uses `KeyThumbprint`.

The one-time password that opens an issued Shared Signals client key is not printed and is not stored. The test user's password is written to `demo/generated/<user>.password` (mode 0600) and is not printed. `ADMIN_API_CLIENT_SECRET` stays in the environment of the install script. The PEP never sees it.

`tlsCa` defaults to the `idpCa` PEM and verifies iya-sts for the PEP's own calls. A policy-change event reaches the PEP only after the receiver has verified the SET. The PEP then pulls with its own token.

## Troubleshooting

| What you see | Likely cause |
|---|---|
| The configuration is refused: `this build has no embedded PEP` | The binary was built without `-tags iyapep`. Rebuild with the tag, or remove the `pep` section. |
| Unavailable, and the PEP is not registered | The account has no binding, or it is bound to another application. Repeat the certify-and-bind step with this `entityId`. |
| Unavailable, and the problem names the token endpoint | The key is not certified for this account, or the account is not in `remote-peps`. |
| Unavailable, `no policy is held yet` | The first pull has not succeeded. |
| Deny, and the text says the evaluation was refused | A resource, action, or context member has no catalogue row. |
| Deny, although the policy should permit | The policy reads a claim with no catalogue row, or a Permit carried an obligation type missing from `supportedObligations`. |
| Policy changes wait for the fallback poll | The stream does not carry the event. Check `ssfAllowedEvents` and the log line for a refused PATCH. |
| The configuration is refused and names `privateKey` or `ssf.clientKey` | That key is `assertionKey`. The PEP needs a key of its own. |
| `pep.pdpUrl`, and a note that the entityID is not iya-sts's URL | The identity provider's entityID is not an http(s) URL without a query. Set `pep.pdpUrl`. |

## Testing

`docker build --target test .` runs `go test ./...` and `go test -tags iyapep ./...` in `golang:1.27`. The build without the tag holds that a `pep` section is refused (`pep_off_test.go`). The PEP tests use a loopback PDP and a loopback transmitter. They do not skip. A port drawn as 3000, 8081, or 18481–18495 is closed and another port is tried. The suite does not print secrets.

The local-mode test holds the policies down until `Create` has returned, so the first decision is Unavailable, then serves one root policy that permits `read` and denies `write`. No evaluation is posted. `pdpUrl` is omitted so the loaded entityID, pointed at that stub, is the default. Two further tests refuse a PEP key that is the SP key or `ssf.clientKey` before anything is dialed.

## The demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events**, and **Policy enforcement**. On the events tab the button is **Ask for a verification event**. The policy tab is four collapsible panes: Decisions (how many, allowed, denied, unavailable, stopped by an obligation, and the mean and slowest time), Cached policy, The PEP, and Control plane. Denied counts refusals. With no PEP configured the tab says there is no policy enforcement point.

With a `pep` object, `GET /attribute-protected` asks the PEP for `read` on `attribute-protected`, which the installed policy permits when `attr1` is `abc123`. `GET /orders/42` asks for `read` on order `42`, which that policy permits when the sign-in carried an `acr`. Any other method is `write` and is denied. Signed out, both are 401 and link to `/login`. After a sign-in the status is `HTTPStatus()`: 200 on a Permit, 403 on a Deny and on Unavailable. If the service provider will not load, the page is 403 (`No decision could be asked for: the service provider is not configured`).

The home page shows the username when the assertion carries one, and the NameID otherwise. `GET /live-status` uses that same name as `subject`. Every page's navigation links `/`, `/attribute-protected`, and `/orders/42`.

```sh
docker compose build
docker run --rm --network host --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/app/demo" -e ADMIN_API_CLIENT_SECRET -e IYA_STS_URL \
  saml2-sp-go-demo python3 scripts/configure_iya_sts.py --pep local
docker compose up --build
```

`--dry-run` lists the calls and prints no secret. Run the script again against the same iya-sts to switch mode: the account and the key are kept, and the PEP is bound again. Rebuild after the script writes the `pep` section, because the image copies `demo/saml.json`. Compose mounts `demo/generated`, which holds the PEP's key and the receiver's key. `.dockerignore` admits only `demo/generated/idp-ca.pem` from that directory.

## See also

- [`iya-pep-go`'s README](https://github.com/rcbj/iya-pep-go#readme): the package's own API and every configuration member, with its range.
- iya-sts's [Remote PEP page](https://rcbj.github.io/iya-sts/v1.2.0/remote-pep.html), *An embedded PEP's application*: the service's side of the binding, registration and the scoped pull.
- iya-sts's [CAEP events page](https://rcbj.github.io/iya-sts/v1.2.0/caep-events.html): the `pep-policies-changed` event.
- The Rust library's [remote PEP page](https://github.com/rcbj/saml2-sp-rust/blob/develop/docs/remote-pep.md), the reference this one follows.
