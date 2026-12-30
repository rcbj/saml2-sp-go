<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: MIT
-->

# State the library keeps, and how it is protected

A SAML service provider holds no access or refresh token: `Acs` returns the verified assertion (`SamlLogin`) to the application, which keeps its own session. What this library holds itself is the session index (which local session belongs to which person, address and IdP session, for the Shared Signals receiver and `DecideSession`) and the replay cache (the assertion ids already accepted). Everything below is on with no configuration and needs nothing external, unless the table says it is opt-in.

## Defaults

| Feature | Default | How to change it |
|---|---|---|
| Session index records sealed in memory | **On**: each record's local id, person, address and IdP session are sealed with AES-256-GCM (`crypto/aes`, `crypto/cipher`) under a random 32-byte key made with the index and held only in its memory; fresh nonce per record; additional data `iya-token-cache/v1`, the namespace and the slot, length-prefixed | — |
| Hashed keys | **On**: the index is keyed by `HMAC-SHA-256` of the local id, and the person, address and IdP-session lookups are HMAC-keyed sets under a second random key; the replay cache is keyed by an HMAC of the assertion id | — |
| Session lifetimes in `Contains` (and so `DecideSession`) | **On**: absolute lifetime 30 days, besides the record's `ExpiresAt` (`SessionNotOnOrAfter`); the idle timeout is **off** by default, so an untouched session answers as before | `index.SetLifetimes(idle, absolute)` (for example `SetLifetimes(24*time.Hour, 30*24*time.Hour)` turns on a 24-hour idle timeout); `0` turns one off |
| Bounds | **On**: 100 000 index records (at the bound an expired record goes first, then the oldest live one, both found from plaintext, identifier-free metadata, nothing opened and no scan of the table), 10 000 replay entries, applied at the insert | `NewMemorySessionIndex(n)`, `NewMemoryReplayCache(n)` |
| Ending sessions on Shared Signals events | **Off** until the application starts a receiver; then (unchanged) `session-revoked`, `account-disabled`, `account-purged`, `credential-compromise`, `sessions-revoked` end the sessions they name | `ReceiverOptions.EndOn` |
| Redaction in `fmt` output | **On** | — |
| Wiping of sealed and plaintext buffers | **On**, best effort (see *Wiping*) | — |
| Process hardening | **Off** | call `saml.HardenProcess()` / `saml.LockMemory(buf)` |

**Lifetimes and revocation.** The lookups an event uses (`ByPerson`, `ByEmail`, `ByIdPSession`) honour only a record's `ExpiresAt`, never the idle timeout or absolute lifetime, so a session the application still holds is found and ended by a revocation even after the index stopped answering `Contains` for it. The checks are at the read; there are no timers.

A sealed record that does not open is dropped and is not found; an event that names it removes it and does not report it as ended.

Adding a local id that is already in the index is a new sign-in: the record takes a fresh absolute lifetime and the newest place in the order.

## Upgrade effects

* `Contains` (and so `DecideSession`) now answers false for a record older than the absolute lifetime of 30 days. This includes a record added with no `ExpiresAt`, which used to answer true for as long as it was held. Call `SetLifetimes(0, 0)` for the previous behaviour, or `SetLifetimes(0, d)` for another lifetime.
* `Track` (`Add`) for a local id already held is a new sign-in: it starts a fresh absolute lifetime. An application that calls `Track` on every request therefore extends the absolute lifetime on every request; call it once, at the sign-in, for the lifetime to run from there.
* Only CAEP `session-revoked` is narrowed to the provider session a subject names. Every other event (`account-disabled`, `credential-compromise`, `sessions-revoked`, …) ends all of the person's sessions, even when the subject is a `complex` one that also names a session.
* An account-wide event whose subject names only a provider session ends every session of the person (or, with no person, the address) whose sessions are filed under it, plus the provider session's own.
* A SET ends only sessions created at or before the earlier of its `iat` and its arrival, plus 60 seconds of skew. A sign-in after the event is kept. A record whose creation time is not known counts as created before. An `iat` that is not a time before the arrival is not used. Each session is checked against the cut-off as it is removed, in one step, so a session tracked again meanwhile with a later creation time is kept.
* At the bound, a record past its `ExpiresAt`, absolute lifetime or idle timeout goes before the oldest one still in force.
* When an event ends sessions, the receiver takes them out of the index before it calls `OnEndSessions`. A callback that returns an error or panics is logged, and the SET is still acknowledged; the sessions stay ended.

## What does not apply, and why

* **Key providers for a shared store, and compare-and-set.** The index and the replay cache are in-process tables with no pluggable store; there is no key to share.
* **Refresh.** There is no token to refresh.
* **Removal of cached tokens on Shared Signals events.** There are none; the receiver already ends the sessions the events name and takes them out of the index (`EndOn`). `credential-change` and `token-claims-change` are delivered to handlers and end nothing by default, as before; add them to `EndOn` to end sessions on them.
* **DPoP.** It does not apply to SAML.
* **Retrying a removal.** The receiver's removals are from an in-memory index and cannot fail, so a SET is never left unacknowledged for that reason.

## Redaction

`Config` (the signing and decryption keys, the Shared Signals client key, the PEP section), `ServiceProvider`, `MemorySessionIndex`, `MemoryReplayCache` and `SessionRecord` (its identifiers redacted, its expiry shown) implement `fmt.Formatter`, `String` and `GoString`: `%v`, `%+v`, `%#v`, `%s` and `%q` print names only and `[redacted]` for every key. No log line or error message of the library carries a key.

## Wiping

Go cannot guarantee that no copy of a value remains: strings are immutable and the runtime may move memory. As a best effort the library overwrites a record's plaintext after sealing and opening it, a sealed record when it is dropped, and the AES key bytes once the cipher is made.

## Process hardening (opt-in)

`saml.HardenProcess()` sets `RLIMIT_CORE` to 0 and, on Linux, `prctl(PR_SET_DUMPABLE, 0)`. `saml.LockMemory(buf)` calls `mlock`. The library never calls either: both change the whole host process.
