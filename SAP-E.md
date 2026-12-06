# SAP-E/1 — Enrollment Protocol

**Status:** Draft  
**Version:** 0.5  
**Date:** 2026-11-22  
**Parent protocol:** SAP/1 (Sensor App Protocol, see `SAP.md`)  
**Transport:** TLS 1.3

---

## Abstract

SAP-E/1 is the enrollment sub-protocol for SAP/1.

It binds a newly generated app signing key to a user and an app installation,
assigns an `app_instance_id`, and returns a server-signed enrollment response.
After SAP-E/1 completes, the app can use the SAP/1 data-plane handshake.

SAP-E/1 is deliberately separate from SAP/1:

- enrollment happens rarely;
- enrollment uses user authentication or a one-time token;
- the app key becomes trusted after enrollment completes;
- enrollment has a different attack surface and rate-limit policy;
- the SAP/1 data path assumes enrollment is already done.

This document uses the requirement keywords MUST, MUST NOT, SHOULD, SHOULD NOT,
and MAY as defined in RFC 2119.

---

## Contents

1. Conventions
2. Scope and relationship to SAP/1
3. Transport and trust bootstrap
4. Enrollment identities and credentials
5. Framing
6. Enrollment handshake
7. Transcript and signatures
8. Enrollment response
9. Idempotency, recovery, and rotation
10. Validation and server behavior
11. Security considerations
12. Test cases
13. References
14. Appendices

---

## 1. Conventions

### 1.1 Data types

All integers are unsigned and big-endian unless stated otherwise.

| Notation | Meaning |
|---|---|
| `u8` | 8-bit unsigned integer |
| `u16` | 16-bit unsigned integer |
| `u32` | 32-bit unsigned integer |
| `u64` | 64-bit unsigned integer |
| `bytes[N]` | Fixed-length byte array |
| `bytes[L]` | Variable-length byte array with length `L` |
| `f64` | IEEE 754 double-precision, big-endian |
| `i64` | Two's-complement signed 64-bit integer, big-endian |

Strings are UTF-8 and are encoded as `u16 length || bytes[length]` unless
stated otherwise.

### 1.2 Concatenation

`||` denotes byte concatenation.

For example:

```
client_nonce || server_nonce
```

means the 16 bytes of `client_nonce` followed immediately by the 16 bytes of
`server_nonce`.

### 1.3 Reserved fields

Reserved fields MUST be set to zero by the sender. A receiver MUST reject a
message containing a non-zero reserved field.

### 1.4 Transcript hashing

`H` denotes SHA-256.

Handshake transcript hashes are built incrementally. Exact formulas are defined
in Section 7.

---

## 2. Scope and relationship to SAP/1

### 2.1 In scope

SAP-E/1 defines:

- how an app presents a new public key for enrollment;
- how the server authenticates the enrollment request;
- how the app proves possession of the new private key;
- how the server assigns `app_instance_id`;
- how the server signs the enrollment response;
- how reinstall, recovery, rotation, and revocation are handled.

### 2.2 Out of scope

- Sensor-to-app authentication.
- SAP/1 data transfer.
- User account creation.
- User login protocol details.
- Post-quantum algorithms.

### 2.3 Relationship to SAP/1

An app MUST complete SAP-E/1 successfully before sending a SAP/1
`ClientHello`.

After enrollment, the app stores:

- `app_instance_id`;
- its long-term app private key;
- the pinned server key;
- the signed `data_endpoint` from the enrollment configuration.

SAP/1 then uses `app_instance_id` to identify the app installation and the app
private key to sign the data-plane handshake. The app opens a plain TCP
connection to `data_endpoint`; TLS is not used for SAP/1.

---

## 3. Transport and trust bootstrap

### 3.1 TLS requirement

SAP-E/1 MUST run over TLS 1.3.

The app MUST:

- validate the server certificate chain;
- verify the server hostname;
- pin the server public key or a narrow CA;
- refuse plaintext enrollment;
- refuse TLS 0-RTT for enrollment.

TLS 0-RTT is prohibited because enrollment requests contain one-time credentials
and must not be replayable.

### 3.2 Separate endpoint

Enrollment MUST use a separate endpoint or port from the SAP/1 data endpoint.
The enrollment endpoint accepts only TLS 1.3 and only SAP-E/1 messages. The
SAP/1 data endpoint accepts only plaintext TCP and only SAP/1 messages. This
keeps enrollment rate limits, logging, and attack controls separate from the
high-volume data path.

### 3.3 Application-level signatures

TLS protects the enrollment exchange in transit. SAP-E/1 additionally uses
application-level signatures:

- the server signs the challenge and the final response;
- the app proves possession of its new private key.

This binds the assigned `app_instance_id` to the app public key and the server
key, even if TLS is terminated by an infrastructure proxy. The TLS termination
point is still trusted for confidentiality; application signatures protect the
binding, not the secrecy of the authentication credential from that endpoint.

### 3.4 Initial server trust

The app must know a server key before enrollment. For v1, the app package MUST
ship with exactly one pinned server public key, identified by `server_key_id`.

Server key rotation and pin-set updates are out of scope for v1. Changing the
server key requires an app update. A future version MAY define signed pin-set
updates or a pinned CA.

---

## 4. Enrollment identities and credentials

### 4.1 App long-term key

Before enrollment, the app generates a long-term signing key pair.

Suite `0x0001` is the production suite for v1. It was chosen as the simplest
suite already used by SAP/1.

For suite `0x0001`:

- algorithm: Ed25519;
- public key size: 32 bytes;
- signature size: 64 bytes;
- private key never leaves the app.

The app sends only the public key.

### 4.2 App instance ID

`app_instance_id` is a 16-byte opaque identifier assigned by the server.

It is a public identifier that:

- the server uses to look up the registered app public key;
- stays stable for the lifetime of the app installation;
- can be revoked.

Authentication requires `app_instance_id` plus proof of possession of the
corresponding private key during SAP/1.

### 4.3 Server key

The server has a long-term signing key identified by `server_key_id`.

The server signature over the enrollment transcript proves that the response
comes from the expected server. The app MUST verify it before storing
`app_instance_id`.

### 4.4 Enrollment authentication methods

SAP-E/1 supports two authentication methods:

| Value | Name | Meaning |
|---:|---|---|
| `0x01` | `AUTH_USER_SESSION` | App presents a user session token obtained after login |
| `0x02` | `AUTH_ENROLLMENT_TOKEN` | App presents a one-time enrollment token |

The server MAY require MFA, an existing trusted app, or manual user confirmation
before accepting an enrollment.

### 4.5 One-time enrollment token

If an enrollment token is used, it SHOULD be encoded as:

```
token_id    16 bytes
token_secret 32 bytes
```

The server stores a token map keyed by `token_id`. The value is:

```
token_hash = SHA-256(token_secret)
expires_at = u64
user_ref   = 16 bytes
```

`token_hash` is the security value; `expires_at` and `user_ref` are the minimal
metadata needed to enforce expiry and user binding. Consumed tokens are deleted
from the map, so no separate consumed flag is needed.

Retention: a token record is deleted when it is consumed or when it expires. No
longer-term token retention is defined.

The token:

- MUST be high-entropy;
- MUST be single-use;
- SHOULD expire quickly;
- SHOULD be bound to the user;
- MUST be transmitted only over TLS;
- MUST NOT be logged;
- MUST NOT be reusable as a SAP/1 connection credential.

The server SHOULD return the same generic error for unknown, expired, and
already-used tokens.

### 4.6 Token encoding

The binary token is:

```
token_id     16 bytes
token_secret 32 bytes
```

The 48-byte token is encoded as:

```
sape1_<base64url(token_id || token_secret)>
```

`base64url` is RFC 4648 base64url without padding. The encoded token is exactly
64 characters, so the full token string is 70 characters:

```
sape1_ + 64 characters
```

A receiver MUST reject a token that does not match:

```
^sape1_[A-Za-z0-9_-]{64}$
```

After decoding, the first 16 bytes are `token_id` and the remaining 32 bytes are
`token_secret`.

### 4.7 QR payload

A QR code encodes text for scanning. TLS and signatures provide the protection.
For v1, the QR code contains this UTF-8 URI:

```
sap-e://enroll?v=1&token=<token>
```

Example shape:

```
sap-e://enroll?v=1&token=sape1_<64 base64url characters>
```

Parsing rules:

- scheme MUST be `sap-e`;
- host MUST be `enroll`;
- `v` MUST be `1`;
- `token` MUST match the encoding in Section 4.6;
- unknown query parameters SHOULD be ignored;
- missing or invalid parameters MUST be rejected.

The QR code SHOULD use UTF-8 encoding and error-correction level M. The app uses
its configured enrollment endpoint.

The QR code contains a one-time secret. It MUST be treated like a password:

- show it only to the authenticated user;
- do not log it;
- do not reuse it;
- let it expire quickly;
- revoke the resulting app instance if it is used unexpectedly.

---

## 5. Framing

### 5.1 Common frame header

Every SAP-E/1 frame begins with an 8-byte header:

| Offset | Size | Field | Description |
|---:|---:|---|---|
| 0 | 2 | `version` | SAP-E/1 version, currently `0x0001` |
| 2 | 1 | `type` | Frame type |
| 3 | 1 | `flags` | Reserved, MUST be zero |
| 4 | 4 | `length` | Payload length in bytes |

All integers are big-endian.

### 5.2 Frame size limit

The maximum SAP-E/1 frame size is 8192 bytes.

A receiver MUST reject oversized frames and close the connection.

### 5.3 Frame types

| Type | Name | Direction |
|---:|---|---|
| `0x20` | EnrollHello | App to server |
| `0x21` | EnrollChallenge | Server to app |
| `0x22` | EnrollProof | App to server |
| `0x23` | EnrollResponse | Server to app |
| `0x7F` | EnrollError | Either |

Unknown frame types MUST be rejected.

### 5.4 Encryption

TLS 1.3 provides confidentiality and integrity in transit. Application-level
signatures bind the enrollment fields and the final response.

---

## 6. Enrollment handshake

### 6.1 Summary

```
App                                       Server
 | EnrollHello ----------------------------> |
 | <------------------------ EnrollChallenge |
 | verify server signature                   |
 | EnrollProof --------------------------->  |
 | <------------------------- EnrollResponse |
 | verify response signature                 |
 | store app_instance_id                     |
```

### 6.2 EnrollHello

The app sends `EnrollHello`.

Payload:

| Field | Size | Description |
|---|---:|---|
| `protocol_version` | 2 | Must be `0x0001` |
| `auth_method` | 1 | `0x01` or `0x02` |
| `key_suite` | 2 | App key suite, `0x0001` for Ed25519 |
| `app_public_key_len` | 2 | Public key length |
| `app_public_key` | variable | New app public key |
| `app_version_major` | 2 | App major version |
| `app_version_minor` | 2 | App minor version |
| `app_version_patch` | 2 | App patch version |
| `client_timestamp` | 8 | App clock, Unix milliseconds UTC |
| `client_nonce` | 16 | Fresh random nonce |
| `auth_len` | 2 | Authentication proof length |
| `auth_proof` | variable | Session token or enrollment token |
| `device_info_len` | 2 | Optional device metadata length |
| `device_info` | variable | Opaque, not trusted for security |
| `extensions_len` | 2 | Extension bytes length |
| `extensions` | variable | Reserved for v1 |

The app MUST generate a fresh `client_nonce` for every enrollment attempt.

The app MUST NOT send its private key.

### 6.3 EnrollChallenge

The server validates the request and sends `EnrollChallenge`.

Payload:

| Field | Size | Description |
|---|---:|---|
| `protocol_version` | 2 | Selected version |
| `enrollment_id` | 16 | Random enrollment session ID |
| `server_nonce` | 16 | Fresh random nonce |
| `server_timestamp` | 8 | Server clock, Unix milliseconds UTC |
| `server_key_id` | 2 | Server signing key identifier |
| `signature` | 64 | Server signature over the transcript |
| `extensions_len` | 2 | Extension bytes length |
| `extensions` | variable | Reserved for v1 |

The server MUST verify the authentication method and credential before sending
the challenge.

The app MUST verify the server signature using a pinned server public key before
sending `EnrollProof`.

### 6.4 EnrollProof

The app sends `EnrollProof`.

Payload:

| Field | Size | Description |
|---|---:|---|
| `enrollment_id` | 16 | Must match EnrollChallenge |
| `signature` | 64 | App signature over the transcript |
| `extensions_len` | 2 | Extension bytes length |
| `extensions` | variable | Reserved for v1 |

This signature proves possession of the new app private key. The server trusts
the key after it validates the enrollment authentication and the proof.

### 6.5 EnrollResponse

The server sends `EnrollResponse` after successful validation.

Payload:

| Field | Size | Description |
|---|---:|---|
| `protocol_version` | 2 | Selected version |
| `enrollment_id` | 16 | Must match the enrollment session |
| `status` | 1 | `0x00` for success |
| `app_instance_id` | 16 | New or existing app instance ID |
| `user_ref` | 16 | Opaque user reference |
| `key_suite` | 2 | Registered app key suite |
| `app_public_key_hash` | 32 | SHA-256 of the app public key |
| `server_key_id` | 2 | Server signing key identifier |
| `issued_at` | 8 | Server issue time, Unix milliseconds UTC |
| `config_len` | 2 | Configuration bytes length |
| `config` | variable | Opaque policy/config |
| `signature` | 64 | Server signature over the response |
| `extensions_len` | 2 | Extension bytes length |
| `extensions` | variable | Reserved for v1 |

The app MUST verify the response signature and MUST reject the response if:

- `enrollment_id` mismatch;
- `app_public_key_hash` mismatch with its public key;
- `server_key_id` outside the pinned key;
- `status` other than success.

On success, the app stores:

- `app_instance_id`;
- `user_ref` if needed;
- `server_key_id` and the pinned server key;
- the signed response as an enrollment receipt;
- `config` after validating it.

### 6.6 EnrollError

An `EnrollError` payload is:

| Field | Size | Description |
|---|---:|---|
| `code` | 2 | Error code |
| `message_len` | 2 | UTF-8 message length |
| `message` | variable | Generic message, no secrets |

Wire errors SHOULD be generic. Detailed reasons belong in server logs.

### 6.7 State machine and timeouts

App states:

```
IDLE -> HELLO_SENT -> CHALLENGE_RECEIVED -> PROOF_SENT -> ENROLLED
```

Server states:

```
LISTEN -> HELLO_RECEIVED -> CHALLENGE_SENT -> PROOF_RECEIVED -> ENROLLED
```

Recommended defaults:

| Parameter | Default |
|---|---:|
| Enrollment timeout | 10 seconds |
| Maximum enrollments per connection | 1 |
| Maximum concurrent enrollments per IP | 4 |

The connection SHOULD be closed after a successful or failed enrollment.

---

## 7. Transcript and signatures

### 7.1 Transcript

```
EH_0 = H("SAP-E/1 transcript")

EH_1 = H(EH_0 || EnrollHello.type || EnrollHello.length
              || EnrollHello.payload)

EH_CH = H(EH_1 || "SAP-E/1 EnrollChallenge"
                 || protocol_version
                 || enrollment_id
                 || server_nonce
                 || server_timestamp
                 || server_key_id
                 || extensions_len
                 || extensions)

server_signature = Ed25519_sign(server_key,
                                "SAP-E/1 server auth" || EH_CH)

EH_2 = H(EH_CH || "SAP-E/1 challenge signature" || server_signature)

app_proof = Ed25519_sign(app_key,
                         "SAP-E/1 client proof" || EH_2)

EH_3 = H(EH_2 || EnrollProof.type || EnrollProof.length
              || EnrollProof.payload)
```

### 7.2 Response signature

The server signs the final response with domain separation:

```
response_signature = Ed25519_sign(server_key,
                                  "SAP-E/1 response" || EH_3
                                  || response_fields_without_signature)
```

`response_fields_without_signature` includes these fields, in order:

```
protocol_version
enrollment_id
status
app_instance_id
user_ref
key_suite
app_public_key_hash
server_key_id
issued_at
config_len
config
extensions_len
extensions
```

### 7.3 Verification order

The app MUST:

1. verify the server signature in `EnrollChallenge`;
2. verify the pinned `server_key_id`;
3. verify `enrollment_id` and transcript fields;
4. only then send `EnrollProof`.

The server MUST:

1. verify the enrollment credential;
2. verify the app proof signature;
3. verify the app public key and suite;
4. only then create or return `app_instance_id`;
5. sign and send `EnrollResponse`.

The app MUST verify `EnrollResponse` before using `app_instance_id`.

---

## 8. Enrollment response

### 8.1 What the response binds

The signed `EnrollResponse` binds:

- `app_instance_id`;
- the app public key hash;
- the app key suite;
- the user reference;
- the server key ID;
- the issue time.

This signed response is the app’s enrollment receipt. The app SHOULD store it.

### 8.2 Configuration

`config` is a sequence of TLV entries:

| Field | Size | Description |
|---|---:|---|
| `key` | 2 | Configuration key |
| `length` | 2 | Value length |
| `value` | `length` | Value bytes |

Entries are parsed until `config_len` bytes are consumed. There is no entry
count. An empty `config` means “use defaults.”

Defined keys for v1:

| Key | Name | Value type | Default |
|---:|---|---|---:|
| `0x0001` | `data_endpoint` | UTF-8 `host:port` | Required for v1 |
| `0x0002` | `max_frame_size` | `u32` | 65536 |
| `0x0003` | `max_readings_per_frame` | `u16` | 1000 |
| `0x0004` | `idle_timeout_seconds` | `u32` | 120 |
| `0x0005` | `max_session_lifetime_seconds` | `u32` | 86400 |
| `0x0006` | `max_reading_age_seconds` | `u32` | 604800 |

Rules:

- values are big-endian;
- fixed-size values MUST have the exact expected length;
- the app MUST reject out-of-range values;
- unknown keys with the high bit set (`0x8000`) MUST cause the app to reject the
  configuration;
- other unknown keys SHOULD be ignored;
- the app MUST validate the signed response before using `config`;
- `data_endpoint` MUST be present and MUST be used as a plain TCP endpoint;
  the app MUST NOT apply TLS to the SAP/1 connection.

### 8.3 No secrets in the response

The response MUST NOT contain:

- the app private key;
- the enrollment token secret;
- user passwords;
- server private keys;
- session keys.

---

## 9. Idempotency, recovery, and rotation

### 9.1 Idempotent enrollment

If the same app public key is enrolled again by the same authenticated user:

- the server SHOULD return the existing active `app_instance_id`;
- the server MAY update non-security metadata such as app version;
- the server MUST NOT create duplicate active instances for the same key.

If the app instance is revoked, the server MUST reject reuse of that key. The app
must generate a new key.

### 9.2 Lost app_instance_id

If the app still has its private key but lost `app_instance_id`, it MAY re-enroll
the same public key. After proving possession and authenticating the user, the
server SHOULD return the existing `app_instance_id`.

### 9.3 Reinstall

A reinstall normally generates a new key pair.

The new key gets a new `app_instance_id`. The old app instance SHOULD be revoked
after a grace period.

### 9.4 Lost key

If the app private key is lost, the app cannot recover the old identity. It must
generate a new key and enroll again.

The old app instance SHOULD be revoked.

### 9.5 Key rotation

**Decision:** every new app key gets a new `app_instance_id`.

For v1, key rotation is:

1. Enroll the new key while the old key is still active.
2. Confirm the new key can use SAP/1.
3. Revoke the old app instance.

The old and new keys are separate app instances during the overlap. This keeps
revocation simple: revoking an old key cannot accidentally revoke the new one,
and there is no ambiguous “current key” state.

v1 uses a new app instance ID for every key rotation.

### 9.6 Token consumption and retries

The enrollment token MUST be consumed only after:

- the user/token authentication succeeds;
- the app proof signature is valid;
- the server commits the app instance.

If the connection drops after token consumption, the server SHOULD retain the
signed response keyed by `token_id` and app public key hash for a short period so
the app can retry idempotently.

The server MUST NOT allow the same token to enroll a different public key.

### 9.7 Account recovery

If the user loses both the app key and the device:

1. The user authenticates on a new device using the normal account recovery
   flow: password plus MFA or email verification.
2. The server issues a new one-time enrollment token.
3. The new device enrolls a new app key and receives a new `app_instance_id`.
4. The server revokes the old app instance.

Recovery MUST NOT allow the old app key to be reused. A lost key is treated as
compromised.

---

## 10. Validation and server behavior

### 10.1 Request validation

The server MUST validate:

- protocol version is `0x0001`;
- frame type and flags are valid;
- frame size is within limits;
- `auth_method` is supported;
- the user session or enrollment token is valid;
- the token is unexpired and unused;
- the app public key is well-formed;
- `key_suite` is supported;
- the app version is acceptable;
- the timestamp is within the allowed skew;
- the app proof signature is valid.

### 10.2 Timestamp policy

Recommended default:

| Rule | Default |
|---|---:|
| Maximum enrollment clock skew | ±300 seconds |
| Token lifetime | 15 minutes |
| Retry response retention | 10 minutes |

Timestamps are auxiliary. Nonces and one-time tokens are the primary replay
defenses.

### 10.3 Rate limits

Recommended initial limits:

| Limit | Default |
|---|---:|
| Enrollment attempts per token | 5 |
| Enrollment attempts per IP | 10 per hour |
| Enrollment attempts per user | 20 per day |
| Concurrent enrollments per IP | 4 |

Repeated failures SHOULD trigger alerts and temporary lockout.

### 10.4 Logging

The server SHOULD log:

- success/failure;
- `app_instance_id` if assigned;
- `user_ref`;
- app version;
- key suite;
- error code;
- rate-limit events.

The server MUST NOT log:

- enrollment token secrets;
- user session tokens;
- app private keys;
- server private keys.

### 10.5 Generic errors

The server SHOULD use the same wire error for:

- unknown token;
- expired token;
- used token;
- invalid user session;
- bad app proof;
- revoked key.

Detailed reasons belong in server logs.

---

## 11. Security considerations

### 11.1 Enrollment is a high-value target

Enrollment creates trust. An attacker who can enroll a key can impersonate an app
until the instance is revoked.

Controls:

- TLS 1.3 with pinning;
- MFA or a one-time token;
- rate limits;
- audit logs;
- revocation.

### 11.2 Token theft and replay

A stolen enrollment token can enroll an attacker’s key.

Controls:

- high-entropy tokens;
- one-time use;
- short expiry;
- user/device binding;
- TLS only;
- no logging;
- rate limits.

### 11.3 Account takeover

If an attacker controls the user account, they may enroll a new app.

Controls:

- MFA;
- require an existing trusted app or recent login for new enrollments;
- allow immediate revocation;
- rate-limit and alert on unusual enrollment patterns.

### 11.4 Key substitution

An attacker might try to replace the app public key in transit.

Controls:

- TLS;
- server signature over the transcript;
- app proof of possession;
- `app_public_key_hash` in the signed response.

### 11.5 Man-in-the-middle

TLS and pinned server keys protect the transport. The server signature over the
challenge and response protects the enrollment binding at the application layer.

The app MUST verify the server before sending its proof.

### 11.6 Fake app

A repackaged or modified app may try to enroll or extract credentials.

Controls:

- code signing;
- server-side policy;
- user confirmation;
- anomaly detection.

### 11.7 Denial of service

Enrollment endpoints are attractive DoS targets.

Controls:

- rate limits;
- timeouts;
- maximum frame size;
- bounded state;
- generic errors;
- infrastructure DDoS protection.

### 11.8 Privacy

`device_info` can contain sensitive data.

The server SHOULD minimize collection, encrypt at rest, restrict access, and
define retention periods.

### 11.9 Server compromise

A compromised server signing key can sign fake enrollment responses.

Controls:

- HSM/KMS;
- audit and monitoring;
- app update if the pinned server key must change.

Server key rotation and pin-set updates are out of scope for v1.

---

## 12. Test cases

At minimum, test:

1. Valid enrollment.
2. Invalid user session.
3. Unknown enrollment token.
4. Expired enrollment token.
5. Reused enrollment token.
6. Token used with a different public key.
7. Invalid server signature.
8. Invalid app proof signature.
9. Key substitution in transit.
10. Replay of an enrollment challenge.
11. Mismatched `enrollment_id`.
12. Invalid response signature.
13. Mismatched `app_public_key_hash`.
14. Unsupported key suite.
15. Unsupported protocol version.
16. App version below minimum.
17. Timestamp outside allowed skew.
18. Oversized frame.
19. Malformed length field.
20. Unknown frame type.
21. Non-zero reserved field.
22. Rate-limit lockout.
23. Idempotent re-enrollment with the same key.
24. New key produces a new `app_instance_id`.
25. Revoked key cannot re-enroll.
26. TLS 0-RTT is rejected.
27. Enrollment endpoint flood.

---

## 13. References

- RFC 2119 — Key words for use in RFCs to Indicate Requirement Levels
- RFC 7748 — Elliptic Curves for Security (X25519)
- RFC 8032 — Edwards-Curve Digital Signature Algorithm (Ed25519)
- RFC 5869 — HKDF
- RFC 8439 — ChaCha20-Poly1305
- RFC 8446 — TLS 1.3
- SAP/1 — Sensor App Protocol

---

## 14. Appendices

### Appendix A — Message summary

| Type | Name | Direction | Key fields |
|---:|---|---|---|
| `0x20` | EnrollHello | App to server | auth method, app public key, app version, timestamp, nonce |
| `0x21` | EnrollChallenge | Server to app | enrollment ID, server nonce, timestamp, server signature |
| `0x22` | EnrollProof | App to server | app signature over transcript |
| `0x23` | EnrollResponse | Server to app | app instance ID, user ref, key hash, config, server signature |
| `0x7F` | EnrollError | Either | code, message |

### Appendix B — Error codes

| Code | Name | Meaning |
|---:|---|---|
| `0x0001` | `PROTOCOL_VERSION` | Unsupported version |
| `0x0002` | `BAD_MESSAGE` | Malformed frame or field |
| `0x0003` | `AUTH_FAILED` | User session or token invalid |
| `0x0004` | `TOKEN_EXPIRED` | Enrollment token expired |
| `0x0005` | `TOKEN_USED` | Enrollment token already used |
| `0x0006` | `KEY_UNSUPPORTED` | Key suite or public key rejected |
| `0x0007` | `PROOF_INVALID` | App proof signature invalid |
| `0x0008` | `RATE_LIMITED` | Rate limit exceeded |
| `0x0009` | `POLICY` | App version or policy rejected |
| `0x000A` | `CONFLICT` | Idempotency or key conflict |
| `0x000B` | `INTERNAL` | Internal server error |

Wire errors SHOULD be generic. Detailed reasons belong in logs.

### Appendix C — Example transcript

```
EH_0 = H("SAP-E/1 transcript")

EH_1 = H(EH_0 || EnrollHello.type || EnrollHello.length
              || EnrollHello.payload)

EH_CH = H(EH_1 || "SAP-E/1 EnrollChallenge"
                 || protocol_version
                 || enrollment_id
                 || server_nonce
                 || server_timestamp
                 || server_key_id
                 || extensions_len
                 || extensions)

server_signature = Ed25519_sign(server_key,
                                "SAP-E/1 server auth" || EH_CH)

EH_2 = H(EH_CH || "SAP-E/1 challenge signature" || server_signature)

app_proof = Ed25519_sign(app_key,
                         "SAP-E/1 client proof" || EH_2)

EH_3 = H(EH_2 || EnrollProof.type || EnrollProof.length
              || EnrollProof.payload)

response_signature = Ed25519_sign(server_key,
                                  "SAP-E/1 response" || EH_3
                                  || response_fields_without_signature)
```

### Appendix D — Design notes

- Enrollment has a different trust context from SAP/1.
- TLS bootstraps trust before the app key is registered.
- The app proof prevents registering a public key without the private key.
- The server-signed response binds the app instance ID to the key and user.
- The one-time token authorizes enrollment. SAP/1 connections use the app key.
- Revocation is per app instance.
- Reinstall and key rotation create new app instances in v1.
