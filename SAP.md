# SAP/1 — Sensor App Protocol

**Status:** Draft  
**Version:** 0.7  
**Date:** 2026-11-22  
**Working name:** SAP/1 (Sensor App Protocol, version 1)  
**Companion protocol:** SAP-E/1 (Enrollment, see `SAP-E.md`)

---

## Abstract

SAP/1 is a binary application protocol for an authenticated mobile app to
submit sensor readings to a server.

The protocol provides:

- mutual authentication between an app installation and the server;
- an ephemeral ECDH key exchange with forward secrecy;
- authenticated encryption of all post-handshake traffic;
- replay protection using nonces, counters, and reading IDs;
- protocol-version, app-version, and timestamp validation;
- a clear trust boundary: the server authenticates the app, not the sensor.

Enrollment is defined by the companion protocol SAP-E/1 in `SAP-E.md`. The app
MUST complete SAP-E/1 before using SAP/1. SAP-E/1 runs over TLS 1.3; SAP/1 itself
runs over plain TCP. SAP/1 does not use TLS: confidentiality, integrity, and
peer authentication for the data plane come from the SAP/1 handshake and AEAD.
The app connects to the plaintext SAP/1 endpoint from the signed enrollment
configuration.

The server trusts the app to validate sensor data. If the app is compromised,
the server cannot distinguish malicious data from legitimate data. This is an
accepted residual risk of the design.

This document uses the requirement keywords MUST, MUST NOT, SHOULD, SHOULD NOT,
and MAY as defined in RFC 2119.

---

## Contents

1. Conventions
2. Trust model and scope
3. Cryptographic suite
4. Protocol overview
5. Framing
6. Handshake
7. Key schedule
8. Data transfer
9. Validation rules
10. Server behavior
11. Security considerations
12. Enrollment (SAP-E/1)
13. Test cases
14. References
15. Appendices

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

`||` denotes byte concatenation.

### 1.2 Reserved fields

Reserved fields MUST be set to zero by the sender. A receiver MUST reject a
message containing a non-zero reserved field.

### 1.3 Byte order

All multi-byte integers are transmitted in network byte order.

### 1.4 Transcript hashing

`H` denotes SHA-256.

The handshake transcript is built incrementally. For each handshake message:

```
TH_0 = H("SAP/1 transcript")
TH_n = H(TH_(n-1) || type || length || payload)
```

`type` is the 1-byte message type, `length` is the 4-byte payload length, and
`payload` is the complete message payload. Messages containing signatures are
hashed in two stages; the exact formulas are defined in Section 6.

---

## 2. Trust model and scope

### 2.1 Trusted components

| Component | Trusted by | Mechanism |
|---|---|---|
| App installation | Server | App long-term signing key, enrollment, signature |
| Server | App | Pinned server signing key, signature |
| Sensor data | App | App-side pairing, calibration, validation |
| User | Server | Login/MFA and app-instance binding |

### 2.2 What the server proves

After a successful handshake, the server knows:

> This data was sent by this authenticated app installation.

Sensor authenticity is the app’s responsibility. The server MAY perform
plausibility checks, range checks, rate checks, and anomaly detection as
defense-in-depth checks.

### 2.3 What the app proves

The app knows it is talking to a server that holds the pinned server private key.
The app MUST NOT send its long-term signature or data to an unverified server.

### 2.4 Out of scope for v1

- Sensor-to-app authentication.
- End-to-end sensor signatures.
- Multi-server federation.
- Post-quantum algorithms.
- Anonymous access.

These MAY be added in later versions.

---

## 3. Cryptographic suite

### 3.1 Suite 0x0001

Suite `0x0001` is the production suite for v1. It was chosen as the simplest
suite already used throughout SAP/1.

| Function | Algorithm |
|---|---|
| Key exchange | X25519 |
| Signatures | Ed25519 |
| Hash | SHA-256 |
| KDF | HKDF-SHA256 |
| AEAD | ChaCha20-Poly1305 |
| Nonce size | 12 bytes |
| Tag size | 16 bytes |
| Key size | 32 bytes |

### 3.2 Future suites

A future suite MAY define P-256 ECDH, ECDSA P-256, and AES-256-GCM. v1 does not
define such a suite. A suite ID MUST be included in the handshake transcript.
The server MUST NOT negotiate down to a weaker suite.

### 3.3 Randomness

All nonces, session IDs, ephemeral keys, app instance IDs, and long-term keys
MUST be generated using a cryptographically secure random number generator.

---

## 4. Protocol overview

### 4.1 Roles

- **App** — the client. Holds a long-term app signing key and an app instance ID.
- **Server** — holds a long-term server signing key and a registry of app public
  keys.

### 4.2 Phases

1. **Enrollment** — one-time registration of the app public key via SAP-E/1 over
   TLS 1.3 on the enrollment endpoint.
2. **Handshake** — the app opens a plain TCP connection to the `data_endpoint`
   from the signed enrollment configuration, then performs signed ephemeral
   ECDH and mutual authentication.
3. **Data transfer** — AEAD-protected data and ACK frames.
4. **Close** — authenticated shutdown or reconnect.

### 4.3 Handshake summary

```
App                                      Server
 | ClientHello ---------------------------> |
 | <------------------------- ServerHello  |
 | verify server signature                 |
 | ClientAuth ----------------------------> |
 | <----------------------- ServerFinished |
 | ClientFinished ------------------------> |
 | =============== Data / ACK ============ |
```

### 4.4 State machine

Client states:

```
IDLE -> HELLO_SENT -> WAIT_SERVER_FINISHED -> ESTABLISHED -> CLOSING
```

Server states:

```
LISTEN -> HELLO_RECEIVED -> WAIT_CLIENT_AUTH -> WAIT_CLIENT_FINISHED
       -> ESTABLISHED -> CLOSING
```

No application data is accepted before `ESTABLISHED`.

---

## 5. Framing

### 5.1 Common frame header

Every frame begins with an 8-byte header:

| Offset | Size | Field | Description |
|---:|---:|---|---|
| 0 | 2 | `version` | Protocol version, currently `0x0001` |
| 2 | 1 | `type` | Frame type |
| 3 | 1 | `flags` | Reserved, MUST be zero |
| 4 | 4 | `length` | Payload length in bytes |

For handshake frames, `length` is the plaintext payload length.

For encrypted frames, `length` counts ciphertext bytes. The 16-byte AEAD tag
follows the ciphertext.

### 5.2 Frame size limits

| Frame class | Maximum size |
|---|---:|
| Handshake frame | 4096 bytes |
| Encrypted frame | 65536 bytes of ciphertext |
| Total frame | 65536 + 56 bytes |

A receiver MUST reject oversized frames and close the connection.

### 5.3 Frame types

| Type | Name | Direction | Encrypted |
|---:|---|---|---|
| `0x01` | ClientHello | App to server | No |
| `0x02` | ServerHello | Server to app | No |
| `0x03` | ClientAuth | App to server | No |
| `0x04` | ServerFinished | Server to app | No |
| `0x05` | ClientFinished | App to server | No |
| `0x10` | Data | App to server | Yes |
| `0x11` | Ack | Server to app | Yes |
| `0x13` | Close | Either | Yes after handshake |
| `0x7F` | Error | Either | No during handshake; yes afterward |

Unknown frame types MUST be rejected.

---

## 6. Handshake

### 6.1 ClientHello

Before sending `ClientHello`, the app MUST have completed SAP-E/1 enrollment and
stored its `app_instance_id` and long-term app key.

The app sends `ClientHello` first.

Payload:

| Field | Size | Description |
|---|---:|---|
| `protocol_version` | 2 | Must be `0x0001` |
| `app_instance_id` | 16 | Server-assigned opaque ID |
| `app_version_major` | 2 | App major version |
| `app_version_minor` | 2 | App minor version |
| `app_version_patch` | 2 | App patch version |
| `client_timestamp` | 8 | App clock, Unix milliseconds UTC |
| `client_nonce` | 16 | Random |
| `client_eph_pub` | 32 | Ephemeral X25519 public key |
| `suite_count` | 1 | Number of supported suites |
| `suites` | `2 * suite_count` | Supported suite IDs |
| `extensions_len` | 2 | Extension bytes length |
| `extensions` | variable | Reserved for v1 |

The app MUST generate a fresh `client_eph_pub` and `client_nonce` for every
connection.

After receiving `ClientHello`, the server computes `TH_1`:

```
TH_1 = H(TH_0 || ClientHello.type || ClientHello.length
              || ClientHello.payload)
```

### 6.2 ServerHello

The server sends `ServerHello`.

Payload:

| Field | Size | Description |
|---|---:|---|
| `protocol_version` | 2 | Selected version |
| `session_id` | 16 | Random session identifier |
| `selected_suite` | 2 | Selected suite ID |
| `server_timestamp` | 8 | Server clock, Unix milliseconds UTC |
| `server_nonce` | 16 | Random |
| `server_eph_pub` | 32 | Ephemeral X25519 public key |
| `server_key_id` | 2 | Identifies the server signing key |
| `signature` | 64 | Ed25519 signature |
| `extensions_len` | 2 | Extension bytes length |
| `extensions` | variable | Reserved for v1 |

Before signing, compute the ServerHello transcript hash over the ClientHello
transcript and all ServerHello fields except the signature:

```
TH_SH = H(TH_1 || "SAP/1 ServerHello"
                 || protocol_version
                 || session_id
                 || selected_suite
                 || server_timestamp
                 || server_nonce
                 || server_eph_pub
                 || server_key_id
                 || extensions_len
                 || extensions)
```

The server signature is:

```
Ed25519_sign(server_private_key,
             "SAP/1 server auth" || TH_SH)
```

The signature covers the ClientHello transcript and all ServerHello fields
except the signature itself. The app MUST verify the signature using a pinned
server public key matching `server_key_id`.

If verification fails, the app MUST abort and MUST NOT send `ClientAuth`.

After the signature is verified, both sides compute `TH_2`:

```
TH_2 = H(TH_SH || "SAP/1 ServerHello signature" || signature)
```

### 6.3 ClientAuth

The app sends `ClientAuth`.

Payload:

| Field | Size | Description |
|---|---:|---|
| `app_instance_id` | 16 | Must match ClientHello |
| `signature` | 64 | Ed25519 signature |
| `extensions_len` | 2 | Extension bytes length |
| `extensions` | variable | Reserved for v1 |

The app signature is:

```
Ed25519_sign(app_private_key,
             "SAP/1 client auth" || TH_2)
```

The server MUST:

- look up the registered public key for `app_instance_id`;
- verify the signature;
- verify the app instance is active and not revoked;
- verify the app version is acceptable;
- verify the timestamp is within the allowed skew;
- verify the selected suite is acceptable;
- apply rate limits.

After `ClientAuth` is added to the transcript, both sides compute `TH_3`:

```
TH_3 = H(TH_2 || ClientAuth.type || ClientAuth.length
              || ClientAuth.payload)
```

### 6.4 Key derivation

Both sides compute the X25519 shared secret:

```
Z = X25519(client_ephemeral_private, server_ephemeral_public)
```

The server computes the same value using its ephemeral private key and the
client’s ephemeral public key.

The receiver MUST reject an all-zero or invalid shared secret.

Derive keys:

```
PRK = HKDF-Extract(salt = client_nonce || server_nonce, IKM = Z)

K_c2s   = HKDF-Expand(PRK, "SAP/1 c2s"   || TH_3, 32)
K_s2c   = HKDF-Expand(PRK, "SAP/1 s2c"   || TH_3, 32)
K_fin_c = HKDF-Expand(PRK, "SAP/1 fin_c" || TH_3, 32)
K_fin_s = HKDF-Expand(PRK, "SAP/1 fin_s" || TH_3, 32)
```

`K_c2s` and `K_s2c` are separate keys for each direction.

### 6.5 ServerFinished

The server sends `ServerFinished` with:

| Field | Size | Description |
|---|---:|---|
| `verify_data` | 32 | HMAC-SHA256 output |

```
verify_data = HMAC-SHA256(K_fin_s,
                          "SAP/1 server finished" || TH_3)
```

The app MUST verify `verify_data` in constant time. If it fails, the app MUST
close the connection.

### 6.6 ClientFinished

The app sends `ClientFinished` with:

| Field | Size | Description |
|---|---:|---|
| `verify_data` | 32 | HMAC-SHA256 output |

```
verify_data = HMAC-SHA256(K_fin_c,
                          "SAP/1 client finished" || TH_3)
```

The server MUST verify `verify_data` in constant time. If it fails, the server
MUST close the connection and MUST NOT accept data.

After both Finished messages are valid, the session is `ESTABLISHED`.

### 6.7 Handshake timeouts

Recommended defaults:

| Parameter | Default |
|---|---:|
| Handshake timeout | 10 seconds |
| Idle timeout | 120 seconds |
| Maximum session lifetime | 24 hours |
| Maximum concurrent sessions per app | 4 |

These values are policy and MAY be adjusted by the server.

---

## 7. Key schedule

### 7.1 Direction separation

The app-to-server and server-to-app directions use different AEAD keys.

The app MUST use `K_c2s` for Data and other post-handshake app-to-server
frames.

The server MUST use `K_s2c` for Ack, server-initiated Close frames, and other
post-handshake server-to-app frames.

Finished messages are handshake messages authenticated with their dedicated
Finished keys.

### 7.2 AEAD nonce

For each encrypted frame, construct a 12-byte nonce:

```
c2s: 0x00000000 || counter
s2c: 0x00000001 || counter
```

`counter` is the 64-bit frame counter in big-endian order.

The counter MUST start at zero for each direction and MUST NOT repeat under the
same key. The receiver MUST reject a repeated or replayed counter.

### 7.3 Associated data

The AEAD associated data is:

```
frame_header || session_id || counter || timestamp
```

This binds the frame type, flags, length, session, counter, and timestamp to the
ciphertext.

### 7.4 Rekeying

A session MUST be re-established before the 64-bit counter wraps.

For v1, the simplest rekey method is to close the session and perform a new
handshake. A future version MAY define an authenticated HKDF ratchet.

---

## 8. Data transfer

### 8.1 Encrypted frame layout

Post-handshake frames have this layout:

| Field | Size | Description |
|---|---:|---|
| `header` | 8 | Common frame header |
| `session_id` | 16 | Must match handshake |
| `counter` | 8 | Per-direction frame counter |
| `timestamp` | 8 | App or server send time, Unix milliseconds |
| `ciphertext` | `length` | AEAD ciphertext |
| `tag` | 16 | AEAD authentication tag |

The header’s `length` field is the ciphertext length.

### 8.2 Data payload

A Data frame contains a `SensorBatch` plaintext:

| Field | Size | Description |
|---|---:|---|
| `batch_id` | 16 | Random or app-generated batch identifier |
| `reading_count` | 2 | Number of readings, 1 to 1000 |
| `reserved` | 2 | Must be zero |
| `readings` | variable | `reading_count` readings |

Each reading:

| Field | Size | Description |
|---|---:|---|
| `sensor_id` | 16 | Opaque sensor identifier |
| `reading_id` | 16 | Unique reading identifier for deduplication |
| `timestamp` | 8 | Sensor reading time, Unix milliseconds UTC |
| `value_type` | 1 | 1 = f64, 2 = i64, 3 = bool |
| `unit` | 1 | Unit code |
| `quality` | 1 | 0 = unknown, 1 = good, 2 = suspect, 3 = bad |
| `flags` | 1 | Bit 0 estimated, bit 1 calibrated |
| `value` | 8 | Encoded value |

Value encoding:

- `f64`: IEEE 754 double, big-endian.
- `i64`: two’s-complement signed 64-bit, big-endian.
- `bool`: `0` or `1` in the low byte; remaining bytes zero.

A reading is 52 bytes. A batch with `reading_count` readings is
`20 + 52 * reading_count` bytes.

### 8.3 ACK payload

An Ack frame plaintext is:

| Field | Size | Description |
|---|---:|---|
| `ack_counter` | 8 | Highest contiguous Data counter received |

The server sends Ack frames using `K_s2c` and its own `s2c` counter.

The app MAY discard acknowledged Data frames. The app SHOULD retransmit
unacknowledged readings after reconnect.

### 8.4 Close payload

A Close frame plaintext is:

| Field | Size | Description |
|---|---:|---|
| `reason_code` | 2 | Reason code |
| `reason_len` | 2 | UTF-8 reason length |
| `reason_text` | variable | Human-readable reason, may be empty |

Close frames after the handshake MUST be AEAD-protected.

### 8.5 Error payload

During the handshake, an Error frame plaintext is:

| Field | Size | Description |
|---|---:|---|
| `code` | 2 | Error code |
| `message_len` | 2 | UTF-8 message length |
| `message` | variable | Generic message, no secrets |

After the session is established, Error frames MUST be AEAD-protected.

### 8.6 Replay protection

The server MUST track, per session and direction:

- highest counter seen;
- a bounded window of recently seen counters, recommended 1024;
- duplicate Data counters;
- duplicate `reading_id` values.

The server MUST reject replayed frames and duplicate readings within the
retention window.

### 8.7 Out-of-order delivery

The server MAY accept limited out-of-order Data frames. A gap larger than the
configured window SHOULD cause the server to close the session and require a new
handshake.

---

## 9. Validation rules

### 9.1 Protocol version

The server MUST accept only protocol version `0x0001` in v1.

An unsupported version MUST be rejected with a generic error. The server SHOULD
log the actual version for diagnostics.

### 9.2 App version

The server SHOULD maintain:

- a minimum supported app version;
- a list of blocked versions with known vulnerabilities;
- an optional allowlist for high-security deployments.

The app version is a signed compatibility and vulnerability signal. A
compromised app can choose the version it reports, so version checks are a
policy control.

The server SHOULD reject:

- app versions below the minimum;
- app versions on the blocked list;
- malformed version numbers.

### 9.3 Timestamps

Timestamps are auxiliary freshness signals. Counters and reading IDs are the
primary replay defenses.

Recommended defaults:

| Rule | Default |
|---|---:|
| Maximum handshake clock skew | ±300 seconds |
| Maximum future reading timestamp | 300 seconds |
| Maximum reading age | 7 days |
| Server time source | System clock with NTP |

The server SHOULD:

- reject handshakes with excessive clock skew;
- reject readings too far in the future;
- flag or reject readings older than the configured maximum age;
- record `received_at` independently of the app’s timestamp;
- never use timestamps as the only replay defense.

### 9.4 Authorization

The server MUST verify that the authenticated app instance is authorized to
submit data for the claimed `sensor_id`.

An app MUST NOT be allowed to submit data for sensors owned by another user.

### 9.5 Reading validation

The server SHOULD validate:

- `reading_count` is within limits;
- `sensor_id` and `reading_id` are well-formed;
- `value_type` is known;
- `unit` is known;
- `quality` is known;
- `flags` has no unknown bits;
- numeric values are finite;
- values are within configured physical ranges;
- reading rate is plausible;
- duplicate `reading_id` values are rejected.

### 9.6 Rate limits

Recommended initial limits:

| Limit | Default |
|---|---:|
| Handshakes per IP | 10 per minute |
| Handshakes per app instance | 60 per minute |
| Data frames per app instance | 120 per minute |
| Readings per frame | 1000 |
| Concurrent sessions per app | 4 |

These are starting points and SHOULD be tuned to the deployment.

---

## 10. Server behavior

### 10.1 Pre-authentication state

The server SHOULD minimize state before authentication:

- cap concurrent half-open handshakes;
- use short handshake timeouts;
- rate-limit by IP and app instance;
- avoid expensive work before basic framing checks;
- log authentication failures without leaking whether an app exists.

### 10.2 Error behavior

The server SHOULD use generic wire errors for authentication failures:

- unknown app;
- revoked app;
- bad signature;
- bad Finished;
- unsupported version.

Detailed reasons belong in server logs, not in responses to unauthenticated
clients.

### 10.3 Revocation

The server MUST be able to mark an app instance as revoked.

A revoked app:

- MUST fail future handshakes;
- SHOULD have active sessions closed;
- MUST NOT be allowed to submit data.

### 10.4 Server key rotation

For v1, the app MUST pin exactly one server public key by `server_key_id`.

Server key rotation and pin-set updates are out of scope for v1. Changing the
server key requires an app update.

A server key compromise allows an attacker to impersonate the server to apps.
Use an HSM/KMS where possible.

### 10.5 Logging

The server SHOULD log:

- successful and failed handshakes;
- app instance ID;
- protocol and app version;
- error code;
- replay attempts;
- rate-limit events;
- revocation events;
- anomalous data rates.

The server MUST NOT log:

- private keys;
- session keys;
- enrollment tokens;
- full sensor payloads unless explicitly required and protected.

---

## 11. Security considerations

### 11.1 Compromised app

If the app is compromised, the attacker can sign valid handshakes and submit
arbitrary data. The server cannot distinguish this from legitimate app behavior.

Mitigations:

- hardware-backed app keys;
- user presence for key use where practical;
- per-app quotas;
- anomaly detection;
- fast revocation;
- server-side plausibility checks.

### 11.2 Stolen app key

A stolen app key allows impersonation. Use non-exportable keys in Android
Keystore or iOS Secure Enclave where possible. Require device unlock or biometric
authentication for sensitive key use if the app’s background behavior allows it.

### 11.3 Man-in-the-middle

The signed transcript and pinned server key prevent MITM. The app MUST verify the
server signature before sending `ClientAuth`.

### 11.4 Replay

Handshake replay is prevented by fresh nonces and ephemeral keys.

Data replay is prevented by per-direction counters, a replay window, and unique
`reading_id` values.

A malicious app can re-encrypt old data under a new session. The server relies on
`reading_id`, timestamps, and app trust to reject duplicates and stale data.

### 11.5 Downgrade

Protocol version, suite ID, app version, and both ephemeral keys are included in
the signed transcript. The server MUST NOT fall back to a weaker version or
suite.

### 11.6 Denial of service

Flooding requires separate controls. The server SHOULD use:

- connection and handshake limits;
- timeouts;
- maximum frame sizes;
- bounded queues;
- rate limits;
- infrastructure-level DDoS protection.

### 11.7 Parser security

The binary parser is part of the attack surface. The implementation SHOULD:

- reject unknown types and flags;
- validate every length before allocation;
- cap allocations;
- fuzz the parser;
- use memory-safe code where practical.

### 11.8 Timestamp limitations

A compromised app can choose the timestamps it reports. Counters and reading IDs
provide replay protection. Timestamps support clock-skew checks and stale-data
policy.

### 11.9 Privacy

App instance IDs, sensor IDs, and timestamps leak metadata. The server SHOULD:

- minimize metadata collection;
- encrypt data at rest;
- define retention periods;
- restrict access to readings and logs.

### 11.10 Plaintext transport metadata

SAP/1 runs over plain TCP. Handshake frames are not encrypted, so an on-path
observer can see fields such as `app_instance_id`, session ID, protocol/app
version, timestamps, key IDs, frame types, frame sizes, and traffic timing.

This is metadata exposure, not an authentication bypass. Seeing an
`app_instance_id` does not allow impersonation: the server accepts a SAP/1
session only after verifying the app's Ed25519 `ClientAuth` signature over the
fresh handshake transcript. Impersonation still requires the app private key (or
another compromise such as key theft or a malicious enrolled key). Data frames
after the handshake remain confidentiality- and integrity-protected by
ChaCha20-Poly1305.

---

## 12. Enrollment (SAP-E/1)

Enrollment is specified by the companion protocol **SAP-E/1** in `SAP-E.md`.

SAP/1 assumes enrollment is already complete. The app MUST have:

- generated its long-term signing key pair;
- enrolled the public key with the server;
- received and stored an `app_instance_id`;
- stored the pinned server key.

SAP-E/1 runs over TLS 1.3, uses a user session or one-time enrollment token, and
binds the app public key to a user and an app instance. Its final signed
`EnrollResponse` is the enrollment receipt.

Key lifecycle rules:

- each app installation SHOULD have its own key and `app_instance_id`;
- a reinstall normally creates a new key and a new app instance;
- the old app instance SHOULD be revoked after a grace period;
- key rotation in v1 creates a new app instance, then revokes the old one;
- revocation is per app instance.

See `SAP-E.md` for message formats, transcript hashing, error codes, and tests.

---

## 13. Test cases

At minimum, test:

1. Valid handshake and data transfer.
2. Server signature verification failure.
3. App signature verification failure.
4. Replay of a ClientHello.
5. Replay of a Data counter.
6. Replay of a `reading_id`.
7. Protocol version downgrade.
8. Unsupported suite.
9. Timestamp outside the allowed skew.
10. App version below minimum.
11. Revoked app instance.
12. Unauthorized sensor ID.
13. Oversized frame.
14. Malformed length field.
15. Unknown frame type.
16. Non-zero reserved field.
17. Wrong Finished value.
18. Rekey/reconnect after counter limit.
19. Handshake flood.
20. Malformed binary payload fuzzing.

---

## 14. References

- RFC 2119 — Key words for use in RFCs to Indicate Requirement Levels
- RFC 7748 — Elliptic Curves for Security (X25519)
- RFC 8032 — Edwards-Curve Digital Signature Algorithm (Ed25519)
- RFC 5869 — HKDF
- RFC 8439 — ChaCha20-Poly1305
- RFC 8446 — TLS 1.3
- RFC 5234 — Augmented BNF for Syntax Specifications
- Noise Protocol Framework
- SAP-E/1 — Enrollment Protocol (`SAP-E.md`)

---

## 15. Appendices

### Appendix A — Message summary

| Type | Name | Encrypted | Key fields |
|---:|---|---|---|
| `0x01` | ClientHello | No | version, app ID, app version, timestamp, nonce, ephemeral key |
| `0x02` | ServerHello | No | session ID, suite, timestamp, nonce, ephemeral key, signature |
| `0x03` | ClientAuth | No | app ID, signature |
| `0x04` | ServerFinished | No | HMAC verify data |
| `0x05` | ClientFinished | No | HMAC verify data |
| `0x10` | Data | Yes | batch of readings |
| `0x11` | Ack | Yes | highest contiguous counter |
| `0x13` | Close | Yes | reason |
| `0x7F` | Error | Conditional | code, message |

### Appendix B — Error codes

| Code | Name | Meaning |
|---:|---|---|
| `0x0001` | `PROTOCOL_VERSION` | Unsupported protocol version |
| `0x0002` | `BAD_MESSAGE` | Malformed frame or field |
| `0x0003` | `UNKNOWN_APP` | Unknown app instance |
| `0x0004` | `APP_REVOKED` | App instance revoked |
| `0x0005` | `BAD_SIGNATURE` | Signature verification failed |
| `0x0006` | `BAD_FINISHED` | Finished verification failed |
| `0x0007` | `REPLAY` | Replay detected |
| `0x0008` | `UNAUTHORIZED_SENSOR` | App not authorized for sensor |
| `0x0009` | `RATE_LIMITED` | Rate limit exceeded |
| `0x000A` | `TIMESTAMP` | Timestamp outside policy |
| `0x000B` | `POLICY` | App version or suite rejected |
| `0x000C` | `INTERNAL` | Internal server error |

Wire errors SHOULD be generic. Detailed reasons belong in logs.

### Appendix C — Unit codes

| Code | Unit |
|---:|---|
| `0` | Unknown |
| `1` | Celsius |
| `2` | Pascal |
| `3` | Percent relative humidity |
| `4` | Volt |
| `5` | Ampere |
| `6` | Watt |
| `7` | Lux |
| `8` | Meter |
| `9` | Second |
| `10` | Count |

### Appendix D — Example handshake transcript

```
TH_0 = H("SAP/1 transcript")

TH_1 = H(TH_0 || ClientHello.type || ClientHello.length
              || ClientHello.payload)

TH_SH = H(TH_1 || "SAP/1 ServerHello"
                 || protocol_version
                 || session_id
                 || selected_suite
                 || server_timestamp
                 || server_nonce
                 || server_eph_pub
                 || server_key_id
                 || extensions_len
                 || extensions)

server_signature = Ed25519_sign(server_key,
                                "SAP/1 server auth" || TH_SH)

TH_2 = H(TH_SH || "SAP/1 ServerHello signature" || server_signature)

client_signature = Ed25519_sign(app_key,
                                "SAP/1 client auth" || TH_2)

TH_3 = H(TH_2 || ClientAuth.type || ClientAuth.length
              || ClientAuth.payload_including_signature)

K_c2s = HKDF-Expand(PRK, "SAP/1 c2s" || TH_3, 32)
```

### Appendix E — Design notes

- Sensor data authenticity is the app’s responsibility.
- The server authenticates the app installation.
- Enrollment uses a one-time token.
- ECDH provides forward secrecy; signatures provide identity.
- Counters and reading IDs provide replay protection; timestamps are auxiliary.
- A signed app version reports the version claimed by the app.
- SAP/1 is a custom handshake for learning and for a clean, inspectable protocol
  design. TLS 1.3 is a valid alternative.
