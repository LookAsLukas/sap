import struct
from dataclasses import dataclass, field

if __package__:
    from .crypto_utils import (
        aead_decrypt,
        aead_encrypt,
        aead_nonce,
        hkdf_expand,
        hkdf_extract,
        hmac_sha256,
        sha256,
    )
else:
    from crypto_utils import (
        aead_decrypt,
        aead_encrypt,
        aead_nonce,
        hkdf_expand,
        hkdf_extract,
        hmac_sha256,
        sha256,
    )

SAP_VERSION = 0x0001
ENROLL_VERSION = 0x0001
SUITE_X25519_ED25519 = 0x0001

FRAME_CLIENT_HELLO = 0x01
FRAME_SERVER_HELLO = 0x02
FRAME_CLIENT_AUTH = 0x03
FRAME_SERVER_FINISHED = 0x04
FRAME_CLIENT_FINISHED = 0x05
FRAME_DATA = 0x10
FRAME_ACK = 0x11
FRAME_CLOSE = 0x13
FRAME_ERROR = 0x7F

FRAME_ENROLL_HELLO = 0x20
FRAME_ENROLL_CHALLENGE = 0x21
FRAME_ENROLL_PROOF = 0x22
FRAME_ENROLL_RESPONSE = 0x23

ENCRYPTED_TYPES = {FRAME_DATA, FRAME_ACK, FRAME_CLOSE}
HANDSHAKE_MAX = 4096
DATA_MAX = 65536
ENROLL_MAX = 8192

AUTH_USER_SESSION = 0x01
AUTH_ENROLLMENT_TOKEN = 0x02

VALUE_F64 = 1
VALUE_I64 = 2
VALUE_BOOL = 3

SAP_TRANSCRIPT_SEED = b"SAP/1 transcript"
SAP_SERVER_AUTH_LABEL = b"SAP/1 server auth"
SAP_SERVER_SIG_LABEL = b"SAP/1 ServerHello signature"
SAP_CLIENT_AUTH_LABEL = b"SAP/1 client auth"
SAP_SERVER_FINISHED_LABEL = b"SAP/1 server finished"
SAP_CLIENT_FINISHED_LABEL = b"SAP/1 client finished"

EH_TRANSCRIPT_SEED = b"SAP-E/1 transcript"
EH_SERVER_AUTH_LABEL = b"SAP-E/1 server auth"
EH_SERVER_SIG_LABEL = b"SAP-E/1 challenge signature"
EH_CLIENT_PROOF_LABEL = b"SAP-E/1 client proof"
EH_RESPONSE_LABEL = b"SAP-E/1 response"

ERROR_PROTOCOL_VERSION = 0x0001
ERROR_BAD_MESSAGE = 0x0002
ERROR_AUTH_FAILED = 0x0003
ERROR_TOKEN_EXPIRED = 0x0004
ERROR_TOKEN_USED = 0x0005
ERROR_KEY_UNSUPPORTED = 0x0006
ERROR_PROOF_INVALID = 0x0007
ERROR_RATE_LIMITED = 0x0008
ERROR_POLICY = 0x0009
ERROR_CONFLICT = 0x000A
ERROR_INTERNAL = 0x000B
ERROR_REPLAY = 0x000C
ERROR_UNAUTHORIZED_SENSOR = 0x000D


class ProtocolError(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code


def pack_u16(value: int) -> bytes:
    return struct.pack(">H", value)


def pack_u32(value: int) -> bytes:
    return struct.pack(">I", value)


def pack_u64(value: int) -> bytes:
    return struct.pack(">Q", value)


def blob(data: bytes) -> bytes:
    return pack_u16(len(data)) + data


@dataclass
class Frame:
    version: int
    type: int
    flags: int
    payload: bytes
    tag: bytes | None = None
    session_id: bytes = b""
    counter: int = 0
    timestamp: int = 0

    @property
    def header(self) -> bytes:
        return struct.pack(">HBBI", self.version, self.type, self.flags, len(self.payload))

    @property
    def encrypted_prefix(self) -> bytes:
        return self.session_id + pack_u64(self.counter) + pack_u64(self.timestamp)

    @property
    def aad(self) -> bytes:
        return self.header + self.encrypted_prefix

    def encode(self) -> bytes:
        if self.tag is None:
            return self.header + self.payload
        return self.header + self.encrypted_prefix + self.payload + self.tag


def encode_frame(frame_type: int, payload: bytes, tag: bytes | None = None) -> Frame:
    return Frame(SAP_VERSION, frame_type, 0, payload, tag)


def max_payload_length(frame_type: int) -> int:
    if frame_type in ENCRYPTED_TYPES:
        return DATA_MAX
    if frame_type in {
        FRAME_ENROLL_HELLO,
        FRAME_ENROLL_CHALLENGE,
        FRAME_ENROLL_PROOF,
        FRAME_ENROLL_RESPONSE,
    }:
        return ENROLL_MAX
    return HANDSHAKE_MAX


async def read_frame(reader) -> Frame:
    header = await reader.readexactly(8)
    version, frame_type, flags, length = struct.unpack(">HBBI", header)
    if flags != 0:
        raise ProtocolError(ERROR_BAD_MESSAGE, "non-zero flags")
    if length > max_payload_length(frame_type):
        raise ProtocolError(ERROR_BAD_MESSAGE, "oversized frame")
    session_id = b""
    counter = 0
    timestamp = 0
    if frame_type in ENCRYPTED_TYPES:
        session_id = await reader.readexactly(16)
        counter = struct.unpack(">Q", await reader.readexactly(8))[0]
        timestamp = struct.unpack(">Q", await reader.readexactly(8))[0]
    payload = await reader.readexactly(length)
    tag = None
    if frame_type in ENCRYPTED_TYPES:
        tag = await reader.readexactly(16)
    return Frame(version, frame_type, flags, payload, tag, session_id, counter, timestamp)


def hash_frame(previous: bytes, frame_type: int, payload: bytes) -> bytes:
    header = struct.pack(">HBBI", SAP_VERSION, frame_type, 0, len(payload))
    return sha256(previous + header + payload)


@dataclass
class ClientHello:
    version: int
    app_instance_id: bytes
    app_version: tuple[int, int, int]
    timestamp: int
    nonce: bytes
    ephemeral_public: bytes
    suites: tuple[int, ...]
    extensions: bytes = b""

    def to_bytes(self) -> bytes:
        major, minor, patch = self.app_version
        return b"".join(
            [
                pack_u16(self.version),
                self.app_instance_id,
                pack_u16(major),
                pack_u16(minor),
                pack_u16(patch),
                pack_u64(self.timestamp),
                self.nonce,
                self.ephemeral_public,
                bytes([len(self.suites)]),
                b"".join(pack_u16(suite) for suite in self.suites),
                blob(self.extensions),
            ]
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> "ClientHello":
        offset = 0
        version = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        app_instance_id = data[offset:offset + 16]
        offset += 16
        major = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        minor = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        patch = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        timestamp = struct.unpack_from(">Q", data, offset)[0]
        offset += 8
        nonce = data[offset:offset + 16]
        offset += 16
        ephemeral_public = data[offset:offset + 32]
        offset += 32
        count = data[offset]
        offset += 1
        suites = tuple(
            struct.unpack_from(">H", data, offset + index * 2)[0]
            for index in range(count)
        )
        offset += count * 2
        ext_len = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        extensions = data[offset:offset + ext_len]
        offset += ext_len
        if offset != len(data):
            raise ProtocolError(ERROR_BAD_MESSAGE, "ClientHello trailing bytes")
        return cls(
            version,
            app_instance_id,
            (major, minor, patch),
            timestamp,
            nonce,
            ephemeral_public,
            suites,
            extensions,
        )


@dataclass
class ServerHello:
    version: int
    session_id: bytes
    suite: int
    timestamp: int
    nonce: bytes
    ephemeral_public: bytes
    server_key_id: int
    signature: bytes
    extensions: bytes = b""

    def fields_without_signature(self) -> bytes:
        return b"".join(
            [
                pack_u16(self.version),
                self.session_id,
                pack_u16(self.suite),
                pack_u64(self.timestamp),
                self.nonce,
                self.ephemeral_public,
                pack_u16(self.server_key_id),
                blob(self.extensions),
            ]
        )

    def to_bytes(self) -> bytes:
        return self.fields_without_signature()[: -len(blob(self.extensions))] + self.signature + blob(self.extensions)

    @classmethod
    def from_bytes(cls, data: bytes) -> "ServerHello":
        offset = 0
        version = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        session_id = data[offset:offset + 16]
        offset += 16
        suite = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        timestamp = struct.unpack_from(">Q", data, offset)[0]
        offset += 8
        nonce = data[offset:offset + 16]
        offset += 16
        ephemeral_public = data[offset:offset + 32]
        offset += 32
        server_key_id = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        signature = data[offset:offset + 64]
        offset += 64
        ext_len = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        extensions = data[offset:offset + ext_len]
        offset += ext_len
        if offset != len(data):
            raise ProtocolError(ERROR_BAD_MESSAGE, "ServerHello trailing bytes")
        return cls(
            version,
            session_id,
            suite,
            timestamp,
            nonce,
            ephemeral_public,
            server_key_id,
            signature,
            extensions,
        )


@dataclass
class ClientAuth:
    app_instance_id: bytes
    signature: bytes
    extensions: bytes = b""

    def to_bytes(self) -> bytes:
        return self.app_instance_id + self.signature + blob(self.extensions)

    @classmethod
    def from_bytes(cls, data: bytes) -> "ClientAuth":
        if len(data) < 82:
            raise ProtocolError(ERROR_BAD_MESSAGE, "short ClientAuth")
        app_instance_id = data[:16]
        signature = data[16:80]
        ext_len = struct.unpack_from(">H", data, 80)[0]
        extensions = data[82:82 + ext_len]
        if len(extensions) != ext_len or 82 + ext_len != len(data):
            raise ProtocolError(ERROR_BAD_MESSAGE, "bad ClientAuth length")
        return cls(app_instance_id, signature, extensions)


@dataclass
class Finished:
    verify_data: bytes

    def to_bytes(self) -> bytes:
        return self.verify_data

    @classmethod
    def from_bytes(cls, data: bytes) -> "Finished":
        if len(data) != 32:
            raise ProtocolError(ERROR_BAD_MESSAGE, "bad Finished length")
        return cls(data)


@dataclass
class EnrollHello:
    version: int
    auth_method: int
    key_suite: int
    app_public: bytes
    app_version: tuple[int, int, int]
    timestamp: int
    nonce: bytes
    auth_proof: bytes
    device_info: bytes = b""
    extensions: bytes = b""

    def to_bytes(self) -> bytes:
        major, minor, patch = self.app_version
        return b"".join(
            [
                pack_u16(self.version),
                bytes([self.auth_method]),
                pack_u16(self.key_suite),
                blob(self.app_public),
                pack_u16(major),
                pack_u16(minor),
                pack_u16(patch),
                pack_u64(self.timestamp),
                self.nonce,
                blob(self.auth_proof),
                blob(self.device_info),
                blob(self.extensions),
            ]
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> "EnrollHello":
        offset = 0
        version = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        auth_method = data[offset]
        offset += 1
        key_suite = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        key_len = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        app_public = data[offset:offset + key_len]
        offset += key_len
        major = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        minor = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        patch = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        timestamp = struct.unpack_from(">Q", data, offset)[0]
        offset += 8
        nonce = data[offset:offset + 16]
        offset += 16
        auth_len = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        auth_proof = data[offset:offset + auth_len]
        offset += auth_len
        device_len = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        device_info = data[offset:offset + device_len]
        offset += device_len
        ext_len = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        extensions = data[offset:offset + ext_len]
        offset += ext_len
        if offset != len(data):
            raise ProtocolError(ERROR_BAD_MESSAGE, "EnrollHello trailing bytes")
        return cls(
            version,
            auth_method,
            key_suite,
            app_public,
            (major, minor, patch),
            timestamp,
            nonce,
            auth_proof,
            device_info,
            extensions,
        )


@dataclass
class EnrollChallenge:
    version: int
    enrollment_id: bytes
    server_nonce: bytes
    timestamp: int
    server_key_id: int
    signature: bytes
    extensions: bytes = b""

    def fields_without_signature(self) -> bytes:
        return b"".join(
            [
                pack_u16(self.version),
                self.enrollment_id,
                self.server_nonce,
                pack_u64(self.timestamp),
                pack_u16(self.server_key_id),
                blob(self.extensions),
            ]
        )

    def to_bytes(self) -> bytes:
        prefix = self.fields_without_signature()
        cut = len(prefix) - len(blob(self.extensions))
        return prefix[:cut] + self.signature + prefix[cut:]

    @classmethod
    def from_bytes(cls, data: bytes) -> "EnrollChallenge":
        offset = 0
        version = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        enrollment_id = data[offset:offset + 16]
        offset += 16
        server_nonce = data[offset:offset + 16]
        offset += 16
        timestamp = struct.unpack_from(">Q", data, offset)[0]
        offset += 8
        server_key_id = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        signature = data[offset:offset + 64]
        offset += 64
        ext_len = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        extensions = data[offset:offset + ext_len]
        offset += ext_len
        if offset != len(data):
            raise ProtocolError(ERROR_BAD_MESSAGE, "EnrollChallenge trailing bytes")
        return cls(
            version,
            enrollment_id,
            server_nonce,
            timestamp,
            server_key_id,
            signature,
            extensions,
        )


@dataclass
class EnrollProof:
    enrollment_id: bytes
    signature: bytes
    extensions: bytes = b""

    def to_bytes(self) -> bytes:
        return self.enrollment_id + self.signature + blob(self.extensions)

    @classmethod
    def from_bytes(cls, data: bytes) -> "EnrollProof":
        if len(data) < 82:
            raise ProtocolError(ERROR_BAD_MESSAGE, "short EnrollProof")
        enrollment_id = data[:16]
        signature = data[16:80]
        ext_len = struct.unpack_from(">H", data, 80)[0]
        extensions = data[82:82 + ext_len]
        if len(extensions) != ext_len or 82 + ext_len != len(data):
            raise ProtocolError(ERROR_BAD_MESSAGE, "bad EnrollProof length")
        return cls(enrollment_id, signature, extensions)


@dataclass
class EnrollResponse:
    version: int
    enrollment_id: bytes
    status: int
    app_instance_id: bytes
    user_ref: bytes
    key_suite: int
    app_public_hash: bytes
    server_key_id: int
    issued_at: int
    config: bytes
    signature: bytes
    extensions: bytes = b""

    def fields_without_signature(self) -> bytes:
        return b"".join(
            [
                pack_u16(self.version),
                self.enrollment_id,
                bytes([self.status]),
                self.app_instance_id,
                self.user_ref,
                pack_u16(self.key_suite),
                self.app_public_hash,
                pack_u16(self.server_key_id),
                pack_u64(self.issued_at),
                blob(self.config),
                blob(self.extensions),
            ]
        )

    def to_bytes(self) -> bytes:
        fields = self.fields_without_signature()
        cut = len(fields) - len(blob(self.extensions))
        return fields[:cut] + self.signature + fields[cut:]

    @classmethod
    def from_bytes(cls, data: bytes) -> "EnrollResponse":
        offset = 0
        version = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        enrollment_id = data[offset:offset + 16]
        offset += 16
        status = data[offset]
        offset += 1
        app_instance_id = data[offset:offset + 16]
        offset += 16
        user_ref = data[offset:offset + 16]
        offset += 16
        key_suite = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        app_public_hash = data[offset:offset + 32]
        offset += 32
        server_key_id = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        issued_at = struct.unpack_from(">Q", data, offset)[0]
        offset += 8
        config_len = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        config = data[offset:offset + config_len]
        offset += config_len
        signature = data[offset:offset + 64]
        offset += 64
        ext_len = struct.unpack_from(">H", data, offset)[0]
        offset += 2
        extensions = data[offset:offset + ext_len]
        offset += ext_len
        if offset != len(data):
            raise ProtocolError(ERROR_BAD_MESSAGE, "EnrollResponse trailing bytes")
        return cls(
            version,
            enrollment_id,
            status,
            app_instance_id,
            user_ref,
            key_suite,
            app_public_hash,
            server_key_id,
            issued_at,
            config,
            signature,
            extensions,
        )


@dataclass
class EnrollError:
    code: int
    message: str = ""

    def to_bytes(self) -> bytes:
        message = self.message.encode("utf-8")
        return pack_u16(self.code) + blob(message)

    @classmethod
    def from_bytes(cls, data: bytes) -> "EnrollError":
        if len(data) < 4:
            raise ProtocolError(ERROR_BAD_MESSAGE, "short error")
        code = struct.unpack_from(">H", data, 0)[0]
        length = struct.unpack_from(">H", data, 2)[0]
        message = data[4:4 + length].decode("utf-8", "replace")
        return cls(code, message)


@dataclass
class Reading:
    sensor_id: bytes
    reading_id: bytes
    timestamp: int
    value_type: int
    unit: int
    quality: int
    flags: int
    value: bytes

    def to_bytes(self) -> bytes:
        return b"".join(
            [
                self.sensor_id,
                self.reading_id,
                pack_u64(self.timestamp),
                bytes([self.value_type, self.unit, self.quality, self.flags]),
                self.value,
            ]
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> "Reading":
        if len(data) != 52:
            raise ProtocolError(ERROR_BAD_MESSAGE, "bad reading length")
        return cls(
            data[:16],
            data[16:32],
            struct.unpack_from(">Q", data, 32)[0],
            data[40],
            data[41],
            data[42],
            data[43],
            data[44:52],
        )


@dataclass
class SensorBatch:
    batch_id: bytes
    readings: list[Reading] = field(default_factory=list)

    def to_bytes(self) -> bytes:
        return b"".join(
            [
                self.batch_id,
                pack_u16(len(self.readings)),
                pack_u16(0),
                b"".join(reading.to_bytes() for reading in self.readings),
            ]
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> "SensorBatch":
        if len(data) < 20:
            raise ProtocolError(ERROR_BAD_MESSAGE, "short batch")
        batch_id = data[:16]
        count = struct.unpack_from(">H", data, 16)[0]
        reserved = struct.unpack_from(">H", data, 18)[0]
        if reserved != 0:
            raise ProtocolError(ERROR_BAD_MESSAGE, "non-zero reserved field")
        if count < 1 or count > 1000:
            raise ProtocolError(ERROR_BAD_MESSAGE, "bad reading count")
        expected = 20 + count * 52
        if len(data) != expected:
            raise ProtocolError(ERROR_BAD_MESSAGE, "bad batch length")
        readings = [
            Reading.from_bytes(data[20 + index * 52:20 + (index + 1) * 52])
            for index in range(count)
        ]
        return cls(batch_id, readings)


def encode_config(
    data_endpoint: str | None,
    max_frame_size: int,
    max_readings: int,
    idle_timeout: int,
    max_session_lifetime: int,
    max_reading_age: int,
) -> bytes:
    entries: list[tuple[int, bytes]] = []
    if data_endpoint:
        entries.append((0x0001, data_endpoint.encode("utf-8")))
    entries.extend(
        [
            (0x0002, pack_u32(max_frame_size)),
            (0x0003, pack_u16(max_readings)),
            (0x0004, pack_u32(idle_timeout)),
            (0x0005, pack_u32(max_session_lifetime)),
            (0x0006, pack_u32(max_reading_age)),
        ]
    )
    return b"".join(pack_u16(key) + blob(value) for key, value in entries)


def parse_data_endpoint(config: bytes) -> tuple[str, int] | None:
    """Extract the signed SAP/1 data endpoint from enrollment configuration."""
    offset = 0
    while offset + 4 <= len(config):
        key, length = struct.unpack_from(">HH", config, offset)
        offset += 4
        if offset + length > len(config):
            raise ProtocolError(ERROR_BAD_MESSAGE, "truncated config entry")
        value = config[offset:offset + length]
        offset += length
        if key & 0x8000:
            raise ProtocolError(ERROR_BAD_MESSAGE, "unsupported required config key")
        if key != 0x0001:
            continue
        try:
            endpoint = value.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ProtocolError(ERROR_BAD_MESSAGE, "bad data endpoint encoding") from error
        host, separator, port_text = endpoint.rpartition(":")
        if not separator or not host:
            raise ProtocolError(ERROR_BAD_MESSAGE, "bad data endpoint")
        try:
            port = int(port_text)
        except ValueError as error:
            raise ProtocolError(ERROR_BAD_MESSAGE, "bad data endpoint port") from error
        if not 1 <= port <= 65535:
            raise ProtocolError(ERROR_BAD_MESSAGE, "data endpoint port out of range")
        return host, port
    return None


@dataclass
class SessionKeys:
    session_id: bytes
    client_to_server: bytes
    server_to_client: bytes
    client_counter: int = 0
    server_counter: int = 0


def derive_keys(shared: bytes, client_nonce: bytes, server_nonce: bytes, transcript: bytes) -> SessionKeys:
    prk = hkdf_extract(client_nonce + server_nonce, shared)
    return SessionKeys(
        session_id=b"",
        client_to_server=hkdf_expand(prk, b"SAP/1 c2s" + transcript),
        server_to_client=hkdf_expand(prk, b"SAP/1 s2c" + transcript),
    )


def finished_keys(shared: bytes, client_nonce: bytes, server_nonce: bytes, transcript: bytes) -> tuple[bytes, bytes]:
    prk = hkdf_extract(client_nonce + server_nonce, shared)
    return (
        hkdf_expand(prk, b"SAP/1 fin_c" + transcript),
        hkdf_expand(prk, b"SAP/1 fin_s" + transcript),
    )


def finished_data(key: bytes, transcript: bytes, role: bytes) -> bytes:
    return hmac_sha256(key, role + transcript)


def encrypted_frame_parts(
    key: bytes,
    direction: bytes,
    counter: int,
    session_id: bytes,
    timestamp: int,
    plaintext: bytes,
    frame_type: int,
) -> Frame:
    probe = Frame(SAP_VERSION, frame_type, 0, plaintext)
    aad = probe.header + session_id + pack_u64(counter) + pack_u64(timestamp)
    combined = aead_encrypt(key, aead_nonce(direction, counter), aad, plaintext)
    return Frame(
        SAP_VERSION,
        frame_type,
        0,
        combined[:-16],
        combined[-16:],
        session_id,
        counter,
        timestamp,
    )


def decrypt_frame(frame: Frame, key: bytes, session_id: bytes, direction: bytes) -> bytes:
    if frame.tag is None or frame.type not in ENCRYPTED_TYPES:
        raise ProtocolError(ERROR_BAD_MESSAGE, "expected encrypted frame")
    if frame.session_id != session_id:
        raise ProtocolError(ERROR_BAD_MESSAGE, "session mismatch")
    return aead_decrypt(
        key,
        aead_nonce(direction, frame.counter),
        frame.aad,
        frame.payload + frame.tag,
    )
