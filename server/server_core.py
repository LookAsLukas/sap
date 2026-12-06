import asyncio
import logging
import math
import secrets
import ssl
import struct
import time
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature

from .crypto_utils import (
    load_ed25519_public,
    make_tls_material,
    new_x25519,
    secure_eq,
    sha256,
    sign_ed25519,
    verify_ed25519,
    x25519_public_raw,
    x25519_shared,
)
from .protocol import (
    AUTH_ENROLLMENT_TOKEN,
    DATA_MAX,
    EH_CLIENT_PROOF_LABEL,
    EH_RESPONSE_LABEL,
    EH_SERVER_AUTH_LABEL,
    EH_SERVER_SIG_LABEL,
    EH_TRANSCRIPT_SEED,
    ENCRYPTED_TYPES,
    ERROR_AUTH_FAILED,
    ERROR_BAD_MESSAGE,
    ERROR_CONFLICT,
    ERROR_INTERNAL,
    ERROR_POLICY,
    ERROR_PROOF_INVALID,
    ERROR_PROTOCOL_VERSION,
    ERROR_REPLAY,
    ERROR_TOKEN_EXPIRED,
    ERROR_UNAUTHORIZED_SENSOR,
    FRAME_ACK,
    FRAME_CLIENT_AUTH,
    FRAME_CLIENT_FINISHED,
    FRAME_CLIENT_HELLO,
    FRAME_CLOSE,
    FRAME_DATA,
    FRAME_ENROLL_CHALLENGE,
    FRAME_ENROLL_HELLO,
    FRAME_ENROLL_PROOF,
    FRAME_ENROLL_RESPONSE,
    FRAME_ERROR,
    FRAME_SERVER_FINISHED,
    FRAME_SERVER_HELLO,
    HANDSHAKE_MAX,
    SAP_CLIENT_AUTH_LABEL,
    SAP_CLIENT_FINISHED_LABEL,
    SAP_SERVER_AUTH_LABEL,
    SAP_SERVER_FINISHED_LABEL,
    SAP_SERVER_SIG_LABEL,
    SAP_TRANSCRIPT_SEED,
    SUITE_X25519_ED25519,
    VALUE_BOOL,
    VALUE_F64,
    VALUE_I64,
    ClientAuth,
    ClientHello,
    EnrollChallenge,
    EnrollError,
    EnrollHello,
    EnrollProof,
    EnrollResponse,
    Finished,
    Frame,
    ProtocolError,
    SensorBatch,
    ServerHello,
    SessionKeys,
    decrypt_frame,
    derive_keys,
    encrypted_frame_parts,
    encode_config,
    finished_data,
    finished_keys,
    hash_frame,
    read_frame,
)
from .server_state import AppRecord, SessionState, StoredReading, TokenRecord

logger = logging.getLogger(__name__)

CLIENT_TO_SERVER = b"\x00" * 4
SERVER_TO_CLIENT = b"\x01" * 4
REPLAY_WINDOW = 1024
SERVER_KEY_ID = 0x0001
READ_TIMEOUT = 10.0


@dataclass
class SensorServer:
    host: str
    port: int
    data_host: str
    data_port: int
    token_records: dict[bytes, TokenRecord]
    server_private_key: object
    server_public_raw: bytes
    sensor_allowlist: set[bytes] = field(default_factory=set)
    data_advertise: tuple[str, int] | None = None
    apps: dict[bytes, AppRecord] = field(default_factory=dict)
    sessions: dict[bytes, SessionState] = field(default_factory=dict)
    readings: list[StoredReading] = field(default_factory=list)

    async def start(self) -> None:
        cert_path, key_path = make_tls_material()
        ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_context.minimum_version = ssl.TLSVersion.TLSv1_3
        ssl_context.load_cert_chain(cert_path, key_path)
        enrollment_server = await asyncio.start_server(
            self.handle_enrollment_client,
            self.host,
            self.port,
            ssl=ssl_context,
        )
        data_server = await asyncio.start_server(
            self.handle_data_client,
            self.data_host,
            self.data_port,
        )
        logger.info(
            "enrollment listening host=%s port=%s tls=1.3",
            self.host,
            self.port,
        )
        logger.info(
            "data listening host=%s port=%s tls=none",
            self.data_host,
            self.data_port,
        )
        async with enrollment_server, data_server:
            await asyncio.gather(
                enrollment_server.serve_forever(),
                data_server.serve_forever(),
            )

    async def handle_enrollment_client(self, reader, writer) -> None:
        await self.handle_client(reader, writer, enrollment=True)

    async def handle_data_client(self, reader, writer) -> None:
        await self.handle_client(reader, writer, enrollment=False)

    async def recv(self, reader) -> Frame:
        return await asyncio.wait_for(read_frame(reader), READ_TIMEOUT)

    async def send(self, writer, frame: Frame) -> None:
        writer.write(frame.encode())
        await writer.drain()

    async def send_error(self, writer, code: int, message: str) -> None:
        error = EnrollError(code, message)
        await self.send(writer, Frame(1, FRAME_ERROR, 0, error.to_bytes()))

    @staticmethod
    def now_ms() -> int:
        return int(time.time() * 1000)

    @staticmethod
    def check_timestamp(timestamp: int, skew_ms: int = 300000) -> None:
        if abs(SensorServer.now_ms() - timestamp) > skew_ms:
            raise ProtocolError(ERROR_POLICY, "timestamp outside allowed skew")

    @staticmethod
    def verify_signature(public_key, signature: bytes, signed_data: bytes, message: str) -> None:
        try:
            verify_ed25519(public_key, signature, signed_data)
        except InvalidSignature as error:
            raise ProtocolError(ERROR_PROOF_INVALID, message) from error

    async def handle_client(self, reader, writer, *, enrollment: bool) -> None:
        peer = writer.get_extra_info("peername")
        logger.info("connection peer=%s enrollment=%s", peer, enrollment)
        try:
            frame = await self.recv(reader)
            if frame.version != 1:
                raise ProtocolError(ERROR_PROTOCOL_VERSION, "unsupported version")
            if enrollment:
                if frame.type != FRAME_ENROLL_HELLO:
                    raise ProtocolError(
                        ERROR_BAD_MESSAGE,
                        "expected EnrollHello on enrollment endpoint",
                    )
                await self.handle_enrollment(frame, reader, writer)
            else:
                if frame.type != FRAME_CLIENT_HELLO:
                    raise ProtocolError(
                        ERROR_BAD_MESSAGE,
                        "expected ClientHello on data endpoint",
                    )
                await self.handle_sap(frame, reader, writer)
        except asyncio.IncompleteReadError:
            logger.info("connection closed peer=%s", peer)
        except asyncio.TimeoutError:
            logger.warning("timeout peer=%s", peer)
            await self.send_error(writer, ERROR_INTERNAL, "timeout")
        except ProtocolError as error:
            logger.warning("protocol error peer=%s code=0x%04x message=%s", peer, error.code, error)
            await self.send_error(writer, error.code, str(error))
        except Exception:
            logger.exception("internal error peer=%s", peer)
            await self.send_error(writer, ERROR_INTERNAL, "internal error")
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    def token_user(self, auth_proof: bytes) -> bytes:
        if len(auth_proof) != 48:
            raise ProtocolError(ERROR_AUTH_FAILED, "bad token")
        token_id = auth_proof[:16]
        token_secret = auth_proof[16:]
        record = self.token_records.get(token_id)
        if record is None:
            raise ProtocolError(ERROR_AUTH_FAILED, "bad token")
        if record.expires_at < self.now_ms():
            raise ProtocolError(ERROR_TOKEN_EXPIRED, "token expired")
        if not secure_eq(record.token_hash, sha256(token_secret)):
            raise ProtocolError(ERROR_AUTH_FAILED, "bad token")
        return record.user_ref

    def config_bytes(self) -> bytes:
        advertise_host, advertise_port = self.data_advertise or (
            self.data_host,
            self.data_port,
        )
        return encode_config(
            f"{advertise_host}:{advertise_port}",
            DATA_MAX,
            1000,
            120,
            86400,
            604800,
        )

    async def handle_enrollment(self, frame: Frame, reader, writer) -> None:
        hello = EnrollHello.from_bytes(frame.payload)
        if hello.version != 1:
            raise ProtocolError(ERROR_PROTOCOL_VERSION, "unsupported version")
        if hello.auth_method != AUTH_ENROLLMENT_TOKEN:
            raise ProtocolError(ERROR_AUTH_FAILED, "unsupported auth method")
        if hello.key_suite != SUITE_X25519_ED25519 or len(hello.app_public) != 32:
            raise ProtocolError(ERROR_POLICY, "unsupported key suite")
        user_ref = self.token_user(hello.auth_proof)
        self.check_timestamp(hello.timestamp)
        logger.info(
            "enroll hello peer=%s app_version=%s user_ref=%s",
            writer.get_extra_info("peername"),
            hello.app_version,
            user_ref.hex(),
        )

        enrollment_id = secrets.token_bytes(16)
        server_nonce = secrets.token_bytes(16)
        challenge = EnrollChallenge(
            1,
            enrollment_id,
            server_nonce,
            self.now_ms(),
            SERVER_KEY_ID,
            b"",
        )
        eh1 = hash_frame(EH_TRANSCRIPT_SEED, FRAME_ENROLL_HELLO, frame.payload)
        challenge_fields = challenge.fields_without_signature()
        eh_ch = sha256(eh1 + b"SAP-E/1 EnrollChallenge" + challenge_fields)
        challenge.signature = sign_ed25519(
            self.server_private_key,
            EH_SERVER_AUTH_LABEL + eh_ch,
        )
        await self.send(writer, Frame(1, FRAME_ENROLL_CHALLENGE, 0, challenge.to_bytes()))
        logger.info("enroll challenge sent enrollment_id=%s", enrollment_id.hex())

        proof_frame = await self.recv(reader)
        if proof_frame.type != FRAME_ENROLL_PROOF:
            raise ProtocolError(ERROR_BAD_MESSAGE, "expected EnrollProof")
        proof = EnrollProof.from_bytes(proof_frame.payload)
        if proof.enrollment_id != enrollment_id:
            raise ProtocolError(ERROR_BAD_MESSAGE, "enrollment id mismatch")
        eh2 = sha256(eh_ch + EH_SERVER_SIG_LABEL + challenge.signature)
        self.verify_signature(
            load_ed25519_public(hello.app_public),
            proof.signature,
            EH_CLIENT_PROOF_LABEL + eh2,
            "bad app proof",
        )
        eh3 = hash_frame(eh2, FRAME_ENROLL_PROOF, proof_frame.payload)
        logger.info("app proof verified enrollment_id=%s", enrollment_id.hex())

        app_instance_id = secrets.token_bytes(16)
        app_record = AppRecord(
            app_instance_id,
            hello.app_public,
            user_ref,
            hello.app_version,
            self.now_ms(),
        )
        response = EnrollResponse(
            1,
            enrollment_id,
            0,
            app_instance_id,
            user_ref,
            hello.key_suite,
            sha256(hello.app_public),
            SERVER_KEY_ID,
            self.now_ms(),
            self.config_bytes(),
            b"",
        )
        response_fields = response.fields_without_signature()
        response.signature = sign_ed25519(
            self.server_private_key,
            EH_RESPONSE_LABEL + eh3 + response_fields,
        )
        self.apps[app_instance_id] = app_record
        token_id = hello.auth_proof[:16]
        self.token_records.pop(token_id, None)
        await self.send(writer, Frame(1, FRAME_ENROLL_RESPONSE, 0, response.to_bytes()))
        logger.info("enrolled app_instance_id=%s", app_instance_id.hex())

    async def handle_sap(self, frame: Frame, reader, writer) -> None:
        hello = ClientHello.from_bytes(frame.payload)
        if hello.version != 1 or SUITE_X25519_ED25519 not in hello.suites:
            raise ProtocolError(ERROR_PROTOCOL_VERSION, "unsupported hello")
        app = self.apps.get(hello.app_instance_id)
        if app is None or not app.active:
            raise ProtocolError(ERROR_AUTH_FAILED, "unknown app")
        self.check_timestamp(hello.timestamp)
        logger.info(
            "handshake hello app_instance_id=%s app_version=%s",
            hello.app_instance_id.hex(),
            hello.app_version,
        )

        ephemeral = new_x25519()
        session_id = secrets.token_bytes(16)
        server_nonce = secrets.token_bytes(16)
        server_hello = ServerHello(
            1,
            session_id,
            SUITE_X25519_ED25519,
            self.now_ms(),
            server_nonce,
            x25519_public_raw(ephemeral),
            SERVER_KEY_ID,
            b"",
        )
        th1 = hash_frame(SAP_TRANSCRIPT_SEED, FRAME_CLIENT_HELLO, frame.payload)
        hello_fields = server_hello.fields_without_signature()
        th_sh = sha256(th1 + b"SAP/1 ServerHello" + hello_fields)
        server_hello.signature = sign_ed25519(
            self.server_private_key,
            SAP_SERVER_AUTH_LABEL + th_sh,
        )
        await self.send(writer, Frame(1, FRAME_SERVER_HELLO, 0, server_hello.to_bytes()))
        logger.info("server hello sent session_id=%s", session_id.hex())
        th2 = sha256(th_sh + SAP_SERVER_SIG_LABEL + server_hello.signature)

        auth_frame = await self.recv(reader)
        if auth_frame.type != FRAME_CLIENT_AUTH:
            raise ProtocolError(ERROR_BAD_MESSAGE, "expected ClientAuth")
        client_auth = ClientAuth.from_bytes(auth_frame.payload)
        if client_auth.app_instance_id != hello.app_instance_id:
            raise ProtocolError(ERROR_BAD_MESSAGE, "app id mismatch")
        self.verify_signature(
            load_ed25519_public(app.public_key),
            client_auth.signature,
            SAP_CLIENT_AUTH_LABEL + th2,
            "bad client auth signature",
        )
        th3 = hash_frame(th2, FRAME_CLIENT_AUTH, auth_frame.payload)
        logger.info("client auth verified session_id=%s", session_id.hex())

        shared = x25519_shared(ephemeral, hello.ephemeral_public)
        keys = derive_keys(shared, hello.nonce, server_nonce, th3)
        keys.session_id = session_id
        client_finished_key, server_finished_key = finished_keys(
            shared,
            hello.nonce,
            server_nonce,
            th3,
        )
        server_finished = Finished(
            finished_data(server_finished_key, th3, b"SAP/1 server finished")
        )
        await self.send(
            writer,
            Frame(1, FRAME_SERVER_FINISHED, 0, server_finished.to_bytes()),
        )

        finished_frame = await self.recv(reader)
        if finished_frame.type != FRAME_CLIENT_FINISHED:
            raise ProtocolError(ERROR_BAD_MESSAGE, "expected ClientFinished")
        client_finished = Finished.from_bytes(finished_frame.payload)
        expected = finished_data(
            client_finished_key,
            th3,
            b"SAP/1 client finished",
        )
        if not secure_eq(client_finished.verify_data, expected):
            raise ProtocolError(ERROR_PROOF_INVALID, "bad Finished")

        session = SessionState(
            session_id,
            app.app_instance_id,
            keys.client_to_server,
            keys.server_to_client,
        )
        self.sessions[session_id] = session
        logger.info("handshake complete session_id=%s", session_id.hex())
        await self.data_loop(session, reader, writer)
        logger.info(
            "session closed session_id=%s frames=%s readings=%s",
            session_id.hex(),
            session.frames_received,
            session.readings_received,
        )

    def accept_counter(self, session: SessionState, counter: int) -> None:
        last = session.last_client_counter
        if counter <= last:
            if counter in session.client_seen:
                raise ProtocolError(ERROR_REPLAY, "duplicate counter")
            if last - counter >= REPLAY_WINDOW:
                raise ProtocolError(ERROR_REPLAY, "stale counter")
        elif last >= 0:
            session.client_seen.add(last)
        session.last_client_counter = max(last, counter)
        session.client_seen.add(counter)
        lower_bound = session.last_client_counter - REPLAY_WINDOW
        session.client_seen = {value for value in session.client_seen if value > lower_bound}

    def authorize_sensor(self, app_instance_id: bytes, sensor_id: bytes) -> None:
        if self.sensor_allowlist and sensor_id not in self.sensor_allowlist:
            raise ProtocolError(ERROR_UNAUTHORIZED_SENSOR, "unauthorized sensor")

    def validate_reading(self, reading) -> None:
        if reading.value_type not in {VALUE_F64, VALUE_I64, VALUE_BOOL}:
            raise ProtocolError(ERROR_BAD_MESSAGE, "unknown value type")
        if len(reading.value) != 8:
            raise ProtocolError(ERROR_BAD_MESSAGE, "bad value length")
        if reading.value_type == VALUE_F64:
            value = struct.unpack(">d", reading.value)[0]
            if not math.isfinite(value):
                raise ProtocolError(ERROR_BAD_MESSAGE, "non-finite value")
        if reading.value_type == VALUE_BOOL and reading.value not in {
            (0).to_bytes(8, "big"),
            (1).to_bytes(8, "big"),
        }:
            raise ProtocolError(ERROR_BAD_MESSAGE, "bad boolean value")
        if reading.quality > 3:
            raise ProtocolError(ERROR_BAD_MESSAGE, "bad quality")
        if reading.flags & ~0x03:
            raise ProtocolError(ERROR_BAD_MESSAGE, "bad flags")

    async def data_loop(self, session: SessionState, reader, writer) -> None:
        while True:
            frame = await self.recv(reader)
            if frame.type not in ENCRYPTED_TYPES:
                raise ProtocolError(ERROR_BAD_MESSAGE, "unexpected frame")
            plaintext = decrypt_frame(
                frame,
                session.client_to_server,
                session.session_id,
                CLIENT_TO_SERVER,
            )
            if frame.type == FRAME_CLOSE:
                logger.info("close frame session_id=%s", session.session_id.hex())
                break
            if frame.type != FRAME_DATA:
                raise ProtocolError(ERROR_BAD_MESSAGE, "unexpected encrypted frame")
            self.accept_counter(session, frame.counter)
            batch = SensorBatch.from_bytes(plaintext)
            session.frames_received += 1
            session.readings_received += len(batch.readings)
            logger.info(
                "data frame session_id=%s counter=%s readings=%s batch_id=%s",
                session.session_id.hex(),
                frame.counter,
                len(batch.readings),
                batch.batch_id.hex(),
            )
            seen: set[bytes] = set()
            for reading in batch.readings:
                if reading.reading_id in seen:
                    raise ProtocolError(ERROR_REPLAY, "duplicate reading id")
                seen.add(reading.reading_id)
                self.authorize_sensor(session.app_instance_id, reading.sensor_id)
                self.validate_reading(reading)
            for reading in batch.readings:
                self.readings.append(
                    StoredReading(
                        session.app_instance_id,
                        reading.sensor_id,
                        reading.reading_id,
                        reading.timestamp,
                        reading.value_type,
                        reading.unit,
                        reading.quality,
                        reading.value,
                        self.now_ms(),
                    )
                )
            ack_plaintext = struct.pack(">Q", frame.counter)
            ack = encrypted_frame_parts(
                session.server_to_client,
                SERVER_TO_CLIENT,
                session.next_server_counter,
                session.session_id,
                self.now_ms(),
                ack_plaintext,
                FRAME_ACK,
            )
            session.next_server_counter += 1
            await self.send(writer, ack)
            logger.info("ack sent session_id=%s ack_counter=%s", session.session_id.hex(), frame.counter)
