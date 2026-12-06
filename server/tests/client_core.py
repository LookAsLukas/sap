import asyncio
import ssl
import struct
from dataclasses import dataclass, field

from crypto_utils import (
    ed25519_public_raw,
    load_ed25519_private,
    load_ed25519_public,
    new_ed25519,
    new_x25519,
    parse_token,
    secure_eq,
    sha256,
    sign_ed25519,
    verify_ed25519,
    x25519_public_raw,
    x25519_shared,
)
from protocol import (
    AUTH_ENROLLMENT_TOKEN,
    EH_CLIENT_PROOF_LABEL,
    EH_RESPONSE_LABEL,
    EH_SERVER_AUTH_LABEL,
    EH_SERVER_SIG_LABEL,
    EH_TRANSCRIPT_SEED,
    FRAME_ACK,
    FRAME_CLIENT_AUTH,
    FRAME_CLIENT_FINISHED,
    FRAME_CLIENT_HELLO,
    FRAME_ENROLL_CHALLENGE,
    FRAME_ENROLL_HELLO,
    FRAME_ENROLL_PROOF,
    FRAME_ENROLL_RESPONSE,
    FRAME_ERROR,
    FRAME_SERVER_FINISHED,
    FRAME_SERVER_HELLO,
    SAP_CLIENT_AUTH_LABEL,
    SAP_CLIENT_FINISHED_LABEL,
    SAP_SERVER_AUTH_LABEL,
    SAP_SERVER_FINISHED_LABEL,
    SAP_SERVER_SIG_LABEL,
    SAP_TRANSCRIPT_SEED,
    SUITE_X25519_ED25519,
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
    ServerHello,
    SessionKeys,
    decrypt_frame,
    derive_keys,
    encrypted_frame_parts,
    finished_data,
    finished_keys,
    hash_frame,
    parse_data_endpoint,
    read_frame,
)

CLIENT_TO_SERVER = b"\x00" * 4
SERVER_TO_CLIENT = b"\x01" * 4
SERVER_KEY_ID = 0x0001
READ_TIMEOUT = 10.0
CLIENT_NONCE = b"0123456789abcdef"
HELLO_NONCE = b"fedcba9876543210"


def now_ms() -> int:
    import time

    return int(time.time() * 1000)


@dataclass
class ProtocolClient:
    host: str
    port: int
    server_public: bytes
    data_host: str = ""
    data_port: int = 0
    app_private: object = field(default_factory=new_ed25519)
    app_public: bytes = b""
    app_instance_id: bytes = b""
    user_ref: bytes = b""
    app_version: tuple[int, int, int] = (1, 0, 0)
    reader: object | None = None
    writer: object | None = None
    session: SessionKeys | None = None
    last_data_frame: Frame | None = None

    def __post_init__(self) -> None:
        if not self.app_public:
            self.app_public = ed25519_public_raw(self.app_private)

    async def connect(self) -> None:
        """Connect to the TLS enrollment endpoint."""
        ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ssl_context.check_hostname = False
        ssl_context.verify_mode = ssl.CERT_NONE
        ssl_context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.reader, self.writer = await asyncio.open_connection(
            self.host,
            self.port,
            ssl=ssl_context,
        )

    async def connect_data(self) -> None:
        """Connect to the plaintext SAP/1 endpoint from the enrollment config."""
        if not self.data_host or not self.data_port:
            raise ProtocolError(1, "no data endpoint in enrollment config")
        self.reader, self.writer = await asyncio.open_connection(
            self.data_host,
            self.data_port,
        )

    async def close(self) -> None:
        if self.writer is not None:
            self.writer.close()
            try:
                await self.writer.wait_closed()
            except Exception:
                pass
        self.reader = None
        self.writer = None

    async def send_frame(self, frame: Frame) -> None:
        self.writer.write(frame.encode())
        await self.writer.drain()

    async def recv_frame(self) -> Frame:
        return await asyncio.wait_for(read_frame(self.reader), READ_TIMEOUT)

    async def enroll(self, token_text: str) -> bytes:
        token_id, token_secret = parse_token(token_text)
        auth_proof = token_id + token_secret
        hello = EnrollHello(
            1,
            AUTH_ENROLLMENT_TOKEN,
            SUITE_X25519_ED25519,
            self.app_public,
            self.app_version,
            now_ms(),
            CLIENT_NONCE,
            auth_proof,
        )
        hello_frame = Frame(1, FRAME_ENROLL_HELLO, 0, hello.to_bytes())
        await self.send_frame(hello_frame)

        challenge_frame = await self.recv_frame()
        if challenge_frame.type == FRAME_ERROR:
            error = EnrollError.from_bytes(challenge_frame.payload)
            raise ProtocolError(error.code, error.message)
        if challenge_frame.type != FRAME_ENROLL_CHALLENGE:
            raise ProtocolError(1, "expected EnrollChallenge")
        challenge = EnrollChallenge.from_bytes(challenge_frame.payload)
        if challenge.version != 1:
            raise ProtocolError(1, "bad EnrollChallenge version")
        eh1 = hash_frame(EH_TRANSCRIPT_SEED, FRAME_ENROLL_HELLO, hello_frame.payload)
        eh_ch = sha256(
            eh1
            + b"SAP-E/1 EnrollChallenge"
            + challenge.fields_without_signature()
        )
        verify_ed25519(
            load_ed25519_public(self.server_public),
            challenge.signature,
            EH_SERVER_AUTH_LABEL + eh_ch,
        )
        eh2 = sha256(eh_ch + EH_SERVER_SIG_LABEL + challenge.signature)
        proof = EnrollProof(
            challenge.enrollment_id,
            sign_ed25519(self.app_private, EH_CLIENT_PROOF_LABEL + eh2),
        )
        proof_frame = Frame(1, FRAME_ENROLL_PROOF, 0, proof.to_bytes())
        await self.send_frame(proof_frame)
        eh3 = hash_frame(eh2, FRAME_ENROLL_PROOF, proof_frame.payload)

        response_frame = await self.recv_frame()
        if response_frame.type == FRAME_ERROR:
            error = EnrollError.from_bytes(response_frame.payload)
            raise ProtocolError(error.code, error.message)
        if response_frame.type != FRAME_ENROLL_RESPONSE:
            raise ProtocolError(1, "expected EnrollResponse")
        response = EnrollResponse.from_bytes(response_frame.payload)
        verify_ed25519(
            load_ed25519_public(self.server_public),
            response.signature,
            EH_RESPONSE_LABEL + eh3 + response.fields_without_signature(),
        )
        if response.status != 0:
            raise ProtocolError(1, "enrollment failed")
        if response.app_public_hash != sha256(self.app_public):
            raise ProtocolError(1, "app key mismatch")
        if response.server_key_id != SERVER_KEY_ID:
            raise ProtocolError(1, "server key id mismatch")
        endpoint = parse_data_endpoint(response.config)
        if endpoint is None:
            raise ProtocolError(1, "enrollment config has no data_endpoint")
        self.data_host, self.data_port = endpoint
        self.app_instance_id = response.app_instance_id
        self.user_ref = response.user_ref
        return response.app_instance_id

    async def handshake(
        self,
        version: int = 1,
        timestamp: int | None = None,
        corrupt_finished: bool = False,
    ) -> SessionKeys:
        ephemeral = new_x25519()
        client_nonce = HELLO_NONCE
        hello = ClientHello(
            version,
            self.app_instance_id,
            self.app_version,
            now_ms() if timestamp is None else timestamp,
            client_nonce,
            x25519_public_raw(ephemeral),
            (SUITE_X25519_ED25519,),
        )
        hello_frame = Frame(1, FRAME_CLIENT_HELLO, 0, hello.to_bytes())
        await self.send_frame(hello_frame)

        server_frame = await self.recv_frame()
        if server_frame.type == FRAME_ERROR:
            error = EnrollError.from_bytes(server_frame.payload)
            raise ProtocolError(error.code, error.message)
        if server_frame.type != FRAME_SERVER_HELLO:
            raise ProtocolError(1, "expected ServerHello")
        server_hello = ServerHello.from_bytes(server_frame.payload)
        if server_hello.version != 1 or server_hello.suite != SUITE_X25519_ED25519:
            raise ProtocolError(1, "bad ServerHello parameters")
        verify_ed25519(
            load_ed25519_public(self.server_public),
            server_hello.signature,
            SAP_SERVER_AUTH_LABEL
            + sha256(
                hash_frame(SAP_TRANSCRIPT_SEED, FRAME_CLIENT_HELLO, hello_frame.payload)
                + b"SAP/1 ServerHello"
                + server_hello.fields_without_signature()
            ),
        )
        th1 = hash_frame(SAP_TRANSCRIPT_SEED, FRAME_CLIENT_HELLO, hello_frame.payload)
        th_sh = sha256(th1 + b"SAP/1 ServerHello" + server_hello.fields_without_signature())
        th2 = sha256(th_sh + SAP_SERVER_SIG_LABEL + server_hello.signature)

        client_auth = ClientAuth(
            self.app_instance_id,
            sign_ed25519(self.app_private, SAP_CLIENT_AUTH_LABEL + th2),
        )
        auth_frame = Frame(1, FRAME_CLIENT_AUTH, 0, client_auth.to_bytes())
        await self.send_frame(auth_frame)
        th3 = hash_frame(th2, FRAME_CLIENT_AUTH, auth_frame.payload)

        shared = x25519_shared(ephemeral, server_hello.ephemeral_public)
        keys = derive_keys(shared, client_nonce, server_hello.nonce, th3)
        keys.session_id = server_hello.session_id
        client_finished_key, server_finished_key = finished_keys(
            shared,
            client_nonce,
            server_hello.nonce,
            th3,
        )

        finished_frame = await self.recv_frame()
        if finished_frame.type == FRAME_ERROR:
            error = EnrollError.from_bytes(finished_frame.payload)
            raise ProtocolError(error.code, error.message)
        if finished_frame.type != FRAME_SERVER_FINISHED:
            raise ProtocolError(1, "expected ServerFinished")
        server_finished = Finished.from_bytes(finished_frame.payload)
        expected = finished_data(
            server_finished_key,
            th3,
            b"SAP/1 server finished",
        )
        if not secure_eq(server_finished.verify_data, expected):
            raise ProtocolError(1, "bad ServerFinished")

        verify_data = finished_data(
            client_finished_key,
            th3,
            b"SAP/1 client finished",
        )
        if corrupt_finished:
            verify_data = bytes([verify_data[0] ^ 0xFF]) + verify_data[1:]
        await self.send_frame(
            Frame(1, FRAME_CLIENT_FINISHED, 0, Finished(verify_data).to_bytes())
        )
        self.session = keys
        return keys

    async def send_batch(self, batch, timestamp: int | None = None) -> int:
        if self.session is None:
            raise ProtocolError(1, "no session")
        counter = self.session.client_counter
        plaintext = batch.to_bytes()
        frame = encrypted_frame_parts(
            self.session.client_to_server,
            CLIENT_TO_SERVER,
            counter,
            self.session.session_id,
            now_ms() if timestamp is None else timestamp,
            plaintext,
            0x10,
        )
        self.last_data_frame = frame
        await self.send_frame(frame)
        ack_frame = await self.recv_frame()
        if ack_frame.type == FRAME_ERROR:
            error = EnrollError.from_bytes(ack_frame.payload)
            raise ProtocolError(error.code, error.message)
        if ack_frame.type != FRAME_ACK:
            raise ProtocolError(1, "expected Ack")
        plaintext = decrypt_frame(
            ack_frame,
            self.session.server_to_client,
            self.session.session_id,
            SERVER_TO_CLIENT,
        )
        ack_counter = struct.unpack(">Q", plaintext)[0]
        self.session.client_counter += 1
        return ack_counter

    async def send_raw_frame(self, frame: Frame) -> None:
        await self.send_frame(frame)
