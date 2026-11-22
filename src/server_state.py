from dataclasses import dataclass, field


@dataclass
class TokenRecord:
    token_hash: bytes
    expires_at: int
    user_ref: bytes


@dataclass
class AppRecord:
    app_instance_id: bytes
    public_key: bytes
    user_ref: bytes
    app_version: tuple[int, int, int]
    created_at: int
    active: bool = True


@dataclass
class StoredReading:
    app_instance_id: bytes
    sensor_id: bytes
    reading_id: bytes
    timestamp: int
    value_type: int
    unit: int
    quality: int
    value: bytes
    received_at: int


@dataclass
class SessionState:
    session_id: bytes
    app_instance_id: bytes
    client_to_server: bytes
    server_to_client: bytes
    last_client_counter: int = -1
    client_seen: set[int] = field(default_factory=set)
    next_server_counter: int = 0
    frames_received: int = 0
    readings_received: int = 0
