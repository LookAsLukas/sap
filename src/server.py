import argparse
import asyncio
import logging
import time
from pathlib import Path

from .crypto_utils import (
    ed25519_private_raw,
    ed25519_public_raw,
    load_ed25519_private,
    new_ed25519,
    parse_token,
    sha256,
)
from .server_core import SensorServer
from .server_state import TokenRecord


def parse_listen(value: str) -> tuple[str, int]:
    host, port = value.rsplit(":", 1)
    return host, int(port)


def load_server_key(path: str | None):
    if path:
        key_path = Path(path)
        if key_path.exists():
            return load_ed25519_private(key_path.read_bytes()), False
        key = new_ed25519()
        key_path.write_bytes(ed25519_private_raw(key))
        return key, True
    return new_ed25519(), True


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="server.py")
    parser.add_argument("--listen", required=True, help="HOST:PORT")
    parser.add_argument(
        "--token",
        action="append",
        default=[],
        required=True,
        help="one-time enrollment token, can be repeated",
    )
    parser.add_argument("--server-key", help="optional Ed25519 raw private key file")
    parser.add_argument(
        "--sensor",
        action="append",
        default=[],
        help="authorized 32-hex sensor id, can be repeated",
    )
    parser.add_argument(
        "--insecure-no-tls",
        action="store_true",
        help="disable TLS for local debugging",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
    )
    return parser


async def run(args: argparse.Namespace) -> None:
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    host, port = parse_listen(args.listen)
    server_key, generated = load_server_key(args.server_key)
    server_public = ed25519_public_raw(server_key)
    token_records: dict[bytes, TokenRecord] = {}
    now = int(time.time() * 1000)
    for token_text in args.token:
        token_id, token_secret = parse_token(token_text)
        token_records[token_id] = TokenRecord(
            sha256(token_secret),
            now + 900000,
            token_id,
        )
    sensors = {bytes.fromhex(value) for value in args.sensor}
    server = SensorServer(
        host,
        port,
        token_records,
        server_key,
        server_public,
        sensors,
        args.insecure_no_tls,
    )
    print(f"server_public_key={server_public.hex()}")
    print(f"generated_server_key={generated}")
    print(f"tokens_loaded={len(token_records)}")
    print(f"tls={'disabled' if args.insecure_no_tls else 'enabled'}")
    await server.start()


def main() -> None:
    args = build_parser().parse_args()
    asyncio.run(run(args))


if __name__ == "__main__":
    main()
