import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from client_core import ProtocolClient


def parse_server(value: str) -> tuple[str, int]:
    host, port = value.rsplit(":", 1)
    return host, int(port)


def build_parser(token_required: bool = True) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", required=True, help="HOST:PORT")
    parser.add_argument("--server-pubkey", required=True, help="hex Ed25519 public key")
    parser.add_argument("--sensor", default="00" * 16, help="32-hex sensor id")
    if token_required:
        parser.add_argument("--token", required=True)
    return parser


def make_client(args: argparse.Namespace) -> ProtocolClient:
    host, port = parse_server(args.server)
    return ProtocolClient(
        host,
        port,
        bytes.fromhex(args.server_pubkey),
    )
