import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.crypto_utils import ed25519_public_raw, new_ed25519
from src.protocol import ProtocolError
from testing.cli import build_parser, make_client


async def main() -> None:
    args = build_parser().parse_args()
    client = make_client(args)

    await client.connect()
    try:
        await client.enroll(args.token)
    finally:
        await client.close()

    client.app_private = new_ed25519()
    client.app_public = ed25519_public_raw(client.app_private)

    await client.connect()
    try:
        await client.handshake()
        print("unexpected: bad app signature accepted")
    except ProtocolError as error:
        print(f"expected failure code=0x{error.code:04x} message={error}")
    finally:
        await client.close()


if __name__ == "__main__":
    asyncio.run(main())
