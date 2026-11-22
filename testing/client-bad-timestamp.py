import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.protocol import ProtocolError
from testing.cli import build_parser, make_client
from testing.client_core import now_ms


async def main() -> None:
    args = build_parser().parse_args()
    client = make_client(args)

    await client.connect()
    try:
        await client.enroll(args.token)
    finally:
        await client.close()

    await client.connect()
    try:
        await client.handshake(timestamp=now_ms() + 10_000_000)
        print("unexpected: bad timestamp accepted")
    except ProtocolError as error:
        print(f"expected failure code=0x{error.code:04x} message={error}")
    finally:
        await client.close()


if __name__ == "__main__":
    asyncio.run(main())
