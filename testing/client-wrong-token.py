import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.crypto_utils import format_token, parse_token
from src.protocol import ProtocolError
from testing.cli import build_parser, make_client


def corrupt_token(token: str) -> str:
    token_id, token_secret = parse_token(token)
    changed = bytearray(token_secret)
    changed[-1] ^= 0x01
    return format_token(token_id, bytes(changed))


async def main() -> None:
    args = build_parser().parse_args()
    client = make_client(args)
    bad_token = corrupt_token(args.token)
    await client.connect()
    try:
        await client.enroll(bad_token)
        print("unexpected: enrollment succeeded")
    except ProtocolError as error:
        print(f"expected failure code=0x{error.code:04x} message={error}")
    finally:
        await client.close()


if __name__ == "__main__":
    asyncio.run(main())
