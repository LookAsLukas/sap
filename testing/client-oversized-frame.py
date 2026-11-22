import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.protocol import FRAME_CLIENT_HELLO, FRAME_ERROR, EnrollError, Frame
from testing.cli import build_parser, make_client


async def main() -> None:
    args = build_parser(token_required=False).parse_args()
    client = make_client(args)
    await client.connect()
    try:
        await client.send_frame(Frame(1, FRAME_CLIENT_HELLO, 0, b"\x00" * 5000))
        try:
            response = await client.recv_frame()
        except asyncio.TimeoutError:
            print("expected failure: connection closed after oversized frame")
        else:
            if response.type == FRAME_ERROR:
                error = EnrollError.from_bytes(response.payload)
                print(f"expected failure code=0x{error.code:04x} message={error.message}")
            else:
                print("unexpected: oversized frame accepted")
    finally:
        await client.close()


if __name__ == "__main__":
    asyncio.run(main())
