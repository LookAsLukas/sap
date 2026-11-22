import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.protocol import FRAME_ERROR, EnrollError, ProtocolError
from testing.cli import build_parser, make_client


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
        await client.handshake(corrupt_finished=True)
        try:
            response = await client.recv_frame()
        except asyncio.TimeoutError:
            print("expected failure: connection closed after bad Finished")
        else:
            if response.type == FRAME_ERROR:
                error = EnrollError.from_bytes(response.payload)
                print(f"expected failure code=0x{error.code:04x} message={error.message}")
            else:
                print("unexpected: bad Finished accepted")
    except ProtocolError as error:
        print(f"expected failure code=0x{error.code:04x} message={error}")
    finally:
        await client.close()


if __name__ == "__main__":
    asyncio.run(main())
