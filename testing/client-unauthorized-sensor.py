import asyncio
import secrets
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.protocol import FRAME_ERROR, Reading, SensorBatch, VALUE_F64, EnrollError, ProtocolError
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
        await client.handshake()
        batch = SensorBatch(
            secrets.token_bytes(16),
            [
                Reading(
                    b"\xff" * 16,
                    secrets.token_bytes(16),
                    now_ms(),
                    VALUE_F64,
                    1,
                    1,
                    0,
                    struct.pack(">d", 42.0),
                )
            ],
        )
        await client.send_batch(batch)
        print("unexpected: unauthorized sensor accepted")
    except ProtocolError as error:
        print(f"expected failure code=0x{error.code:04x} message={error}")
    finally:
        await client.close()


if __name__ == "__main__":
    asyncio.run(main())
