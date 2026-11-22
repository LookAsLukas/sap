import asyncio
import secrets
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.protocol import Reading, SensorBatch, VALUE_F64
from testing.cli import build_parser, make_client
from testing.client_core import now_ms


async def main() -> None:
    args = build_parser().parse_args()
    client = make_client(args)

    await client.connect()
    try:
        app_id = await client.enroll(args.token)
        print(f"enrolled app_instance_id={app_id.hex()}")
    finally:
        await client.close()

    await client.connect()
    try:
        await client.handshake()
        print("handshake ok")
        batch = SensorBatch(
            secrets.token_bytes(16),
            [
                Reading(
                    bytes.fromhex(args.sensor),
                    secrets.token_bytes(16),
                    now_ms(),
                    VALUE_F64,
                    1,
                    1,
                    0,
                    struct.pack(">d", 21.5),
                )
            ],
        )
        ack = await client.send_batch(batch)
        print(f"ack={ack}")
    finally:
        await client.close()


if __name__ == "__main__":
    asyncio.run(main())
