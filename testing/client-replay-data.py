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
                    bytes.fromhex(args.sensor),
                    secrets.token_bytes(16),
                    now_ms(),
                    VALUE_F64,
                    1,
                    1,
                    0,
                    struct.pack(">d", 1.0),
                )
            ],
        )
        ack = await client.send_batch(batch)
        print(f"first ack={ack}")

        await client.send_raw_frame(client.last_data_frame)
        try:
            response = await client.recv_frame()
        except asyncio.TimeoutError:
            print("expected failure: connection closed after replay")
        else:
            if response.type == FRAME_ERROR:
                error = EnrollError.from_bytes(response.payload)
                print(f"expected failure code=0x{error.code:04x} message={error.message}")
            else:
                print("unexpected: replay was acknowledged")
    except ProtocolError as error:
        print(f"expected failure code=0x{error.code:04x} message={error}")
    finally:
        await client.close()


if __name__ == "__main__":
    asyncio.run(main())
