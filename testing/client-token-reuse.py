import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.protocol import ProtocolError
from testing.cli import build_parser, make_client


async def main() -> None:
    args = build_parser().parse_args()

    first = make_client(args)
    await first.connect()
    try:
        app_id = await first.enroll(args.token)
        print(f"first enrollment ok app_instance_id={app_id.hex()}")
    finally:
        await first.close()

    second = make_client(args)
    await second.connect()
    try:
        await second.enroll(args.token)
        print("unexpected: token reuse succeeded")
    except ProtocolError as error:
        print(f"expected failure code=0x{error.code:04x} message={error}")
    finally:
        await second.close()


if __name__ == "__main__":
    asyncio.run(main())
