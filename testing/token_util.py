import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.crypto_utils import new_token, parse_token


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="token_util.py")
    parser.add_argument("--check", help="validate a token string")
    return parser


def main() -> None:
    args = build_parser().parse_args()
    if args.check:
        token_id, token_secret = parse_token(args.check)
        print("valid")
        print(f"token_id={token_id.hex()}")
        print(f"token_secret_len={len(token_secret)}")
        return
    token, token_id, _ = new_token()
    print(token)
    print(f"token_id={token_id.hex()}")


if __name__ == "__main__":
    main()
