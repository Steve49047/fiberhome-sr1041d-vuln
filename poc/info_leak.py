#!/usr/bin/env python3
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import fh


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("url")
    parser.add_argument("--timeout", type=int, default=15)
    args = parser.parse_args()
    fh.set_base(args.url)
    status, body = fh.call("get_web_config", timeout=args.timeout)
    print(status)
    print(body)
    return 1 if status == "ERR" else 0


if __name__ == "__main__":
    raise SystemExit(main())
