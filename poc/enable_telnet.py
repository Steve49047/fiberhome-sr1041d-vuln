#!/usr/bin/env python3
import argparse
import os
import sys
import urllib.parse
import urllib.request

UA = "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 Chrome/120 Mobile Safari/537.36"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("url")
    parser.add_argument("--key", default=os.environ.get("TELNET_KEY"))
    parser.add_argument("--timeout", type=int, default=15)
    args = parser.parse_args()
    if not args.key:
        print("--key or TELNET_KEY is required", file=sys.stderr)
        return 2
    target = args.url.rstrip("/") + "/telnet?enable=1&key=" + urllib.parse.quote(args.key, safe="")
    req = urllib.request.Request(target, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=args.timeout) as response:
            print(response.status)
            print(response.read().decode("utf-8", "replace"))
    except Exception as e:
        print("error:", e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
