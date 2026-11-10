#!/usr/bin/env python3
import argparse
import getpass
import hashlib
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import fh


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("url")
    parser.add_argument("--username", default=os.environ.get("ROUTER_USER", "admin"))
    parser.add_argument("--password", default=os.environ.get("ROUTER_PASS"))
    parser.add_argument("--timeout", type=int, default=15)
    args = parser.parse_args()

    password = args.password
    if not password:
        password = getpass.getpass("web password: ")

    fh.set_base(args.url)
    status, body = fh.call("get_refresh_sessionid", timeout=args.timeout)
    if status == "ERR":
        print(status, body, file=sys.stderr)
        return 1
    try:
        sessionid = json.loads(body)["sessionid"]
    except (ValueError, KeyError, TypeError):
        print("unexpected get_refresh_sessionid response:", body, file=sys.stderr)
        return 1

    params = {
        "username": args.username,
        "loginpd": hashlib.sha256(password.encode()).hexdigest(),
        "port": "0",
        "sessionid": sessionid,
    }
    status, body = fh.call("do_login", params, post=True, timeout=args.timeout)
    print(status)
    print(body)
    if status == "ERR":
        return 1
    try:
        result = json.loads(body).get("login_result")
    except (ValueError, AttributeError):
        return 1
    return 0 if str(result) == "0" else 1


if __name__ == "__main__":
    raise SystemExit(main())
