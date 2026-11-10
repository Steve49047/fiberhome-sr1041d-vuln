import hashlib
import http.cookiejar
import os
import random
import sys
import urllib.parse
import urllib.request

BASE = os.environ.get("ROUTER_URL", "http://192.168.1.1").rstrip("/") + "/cgi-bin/ajax"
UA = "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 Chrome/120 Mobile Safari/537.36"
cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))


def set_base(url):
    global BASE
    BASE = url.rstrip("/") + "/cgi-bin/ajax"


def qs(obj):
    return urllib.parse.urlencode(obj, quote_via=urllib.parse.quote, safe='')


def call(method, params=None, post=False, timeout=30):
    obj = {"ajaxmethod": method}
    if params:
        obj.update(params)
    obj["_"] = str(random.random())
    code = qs(obj)
    if post:
        url = BASE
        token = hashlib.sha256(code.encode()).hexdigest()
        req = urllib.request.Request(url, data=code.encode(), headers={
            "User-Agent": UA,
            "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
            "X-XSRF-TOKEN": token,
            "X-Requested-With": "XMLHttpRequest",
        })
    else:
        obj["token"] = UA
        code = qs(obj)
        url = BASE + "?" + code
        token = hashlib.sha256(code.encode()).hexdigest()
        req = urllib.request.Request(url, headers={
            "User-Agent": UA,
            "X-XSRF-TOKEN": token,
            "X-Requested-With": "XMLHttpRequest",
        })
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except Exception as e:
        return "ERR", repr(e)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: python3 fh.py <ajaxmethod> [key=value ...] [--post]")
        sys.exit(2)
    method = sys.argv[1]
    post = "--post" in sys.argv
    params = {}
    for arg in sys.argv[2:]:
        if arg == "--post":
            continue
        if "=" in arg:
            key, value = arg.split("=", 1)
            params[key] = value
    status, body = call(method, params, post)
    print(status, body[:4000])
