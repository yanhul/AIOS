"""B28 fixed anonymous HTTP transport. No caller-supplied URL, model or text."""
import json
import sys
import urllib.error
import urllib.request
from core import vnext_horde_contract as cfg
from core.vnext_oracle_contract import hash_json

MAX_RESPONSE = 65536
HTTP_TIMEOUT = 60

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def fetch():
    if hash_json(cfg.REQUEST) != cfg.REQUEST_SHA:
        raise ValueError("request changed")
    # No proxy, cookies, authorization, retries or redirects. The only
    # payload is the compiled public fixture, not repository or user data.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    req = urllib.request.Request(cfg.ENDPOINT, data=json.dumps(cfg.REQUEST,
        separators=(",", ":"), ensure_ascii=True).encode("ascii"),
        headers={"Content-Type":"application/json", "Accept":"application/json",
                 "User-Agent":"AIOS-B28-Public-Fixture/1.0"}, method="POST")
    with opener.open(req, timeout=HTTP_TIMEOUT) as r:
        if r.status != 200 or r.geturl() != cfg.ENDPOINT:
            raise ValueError("unexpected HTTP response")
        data = r.read(MAX_RESPONSE + 1)
        if not 0 < len(data) <= MAX_RESPONSE:
            raise ValueError("oversized or empty response")
        return data

def main():
    try:
        sys.stdout.buffer.write(fetch())
        return 0
    except urllib.error.HTTPError as exc:
        print("http-" + str(exc.code), file=sys.stderr)
    except Exception as exc:
        print(type(exc).__name__, file=sys.stderr)
    return 1

if __name__ == "__main__":
    raise SystemExit(main())
