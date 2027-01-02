"""Public B13 live-qualification input and anonymous free-route metadata gate.

GET only. No model inference, credentials, redirects, or permission to launch.
A successful snapshot is not evidence of provider acceptance or billing.
"""
import hashlib
import json
import urllib.request
from urllib.error import HTTPError

BASE = '2cc0eae16d66544fcd1c65e0a513d0ccd5f647d7'
TREE = 'c5bf0c376eef47bc48eaf1d7e02bda8677534531'
SOURCE_PATH = 'core/vnext_ipc.py'
SOURCE_SHA = '30d3225e92c972d5d89593d9a88b7e80cfe1beb4829aded74310c0fabaf8cc3f'
SOURCE_URL = f'https://raw.githubusercontent.com/yanhul/AIOS/{BASE}/{SOURCE_PATH}'
MODEL = 'deepseek-v4.1-flash-free'
CATALOG_URL = 'https://opencode.ai/inference/v1/models'
API_URL = 'https://opencode.ai/inference/openai/v1'


class GateDenied(ValueError):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise GateDenied('unexpected redirect in public GET')


def public_get(url, cap):
    # Explicitly ignore ambient proxies, cookies and authorization headers.
    if url not in (SOURCE_URL, CATALOG_URL):
        raise GateDenied('unknown public metadata endpoint')
    request = urllib.request.Request(url, method='GET', headers={
        'Accept': 'application/json' if url == CATALOG_URL else 'text/plain',
        'User-Agent': 'AIOS-public-qualification'})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(request, timeout=15) as response:
        if response.status != 200 or response.geturl() != url:
            raise GateDenied('public metadata status or URL mismatch')
        raw = response.read(cap + 1)
    if not 0 < len(raw) <= cap:
        raise GateDenied('public metadata size outside bound')
    return raw


def unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise GateDenied('duplicate catalog key')
        out[key] = value
    return out


def zero(value):
    return type(value) in (int, float) and value == 0


def all_prices_zero(value):
    if type(value) is dict:
        return bool(value) and all(all_prices_zero(v) for v in value.values())
    return zero(value)


def validate_catalog(raw):
    try:
        doc = json.loads(raw, object_pairs_hook=unique,
                         parse_constant=lambda _: (_ for _ in ()).throw(GateDenied('nonfinite catalog')))
        if type(doc) is not dict or type(doc['data']) is not list:
            raise GateDenied('no model catalog')
        rows = [r for r in doc['data'] if type(r) is dict and r.get('id') == MODEL]
        if len(rows) != 1:
            raise GateDenied('free model missing or ambiguous')
        row = rows[0]
        if row['owned_by'] != 'opencode' or row['type'] != 'chat':
            raise GateDenied('catalog provider mismatch')
        cost = row['cost']
        text = cost['text']
        # Require all advertised prices, including any new cache/other rates,
        # to be numeric zero. For text, require input/output/cache explicitly.
        if not all_prices_zero(cost) or not all(zero(v) for v in (
                text['input']['price'], text['input']['cache']['read'], text['output']['price'])):
            raise GateDenied('free price not established')
        if row['recommended_api'] != 'chat-completions' or row['api']['chat-completions']['base_url'] != API_URL:
            raise GateDenied('catalog endpoint mismatch')
        if row['capabilities']['tools']['supported'] is not True:
            raise GateDenied('tool calling unavailable')
        if 'text' not in row['modalities']['input'] or 'text' not in row['modalities']['output']:
            raise GateDenied('text capability unavailable')
        return {'model': MODEL, 'provider': 'opencode', 'price': 'ZERO_ADVERTISED',
                'catalog_sha256': hashlib.sha256(raw).hexdigest(), 'inference': 'NOT_RUN',
                'authority': 'NONE', 'billing': 'UNVERIFIED'}
    except (KeyError, TypeError, ValueError, RecursionError) as exc:
        if isinstance(exc, GateDenied):
            raise
        raise GateDenied('invalid free model catalog') from exc


def preflight():
    source = public_get(SOURCE_URL, 65536)
    if len(source) != 3559 or hashlib.sha256(source).hexdigest() != SOURCE_SHA:
        raise GateDenied('public source differs from pinned B13 bytes')
    return {**validate_catalog(public_get(CATALOG_URL, 4 * 1024 * 1024)),
            'base': BASE, 'tree': TREE, 'source_sha256': SOURCE_SHA,
            'source_public_verified': True}


if __name__ == '__main__':
    try:
        print(json.dumps(preflight(), sort_keys=True))
    except (GateDenied, OSError, HTTPError):
        print(json.dumps({'status': 'HOLD_FREE_OR_SOURCE_UNVERIFIED', 'inference': 'NOT_RUN', 'authority': 'NONE'}))
        raise SystemExit(2)
