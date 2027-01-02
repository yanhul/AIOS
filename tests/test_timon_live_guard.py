import json
import unittest
from scripts.dr_reset_timon_live_guard import (
    API_URL, MODEL, GateDenied, validate_catalog, public_get, NoRedirect)


def row():
    return {'id': MODEL, 'owned_by': 'opencode', 'type': 'chat',
            'cost': {'text': {'input': {'price': 0, 'cache': {'read': 0}},
                              'output': {'price': 0}}},
            'recommended_api': 'chat-completions',
            'api': {'chat-completions': {'base_url': API_URL}},
            'capabilities': {'tools': {'supported': True}},
            'modalities': {'input': ['text'], 'output': ['text']}}


def data(*rows):
    return json.dumps({'data': list(rows)}).encode()


class LiveGuardTests(unittest.TestCase):
    def test_exact_zero_route(self):
        evidence = validate_catalog(data(row()))
        self.assertEqual(evidence['price'], 'ZERO_ADVERTISED')
        self.assertEqual(evidence['authority'], 'NONE')
        self.assertEqual(evidence['inference'], 'NOT_RUN')
        self.assertEqual(evidence['billing'], 'UNVERIFIED')

    def test_missing_duplicate_or_wrong_model(self):
        for raw in (data(), data(row(), row()), data(dict(row(), id='fallback'))):
            with self.subTest(raw=raw), self.assertRaises(GateDenied):
                validate_catalog(raw)

    def test_nonzero_or_malformed_cost(self):
        for price in (1, .001, -1, False, '0', None):
            r = row(); r['cost']['text']['output']['price'] = price
            with self.subTest(price=price), self.assertRaises(GateDenied):
                validate_catalog(data(r))
        r = row(); r['cost']['text']['input']['cache']['write'] = .01
        with self.assertRaises(GateDenied): validate_catalog(data(r))
        r = row(); del r['cost']['text']['input']['cache']['read']
        with self.assertRaises(GateDenied): validate_catalog(data(r))

    def test_route_or_tool_drift(self):
        for r in (dict(row(), owned_by='another'), dict(row(), recommended_api='responses'),
                  dict(row(), capabilities={'tools': {'supported': False}})):
            with self.assertRaises(GateDenied): validate_catalog(data(r))
        r = row();r['api']['chat-completions']['base_url'] = 'https://example.invalid/v1'
        with self.assertRaises(GateDenied): validate_catalog(data(r))

    def test_malformed_duplicate_nonfinite(self):
        for raw in (b'{"data": [],"data": []}', b'{"data":[NaN]}', b'[]', b'{'):
            with self.assertRaises(GateDenied): validate_catalog(raw)

    def test_no_arbitrary_url_no_redirect(self):
        with self.assertRaises(GateDenied): public_get('https://example.invalid', 100)
        with self.assertRaises(GateDenied): NoRedirect().redirect_request(None, None, 302, '', {}, 'https://example.invalid')


class LiveNetworkTests(unittest.TestCase):
    def test_exact_global_ipv4_name_set(self):
        from scripts.dr_reset_timon_live_net import HOSTS, check_addresses, pinned_hosts_text
        values={h:['8.8.8.8','1.1.1.1','8.8.8.8'] for h in HOSTS}
        self.assertEqual(check_addresses(values)[HOSTS[0]], ['1.1.1.1','8.8.8.8'])
        self.assertIn('1.1.1.1 opencode.ai\n',pinned_hosts_text(values))
        with self.assertRaises(ValueError):check_addresses({'unknown.example':['8.8.8.8']})
        for addr in ('127.0.0.1','169.254.169.254','10.0.0.1','224.0.0.1','198.18.252.2','::1'):
            with self.subTest(addr=addr), self.assertRaises(ValueError):check_addresses({h:[addr] for h in HOSTS})


if __name__ == "__main__":
    unittest.main()
