import ipaddress
import unittest
from unittest.mock import Mock, patch

import enforcer as e


def row(ip, count, minute='2026-12-03T12:00:00Z'):
    return {'count': count, 'dimensions': {'clientIP': ip, 'datetimeMinute': minute}}


class EnforcementTests(unittest.TestCase):
    def api(self, errors=(), sequence=(), bans=None):
        api = Mock(base='/zones/test')
        rules = [] if bans is None else [{
            'id': 'rule', 'ref': e.REF, 'action': 'block', 'enabled': True,
            'expression': e.expression(bans),
            'action_parameters': {'response': e.BLOCK_RESPONSE},
        }]
        api.ruleset.return_value = {'id': 'ruleset', 'rules': rules}
        api.rows.side_effect = [errors, sequence]
        return api

    def test_sequence_boundary_and_separate_minutes(self):
        api = self.api(sequence=[row('192.0.2.1', 10), row('192.0.2.2', 11),
                                 row('192.0.2.3', 6),
                                 row('192.0.2.3', 6, '2026-12-03T12:01:00Z')])
        e.enforce(api, now=1000)
        body = api.request.call_args.args[2]
        self.assertEqual(e.parse_bans(body['expression']), {'192.0.2.2': 4600})
        api.rows.assert_any_call(1000, query=e.SEQUENCE_QUERY, threshold=10)

    def test_union_allowlist_and_existing_expiry(self):
        api = self.api(errors=[row('192.0.2.1', 51), row('192.0.2.2', 50)],
                       sequence=[row('192.0.2.1', 11), row('2001:db8::1', 11),
                                 row('192.0.2.4', 11)],
                       bans={'192.0.2.1': 2000, '192.0.2.5': 999,
                             '192.0.2.4': 2000})
        e.enforce(api, now=1000, allowlist=[ipaddress.ip_network('192.0.2.4/32')])
        self.assertEqual(e.parse_bans(api.request.call_args.args[2]['expression']),
                         {'192.0.2.1': 2000, '2001:db8::1': 4600})

    def test_dry_run_does_not_write(self):
        api = self.api(sequence=[row('192.0.2.1', 11)])
        e.enforce(api, now=1000, dry_run=True)
        api.request.assert_not_called()

    def test_sequence_failure_does_not_publish_partial_bans(self):
        api = self.api()
        api.rows.side_effect = [[row('192.0.2.1', 51)], RuntimeError('query failed')]
        with self.assertRaises(RuntimeError):
            e.enforce(api, now=1000)
        api.request.assert_not_called()

    def test_sequence_query_and_truncation_use_own_threshold(self):
        api = e.Cloudflare('unused', 'test')
        api.request = Mock(return_value={'data': {'viewer': {'zones': [
            {'httpRequestsAdaptiveGroups': [row('192.0.2.1', 11)]}
        ]}}})
        with patch.object(e, 'LIMIT', 1):
            with self.assertRaisesRegex(RuntimeError, 'truncated'):
                api.rows(1000, query=e.SEQUENCE_QUERY, threshold=10)
        query = api.request.call_args.args[2]['query']
        self.assertIn('clientRequestPath: "/ephemeral/sequence.json"', query)
        self.assertNotIn('edgeResponseStatus', query)
        self.assertIn('clientIP datetimeMinute', query)


if __name__ == '__main__':
    unittest.main()
