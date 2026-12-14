import ipaddress
import unittest
from unittest.mock import Mock, patch

import enforcer as e


def row(ip, count, minute='2026-12-03T12:00:00Z', lower=None):
    return {'count': count, 'dimensions': {'clientIP': ip, 'datetimeMinute': minute},
            'confidence': {'count': {'estimate': count, 'lower': count if lower is None else lower,
                                     'upper': count + 100, 'sampleSize': 10}}}


class EnforcementTests(unittest.TestCase):
    def test_404_requires_lower_bound_strictly_above_threshold(self):
        api = self.api(errors=[row('192.0.2.1', 60, lower=18),
                               row('192.0.2.2', 80, lower=50),
                               row('192.0.2.3', 80, lower='50.01')])
        with self.assertLogs(level='INFO') as logs:
            e.enforce(api, now=1000)
        self.assertEqual(api.request.call_args.args[2]['expression'],
                         e.expression({'192.0.2.3'}))
        self.assertNotIn('192.0.2.', '\n'.join(logs.output))
        self.assertIn('404: updating, 1 bans', '\n'.join(logs.output))

    def test_invalid_confidence_never_falls_back_to_count(self):
        valid = row('192.0.2.1', 100)['confidence']['count']
        cases = [None, {}, {'count': None}, {'count': {}},
                 *[{'count': {**valid, 'lower': value}}
                   for value in (None, True, 'bad', 'NaN', 'Infinity', 101)],
                 {'count': {**valid, 'sampleSize': 0}},
                 {'count': {**valid, 'upper': 99}}]
        for confidence in cases:
            with self.subTest(confidence=confidence):
                entry = row('192.0.2.1', 100)
                entry['confidence'] = confidence
                api = self.api(errors=[entry])
                with self.assertLogs(level='WARNING'):
                    e.enforce(api, now=1000)
                api.request.assert_not_called()
        entry = row('192.0.2.1', 100)
        del entry['confidence']
        with self.assertLogs(level='WARNING'):
            self.assertEqual(e.candidates([entry]), {})

    def test_404_minutes_are_not_combined_and_threshold_is_configurable(self):
        entries = [row('192.0.2.1', 100, lower=40),
                   row('192.0.2.1', 100, minute='2026-12-03T12:01:00Z', lower=40)]
        self.assertEqual(e.candidates(entries), {})
        with patch.object(e, 'THRESHOLD', 30):
            self.assertEqual(set(e.candidates(entries)), {'192.0.2.1'})

    def test_only_404_query_requests_confidence(self):
        self.assertIn('confidence(level: 0.99)', e.QUERY)
        self.assertIn('estimate lower upper sampleSize', e.QUERY)
        self.assertNotIn('confidence(', e.SEQUENCE_QUERY)

    def rule(self, ref, bans=None):
        sequence = ref == e.SEQUENCE_REF
        return {
            'id': ref, 'ref': ref, 'action': 'block', 'enabled': True,
            'expression': e.expression(bans or {}),
            'description': f'404enforcer: {"sequence.json bans" if sequence else "404 bans"} - {e.HOST}',
            'action_parameters': {'response': e.SEQUENCE_BLOCK_RESPONSE if sequence else e.BLOCK_RESPONSE},
        }

    def api(self, errors=(), sequence=(), bans=None, sequence_bans=None):
        api = Mock(base='/zones/test')
        api.ruleset.return_value = {'id': 'ruleset', 'rules': [
            self.rule(e.REF, bans), self.rule(e.SEQUENCE_REF, sequence_bans)]}
        api.rows.side_effect = [errors, sequence]
        return api

    def test_sequence_boundary_and_separate_minutes(self):
        api = self.api(sequence=[row('192.0.2.1', 10), row('192.0.2.2', 11),
                                 row('192.0.2.3', 6),
                                 row('192.0.2.3', 6, '2026-12-03T12:01:00Z')])
        e.enforce(api, now=1000)
        body = api.request.call_args.args[2]
        self.assertEqual(body['expression'], e.expression({'192.0.2.2'}))
        api.rows.assert_any_call(1000, query=e.SEQUENCE_QUERY, threshold=10)

    def test_separate_bans_allowlist_and_dropping_old_bans(self):
        api = self.api(errors=[row('192.0.2.1', 51), row('192.0.2.2', 50)],
                       sequence=[row('192.0.2.1', 11), row('2001:db8::1', 11),
                                 row('192.0.2.4', 11)],
                       bans={'192.0.2.1', '192.0.2.5', '192.0.2.4'})
        e.enforce(api, now=1000, allowlist=[ipaddress.ip_network('192.0.2.4/32')])
        bodies = {call.args[2]['ref']: call.args[2] for call in api.request.call_args_list}
        self.assertEqual(bodies[e.REF]['expression'], e.expression({'192.0.2.1'}))
        self.assertEqual(bodies[e.SEQUENCE_REF]['expression'],
                         e.expression({'192.0.2.1', '2001:db8::1'}))

    def test_dry_run_does_not_write(self):
        api = self.api(sequence=[row('192.0.2.1', 11)])
        e.enforce(api, now=1000, dry_run=True)
        api.request.assert_not_called()

    def test_creates_separate_rules_and_ignores_unrelated_rules(self):
        api = self.api(errors=[row('192.0.2.1', 80)], sequence=[row('192.0.2.2', 11)])
        api.ruleset.return_value['rules'] = [{'ref': 'unrelated'}]
        e.enforce(api, now=1000)
        calls = api.request.call_args_list
        self.assertEqual([c.args[0] for c in calls], ['POST', 'POST'])
        for call, ref, ip, reason in zip(calls[:2], [e.REF, e.SEQUENCE_REF],
                                       ['192.0.2.1', '192.0.2.2'],
                                       ['404 responses', 'sequence.json requests']):
            body = call.args[2]
            self.assertEqual(body['ref'], ref)
            self.assertEqual(body['expression'], e.expression({ip}))
            self.assertIn(reason, body['action_parameters']['response']['content'])
        self.assertNotEqual(calls[0].args[2]['description'], calls[1].args[2]['description'])

    def test_partial_write_retry_reuses_existing_rule(self):
        api = self.api()
        api.ruleset.return_value['rules'] = []
        api.request.side_effect = [None, RuntimeError('write failed')]
        with self.assertRaisesRegex(RuntimeError, 'write failed'):
            e.enforce(api, now=1000)
        self.assertEqual([c.args[0] for c in api.request.call_args_list], ['POST', 'POST'])
        # Simulate the successful first creation being discovered on retry.
        api.ruleset.return_value['rules'].append(self.rule(e.REF))
        api.rows.side_effect = [[], []]
        api.request.reset_mock(side_effect=True)
        e.enforce(api, now=1000)
        self.assertEqual([c.args[0] for c in api.request.call_args_list], ['POST'])
        self.assertEqual(api.request.call_args_list[0].args[2]['ref'], e.SEQUENCE_REF)

    def test_dry_run_and_creation_of_empty_rules(self):
        api = self.api()
        api.ruleset.return_value['rules'] = []
        e.enforce(api, now=1000, dry_run=True)
        api.request.assert_not_called()
        api.rows.side_effect = [[], []]
        e.enforce(api, now=1000)
        self.assertEqual([c.args[2]['expression'] for c in api.request.call_args_list[:2]],
                         ['false', 'false'])

    def test_independent_removal_and_unchanged_rules(self):
        api = self.api(bans={'192.0.2.1'}, sequence_bans={'192.0.2.1'},
                       sequence=[row('192.0.2.1', 11)])
        e.enforce(api, now=1000)
        api.request.assert_called_once()
        self.assertEqual(api.request.call_args.args[2]['ref'], e.REF)
        self.assertEqual(api.request.call_args.args[2]['expression'], 'false')
        api = self.api(bans={'192.0.2.1'}, sequence_bans={'192.0.2.1'},
                       errors=[row('192.0.2.1', 80)], sequence=[row('192.0.2.1', 11)])
        e.enforce(api, now=1000)
        api.request.assert_not_called()

    def test_simple_expression_and_replacement_of_timestamp_expression(self):
        self.assertEqual(e.expression(['2001:db8::1', '192.0.2.1', '192.0.2.1']),
                         f'(http.host eq "{e.HOST}" and ip.src in {{192.0.2.1 2001:db8::1}})')
        api = self.api(errors=[row('192.0.2.2', 80)])
        api.ruleset.return_value['rules'][0]['expression'] = (
            f'(http.host eq "{e.HOST}" and ((ip.src in {{192.0.2.1}} '
            'and http.request.timestamp.sec lt 2000)))')
        e.enforce(api, now=1000)
        api.request.assert_called_once()
        self.assertEqual(api.request.call_args.args[2]['expression'], e.expression({'192.0.2.2'}))

    def test_uncertain_existing_404_ban_is_removed(self):
        api = self.api(bans={'192.0.2.1'}, errors=[row('192.0.2.1', 80, lower=19)])
        e.enforce(api, now=1000)
        self.assertEqual(api.request.call_args.args[2]['expression'], 'false')

    def test_queries_last_hour_with_two_minute_buffer(self):
        from datetime import datetime
        api = e.Cloudflare('unused', 'test')
        api.request = Mock(return_value={'data': {'viewer': {'zones': [
            {'httpRequestsAdaptiveGroups': []}]}}})
        for query in (e.QUERY, e.SEQUENCE_QUERY):
            api.rows(10000, query=query)
            variables = api.request.call_args.args[2]['variables']
            start = datetime.fromisoformat(variables['start']).timestamp()
            end = datetime.fromisoformat(variables['end']).timestamp()
            self.assertEqual(end, 9840)
            self.assertEqual(end - start, 3600)

    def test_invalid_second_rule_prevents_all_writes(self):
        api = self.api(errors=[row('192.0.2.1', 80)])
        api.ruleset.return_value['rules'][1]['enabled'] = False
        with self.assertRaisesRegex(RuntimeError, 'disabled'):
            e.enforce(api, now=1000)
        api.request.assert_not_called()
    def test_both_oversized_rules_keep_worst_offenders_without_timestamps(self):
        entries = [row(f'2001:db8::{i:x}', 1000 + i) for i in range(1, 500)]
        api = self.api(errors=entries, sequence=list(reversed(entries)))
        with self.assertLogs(level='WARNING') as logs:
            e.enforce(api, now=1000)
        self.assertEqual(api.request.call_count, 2)
        self.assertEqual(len(logs.output), 2)
        for call in api.request.call_args_list:
            value = call.args[2]['expression']
            self.assertLessEqual(len(value), 4096)
            self.assertNotIn('timestamp', value)
            ips = value.split('{')[1].split('}')[0].split()
            self.assertLess(len(ips), len(entries))
            self.assertEqual(set(ips), {f'2001:db8::{i:x}' for i in range(500 - len(ips), 500)})
            next_ip = f'2001:db8::{499 - len(ips):x}'
            self.assertGreater(len(value) + 1 + len(next_ip), 4096)

    def test_ranking_uses_best_minute_and_confident_lower_bound(self):
        entries = [row('192.0.2.1', 1000, lower=60),
                   row('192.0.2.2', 100, lower=90),
                   row('192.0.2.1', 200, lower=95)]
        offenders = e.candidates(entries)
        self.assertEqual(offenders['192.0.2.1']['count'], 200)
        with patch.object(e, 'EXPRESSION_LIMIT', len(e.expression({'192.0.2.1'}))):
            self.assertEqual(set(e.fit_offenders(offenders)), {'192.0.2.1'})
            sequence = e.candidates(entries, threshold=10, use_lower_bound=False)
            self.assertEqual(sequence['192.0.2.1']['count'], 1000)
            self.assertEqual(set(e.fit_offenders(sequence)), {'192.0.2.1'})

    def test_capacity_exact_boundary_and_deterministic_ties(self):
        entries = [row('192.0.2.2', 80), row('192.0.2.1', 80)]
        offenders = e.candidates(entries)
        exact_size = len(e.expression(offenders))
        with patch.object(e, 'EXPRESSION_LIMIT', exact_size):
            self.assertEqual(set(e.fit_offenders(offenders)), set(offenders))
        with patch.object(e, 'EXPRESSION_LIMIT', exact_size - 1):
            self.assertEqual(set(e.fit_offenders(offenders)), {'192.0.2.1'})
            self.assertEqual(e.fit_offenders(offenders),
                             e.fit_offenders(e.candidates(list(reversed(entries)))))
        self.assertEqual(e.fit_offenders({}), {})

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
