#!/usr/bin/env python3
"""Hostname-scoped Cloudflare 404 and sequence polling enforcement. Python 3.10+, Linux."""
import argparse
import fcntl
import ipaddress
import json
import logging
import math
import os
from pathlib import Path
import re
import time
from datetime import datetime, timezone
from urllib.error import HTTPError
from urllib.request import Request, urlopen

HOST = 'r2z2.zkillboard.com'
REF = 'enforcer404_r2z2_v2'
SEQUENCE_REF = 'enforcer_sequence_r2z2_v1'
LIMIT = 10000
EXPRESSION_LIMIT = 4096
THRESHOLD = 50
SEQUENCE_THRESHOLD = 10


def block_response(reason):
    return {
        'status_code': 429,
        'content_type': 'application/json',
        'content': json.dumps({
            'error': 'temporarily_blocked',
            'message': f'Your IP has been temporarily blocked for excessive {reason}. '
                       'Please retry later and review the R2Z2 documentation before resuming requests.',
            'documentation': 'https://zkillboard.com/api/docs/',
        }),
    }


BLOCK_RESPONSE = block_response('404 responses')
SEQUENCE_BLOCK_RESPONSE = block_response('sequence.json requests')
QUERY = '''query Errors($zone: string, $host: string, $start: Time, $end: Time) {
  viewer { zones(filter: {zoneTag: $zone}) {
    httpRequestsAdaptiveGroups(limit: 10000, orderBy: [count_DESC], filter: {
      datetime_geq: $start, datetime_lt: $end, clientRequestHTTPHost: $host,
      edgeResponseStatus: 404, requestSource: "eyeball"
    }) { count avg { sampleInterval } dimensions { clientIP datetimeMinute } }
  } }
}'''
SEQUENCE_QUERY = QUERY.replace('query Errors(', 'query Sequence(').replace(
    'edgeResponseStatus: 404', 'clientRequestPath: "/ephemeral/sequence.json"')
QUERY = QUERY.replace('count avg', '''count
      confidence(level: 0.99) { count { estimate lower upper sampleSize } }
      avg''')


class Cloudflare:
    def __init__(self, token, zone):
        self.token = token
        self.base = f'/zones/{zone}'
        self.zone = zone

    def request(self, method, path, body=None):
        req = Request('https://api.cloudflare.com/client/v4' + path,
                      data=None if body is None else json.dumps(body).encode(),
                      headers={'Authorization': 'Bearer ' + self.token,
                               'Content-Type': 'application/json'}, method=method)
        try:
            with urlopen(req, timeout=45) as response:
                data = json.load(response)
        except HTTPError as exc:
            # Do not print request headers (which contain the API token).
            raise RuntimeError(f'Cloudflare HTTP {exc.code}: {exc.read().decode()[:1500]}') from None
        if data.get('errors') or data.get('success') is False:
            raise RuntimeError(f'Cloudflare rejected request: {data.get("errors")}')
        return data

    def rows(self, now, query=QUERY, threshold=None):
        threshold = THRESHOLD if threshold is None else threshold
        # Fixed UTC minutes, allowing two minutes for analytics ingestion.
        end = int(now // 60) * 60 - 120
        stamp = lambda t: datetime.fromtimestamp(t, timezone.utc).isoformat()
        data = self.request('POST', '/graphql', {'query': query, 'variables': {
            'zone': self.zone, 'host': HOST, 'start': stamp(end - 3600), 'end': stamp(end)}})
        zones = data['data']['viewer']['zones']
        if len(zones) != 1:
            raise RuntimeError('Expected one accessible Cloudflare zone')
        rows = zones[0]['httpRequestsAdaptiveGroups']
        if len(rows) >= LIMIT and rows[-1]['count'] > threshold:
            raise RuntimeError('Analytics result truncated above threshold; refusing partial enforcement')
        return rows

    def ruleset(self):
        return self.request('GET', self.base + '/rulesets/phases/http_request_firewall_custom/entrypoint')['result']


def candidates(rows, allowlist=(), threshold=None, use_lower_bound=True):
    threshold = THRESHOLD if threshold is None else threshold
    result = {}
    invalid = 0
    for row in rows:
        if row['count'] <= threshold:
            continue
        confidence = None
        if use_lower_bound:
            try:
                confidence = row['confidence']['count']
                values = [confidence[k] for k in ('lower', 'estimate', 'upper', 'sampleSize')]
                if any(isinstance(v, bool) for v in values):
                    raise ValueError('Boolean confidence value')
                lower, estimate, upper, sample_size = map(float, values)
                if (not all(math.isfinite(v) for v in (lower, estimate, upper, sample_size))
                        or not lower <= estimate <= upper or estimate < 0
                        or sample_size <= 0 or not sample_size.is_integer()):
                    raise ValueError('Invalid confidence interval')
            except (KeyError, TypeError, ValueError, OverflowError):
                invalid += 1
                continue
            if lower <= threshold:
                continue
        ip = ipaddress.ip_address(row['dimensions']['clientIP'])
        if not any(ip in network for network in allowlist):
            evidence = {
                'trigger': '404' if use_lower_bound else 'sequence',
                'minute': row['dimensions']['datetimeMinute'],
                'count': row['count'], 'threshold': threshold,
                'confidenceLevel': 0.99 if use_lower_bound else None,
                'confidence': confidence,
                'sampleInterval': row.get('avg', {}).get('sampleInterval'),
            }
            if str(ip) not in result or severity(evidence) > severity(result[str(ip)]):
                result[str(ip)] = evidence
    if invalid:
        logging.warning('Skipped %d above-threshold 404 rows with missing or invalid confidence data', invalid)
    return result


def severity(evidence):
    confidence = evidence['confidence']
    return (float(confidence['lower']) if confidence else evidence['count'], evidence['count'])


def fit_offenders(offenders):
    # Keep the highest-severity prefix; ties are stable across runs.
    ranked = sorted(offenders, key=lambda ip: (-severity(offenders[ip])[0],
                                              -severity(offenders[ip])[1], ip))
    selected = {}
    size = len(f'(http.host eq "{HOST}" and ip.src in {{}})')
    for ip in ranked:
        added = len(ip) + bool(selected)
        if size + added > EXPRESSION_LIMIT:
            break
        selected[ip] = offenders[ip]
        size += added
    return selected


def expression(bans):
    if not bans:
        return 'false'
    ips = sorted({str(ipaddress.ip_address(ip)) for ip in bans})
    value = f'(http.host eq "{HOST}" and ip.src in {{{" ".join(ips)}}})'
    if len(value) > EXPRESSION_LIMIT:
        raise RuntimeError('Managed rule exceeds Cloudflare 4096-character limit; no changes made')
    return value


def managed_rule(ruleset, ref):
    managed = [r for r in ruleset.get('rules', []) if r.get('ref') == ref]
    if len(managed) > 1:
        raise RuntimeError(f'Multiple managed rules found: {ref}')
    rule = managed[0] if managed else None
    if rule:
        if rule['action'] != 'block' or not rule.get('enabled', True):
            raise RuntimeError(f'Managed rule disabled or action changed: {ref}; refusing to overwrite')
    return rule


def plan_rule(rule, ref, reason, response, offenders, dry_run):
    selected = fit_offenders(offenders)
    if len(selected) < len(offenders):
        logging.warning('%s: keeping %d of %d qualifying IPs within %d characters; omitted %d lower-ranked IPs',
                        ref, len(selected), len(offenders), EXPRESSION_LIMIT, len(offenders) - len(selected))
    offenders = selected
    for ip, evidence in offenders.items():
        logging.info('%sban %s rule=%s evidence=%s',
                     'Would keep ' if dry_run else 'Planning to keep ', ip, ref,
                     json.dumps(evidence, sort_keys=True))
    body = {'ref': ref, 'action': 'block', 'expression': expression(offenders),
            'description': f'404enforcer: {reason} - {HOST}',
            'enabled': True, 'action_parameters': {'response': response}}
    if rule and all(rule.get(key) == value for key, value in body.items()):
        logging.info('No rule changes needed: %s', ref)
        return None
    logging.info('%s%s: %d active bans', 'Would update ' if dry_run else 'Updating ', ref, len(offenders))
    return body


def enforce(api, dry_run=False, allowlist=(), now=None):
    now = int(time.time()) if now is None else now
    ruleset = api.ruleset()
    rule = managed_rule(ruleset, REF)
    sequence_rule = managed_rule(ruleset, SEQUENCE_REF)
    # Finish both reads and validate both expressions before publishing either rule.
    offenders = candidates(api.rows(now), allowlist)
    sequence_offenders = candidates(
        api.rows(now, query=SEQUENCE_QUERY, threshold=SEQUENCE_THRESHOLD),
        allowlist, threshold=SEQUENCE_THRESHOLD, use_lower_bound=False)
    plans = [
        (rule, plan_rule(rule, REF, '404 bans', BLOCK_RESPONSE, offenders,
                         dry_run)),
        (sequence_rule, plan_rule(sequence_rule, SEQUENCE_REF, 'sequence.json bans',
                                  SEQUENCE_BLOCK_RESPONSE, sequence_offenders,
                                  dry_run)),
    ]
    path = api.base + '/rulesets/' + ruleset['id'] + '/rules'
    if not dry_run:
        for existing, body in plans:
            if body is not None:
                if existing:
                    api.request('PATCH', path + '/' + existing['id'], body)
                else:
                    api.request('POST', path, body)


def main():
    global THRESHOLD
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dry-run', action='store_true', help='Read analytics/rules without changing Cloudflare')
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    try:
        try:
            THRESHOLD = int(os.getenv('THRESHOLD', '50'))
        except ValueError:
            raise ValueError('THRESHOLD must be a positive integer') from None
        if THRESHOLD < 1:
            raise ValueError('THRESHOLD must be a positive integer')
        token, zone = os.environ['CF_API_TOKEN'], os.environ['CF_ZONE_ID']
        if not token or not re.fullmatch(r'[0-9a-fA-F]{32}', zone):
            raise ValueError('Provide CF_API_TOKEN and a 32-character CF_ZONE_ID')
        allowlist = [ipaddress.ip_network(s.strip()) for s in os.getenv('ALLOWLIST', '').split(',') if s.strip()]
        lock = Path(os.getenv('LOCK_FILE', str(Path(__file__).resolve().with_suffix('.lock'))))
        with lock.open('a') as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                logging.info('Another run is active; skipping')
                return 0
            enforce(Cloudflare(token, zone), args.dry_run, allowlist)
        return 0
    except Exception as exc:
        logging.error('%s', exc)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
