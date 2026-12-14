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
REF = 'enforcer404_r2z2_v1'
LIMIT = 10000
THRESHOLD = 50
SEQUENCE_THRESHOLD = 10
BLOCK_RESPONSE = {
    'status_code': 429,
    'content_type': 'application/json',
    'content': json.dumps({
        'error': 'temporarily_blocked',
        'message': 'Your IP has been temporarily blocked for excessive 404 responses or sequence.json requests. '
                   'Please retry in one hour and review the R2Z2 documentation before resuming requests.',
        'documentation': 'https://zkillboard.com/api/docs/',
    }),
}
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
            'zone': self.zone, 'host': HOST, 'start': stamp(end - 1200), 'end': stamp(end)}})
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
            result.setdefault(str(ip), {
                'trigger': '404' if use_lower_bound else 'sequence',
                'minute': row['dimensions']['datetimeMinute'],
                'count': row['count'], 'threshold': threshold,
                'confidenceLevel': 0.99 if use_lower_bound else None,
                'confidence': confidence,
                'sampleInterval': row.get('avg', {}).get('sampleInterval'),
            })
    if invalid:
        logging.warning('Skipped %d above-threshold 404 rows with missing or invalid confidence data', invalid)
    return result


def expression(bans):
    if not bans:
        return 'false'
    groups = {}
    for ip, expiry in bans.items():
        groups.setdefault(expiry, []).append(str(ipaddress.ip_address(ip)))
    clauses = [f'(ip.src in {{{" ".join(sorted(ips))}}} and http.request.timestamp.sec lt {expiry})'
               for expiry, ips in sorted(groups.items())]
    value = f'(http.host eq "{HOST}" and ({" or ".join(clauses)}))'
    if len(value) > 4096:
        raise RuntimeError('Managed rule exceeds Cloudflare 4096-character limit; no changes made')
    return value


def parse_bans(value):
    if value == 'false':
        return {}
    bans = {}
    for ips, expiry in re.findall(r'\(ip\.src in \{([^}]+)\} and http\.request\.timestamp\.sec lt (\d+)\)', value):
        for ip in ips.split():
            bans[str(ipaddress.ip_address(ip))] = int(expiry)
    if not bans or expression(bans) != value:
        raise RuntimeError('Managed rule was edited externally; refusing to overwrite it')
    return bans


def enforce(api, dry_run=False, allowlist=(), now=None):
    supplied_now = now
    now = int(time.time()) if now is None else now
    ruleset = api.ruleset()
    managed = [r for r in ruleset.get('rules', []) if r.get('ref') == REF]
    if len(managed) > 1:
        raise RuntimeError('Multiple managed rules found')
    rule = managed[0] if managed else None
    if rule and (rule['action'] != 'block' or not rule.get('enabled', True)):
        raise RuntimeError('Managed rule disabled or action changed; refusing to overwrite')
    old = parse_bans(rule['expression']) if rule else {}
    bans = {ip: expiry for ip, expiry in old.items() if expiry > now
            and not any(ipaddress.ip_address(ip) in net for net in allowlist)}
    offenders = candidates(api.rows(now), allowlist)
    offenders.update(candidates(
        api.rows(now, query=SEQUENCE_QUERY, threshold=SEQUENCE_THRESHOLD),
        allowlist, threshold=SEQUENCE_THRESHOLD, use_lower_bound=False))
    # Start the hour just before publishing, not before potentially slow analytics.
    expiry = (int(time.time()) if supplied_now is None else supplied_now) + 3600
    for ip in offenders:
        if ip not in bans:
            bans[ip] = expiry
            logging.info('%sban %s until %s evidence=%s',
                         'Would ' if dry_run else 'Planning ', ip, expiry,
                         json.dumps(offenders[ip], sort_keys=True))
    value = expression(bans)
    response_matches = rule and rule.get('action_parameters', {}).get('response') == BLOCK_RESPONSE
    if (rule and value == rule['expression'] and response_matches) or (not rule and not bans):
        logging.info('No rule changes needed')
        return
    logging.info('%smanaged rule: %d active bans', 'Would update ' if dry_run else 'Updating ', len(bans))
    if dry_run:
        return
    path = api.base + '/rulesets/' + ruleset['id'] + '/rules'
    body = {'action': 'block', 'expression': value, 'description': '404enforcer: ' + HOST,
            'enabled': True, 'action_parameters': {'response': BLOCK_RESPONSE}}
    if rule:
        api.request('PATCH', path + '/' + rule['id'], body)
    else:
        body['ref'] = REF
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
