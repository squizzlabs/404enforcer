# 404enforcer

Checks Cloudflare analytics for **r2z2.zkillboard.com** every **20 minutes**.
Each run replaces the ban lists with IPs exceeding either limit in any
one-minute UTC bucket within the **last 60 complete minutes**, ending two minutes ago:

- **The 99% confidence lower bound for edge HTTP 404 responses exceeds
  `THRESHOLD`** (default: **50**).
- **More than 10 requests to `/ephemeral/sequence.json`**, regardless of response
  status or HTTP method. Query strings do not affect path matching.

Other hostnames are unaffected. Each check has its own managed WAF rule and
independent ban lists; both use the same allowlist. The rules are named
`404enforcer: 404 bans - r2z2.zkillboard.com` and
`404enforcer: sequence.json bans - r2z2.zkillboard.com`.
An IP can appear in both rules if it qualifies for both. Either ban blocks all
requests from that IP to this hostname, not just the offending path.
Uses Python 3.10+ standard library on Linux.

Blocked requests receive HTTP 429 with a JSON message explaining the excessive
404 responses or sequence.json requests specifically for the matching rule,
asking the client to retry later, and linking to the
[R2Z2 API documentation](https://zkillboard.com/api/docs/). This is a fixed
message, not a countdown. The response is configured on our managed rules only
and is applied on the next successful enforcement run (including existing rules).

## Cloudflare setup

1. Create a Cloudflare API token scoped to the `zkillboard.com` zone with
   **Zone / Analytics / Read** and **Zone / Zone WAF / Edit** permissions.
   The token must be able to query `httpRequestsAdaptiveGroups` including
   `clientIP`, `datetimeMinute`, `avg.sampleInterval`, and `confidence(level: 0.99)`, and filter on
   `clientRequestPath` for your zone.
2. Ensure the zone has a custom WAF entry point ruleset. If you already have
   custom WAF rules, it exists. For a zone with none, create an empty entry point
   via the API (only if one does not already exist):

   ```sh
   curl --fail-with-body "https://api.cloudflare.com/client/v4/zones/$CF_ZONE_ID/rulesets" \
     -H "Authorization: Bearer $CF_API_TOKEN" \
     -H 'Content-Type: application/json' \
     --data '{"name":"Custom WAF rules","kind":"zone","phase":"http_request_firewall_custom","rules":[]}'
   ```

   Two custom-rule slots are required. The first successful enforcement run
   creates rules with refs `enforcer404_r2z2_v2` and `enforcer_sequence_r2z2_v1`,
   even when there are no offenders (the expression is `false`). Subsequent
   runs patch those rules. Unrelated rules are preserved. Earlier terminating/skip
   rules can prevent these rules from running; review the rule order in your WAF.
   If an IP is in both ban lists, the first matching block rule supplies the response.

## Run with Docker (recommended)

This launcher uses your existing Docker Engine directly. Compose and Buildx
are not required; it selects Docker's legacy builder explicitly.

With `.env` already configured, run:

```sh
sudo ./deploy/docker.sh up
sudo ./deploy/docker.sh logs
```

`up` builds the image and starts the container named `404enforcer`. Run it again
after code or `.env` changes to rebuild and replace that container. The previous
container remains running if the build fails. Only containers labeled as owned
by this launcher are replaced. Do not run a second scheduler via cron or Compose.

Other commands:

```sh
sudo ./deploy/docker.sh dry-run  # Build and preview once, without changing rules
sudo ./deploy/docker.sh status
sudo ./deploy/docker.sh stop
```

If you have not configured credentials yet, copy `.env.example` to `.env`, fill
in `CF_API_TOKEN`, `CF_ZONE_ID`, and optional `ALLOWLIST` and `THRESHOLD`, then `chmod 600 .env`.
Use unquoted `KEY=value` entries: Docker's `--env-file` treats quotes literally.
Omit `sudo` if your account already has access to the Docker daemon.

The container runs a check immediately at startup and every 20 minutes after
that. No host cron is needed. Checks never overlap, and execution time does not
shift the cadence. Failed checks are logged and retried at the next scheduled
slot; missed slots during a long check are skipped. Restarting the container
starts a new cadence and an immediate check.

Credentials are injected at runtime from `.env`; they are excluded from the
Docker build context. The container runs as a non-root user with a read-only
filesystem and a temporary directory for its lock. No persistent volume is
needed because each run rebuilds the ban lists from analytics. Docker logs rotate at
10 MB with three files retained.

Stopping the container leaves published bans active until a later successful
run updates them. Disable/delete the managed WAF rules to lift them immediately.

`compose.yaml` remains available as an optional alternative on machines that
already have Compose and Buildx installed. Do not run both launchers at once.

## Run without Docker

Place this directory at `/opt/404enforcer`, owned by the account running cron.
Copy `.env.example` to `.env`, fill in credentials, and run `chmod 600 .env`.
The shell launcher reads `.env` as shell assignments; quote values if necessary.
Preview with `/opt/404enforcer/deploy/run.sh --dry-run`. Add the line from
`deploy/crontab` to that user's existing crontab using `crontab -e` and configure
rotation for `enforcer.log`. For another path, edit both deployment files.
Alternatively export `CF_API_TOKEN` and `CF_ZONE_ID` and run `python3 enforcer.py`.

`THRESHOLD` is a positive integer, defaulting to `50`. For example, set
`THRESHOLD=100` in `.env` to require a 404 confidence lower bound strictly above
100 in a minute. Rebuild/restart
the Docker container with `sudo ./deploy/docker.sh up` after changing `.env`.
The next successful run reevaluates every ban using the configured threshold.
The sequence.json threshold is fixed at 10 and is independent of `THRESHOLD`.

`ALLOWLIST` accepts comma-separated IP addresses or CIDRs (IPv4 or IPv6).
Adding an active banned IP to the allowlist removes its managed ban on the next
successful run. Run only one scheduled instance (Docker or cron); the lock does
not coordinate separate containers or machines. Never commit credentials.

## Counting and ban updates

Each run queries the previous 60 complete minutes with a two-minute ingestion
buffer. This checks individual minute buckets, not an hourly total or a rolling
60-second window. Checks run every 20 minutes, so the analytics windows overlap.
Late data can be picked up on a later run while still within that window.
Detection normally takes up to roughly 22 minutes after a qualifying minute.
The 404 check counts only 404s returned to the visitor by Cloudflare, including
cached 404s. The sequence.json check counts all visitor requests to the exact
path `/ephemeral/sequence.json`, including successful, cached, and blocked responses.
Counts are evaluated separately for each check; requests in different minute
buckets are not added together.

Cloudflare adaptive analytics may return estimates. The 404 query requests a
99% confidence interval and requires its lower bound to be strictly above
`THRESHOLD`. For example, an estimate of 60 with a lower bound of 18 does not
qualify; a lower bound of exactly 50 does not qualify at the default threshold.
Rows with missing or invalid confidence data are skipped, with a summary warning;
there is no fallback to the estimated count. A confidence-query API error aborts
the run without publishing changes. The sequence.json check still uses the
reported count above 10.

This reduces false positives but does not make sampled analytics exact and may
miss offenders near the threshold. Dry runs use the same selection policy but
do not modify Cloudflare. Each rule logs one short summary: updating or unchanged,
the ban count, and how many IPs were skipped if the rule is full. Dry runs say
`would update`. API failures are logged as errors. Individual IPs and per-IP
evidence are not logged; inspect the Cloudflare rules for the selected IPs.
Dataset/field access depends on your Cloudflare entitlements.

Each expression contains only the hostname and an IP set, for example:

```text
(http.host eq "r2z2.zkillboard.com" and ip.src in {192.0.2.1 2001:db8::1})
```

Every successful run replaces each list with its currently qualifying IPs that fit the rule and
removes any that no longer qualify. An empty list becomes `false`. There are no
per-IP expiry timestamps or separate expiry files. Under normal scheduling, an
IP drops out roughly 62–82 minutes after its last qualifying minute, including
the ingestion buffer and check cadence. Repeated qualifying sequence.json
requests can keep an IP banned, including requests that receive a block response.

The program owns the expressions of its two managed rules and rewrites them
from analytics, including any existing timestamp-based expressions. Disabled
rules or changed actions cause the job to fail rather than overwrite the change.
Unrelated rules are untouched. To stop enforcement, stop the container or remove
the cron entry, and disable or delete the managed rules in Cloudflare.

Each rule stays within Cloudflare's 4,096-character expression limit, including
the hostname and all syntax. When there are too many qualifying IPs, it keeps
the highest-ranked IPs that fit, stopping before the next IP would exceed the
limit. The 404 rule ranks by each IP's highest qualifying per-minute 99%
confidence lower bound, then by estimated count. The sequence.json rule ranks
by each IP's highest qualifying per-minute count. Remaining ties use IP text
order for stable selection. Counts from different minutes are never summed.
Each rule has its own character budget. Logs report how many qualifying IPs
were omitted; individual IPs are not logged.

Both analytics queries and both planned expressions are validated before any
writes. Rule writes are separate API calls, so an
API failure can leave the first rule updated; the next run reconciles both.
Analytics results are sorted by count;
if either query returns 10,000 rows and the last is still above its threshold, the run also
fails rather than silently omit qualifying IPs. API failures exit nonzero and
are retried by the next scheduled run. Already-published bans remain active until successfully updated or manually removed.
For larger ban volumes this design needs multiple managed rules or another
storage/enforcement mechanism.

## Cloudflare references

- [Analytics sampling](https://developers.cloudflare.com/analytics/graphql-api/sampling/)
- [Add a custom rule](https://developers.cloudflare.com/ruleset-engine/rulesets-api/add-rule/)
- [Update a custom rule](https://developers.cloudflare.com/ruleset-engine/rulesets-api/update-rule/)
