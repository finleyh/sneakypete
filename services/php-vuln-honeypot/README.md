# php-vuln-honeypot

Emulated "vulnerable Apache + mod_php" decoy. **There is no real PHP
interpreter anywhere in this service** — every response is hand-built Python
string formatting. It presents as a Debian box running a PHP version below
the patched release for two disclosed PHP RCE bugs (CVE-2026-109618,
CVE-2026-109619 — see the parent repo's conversation history for the
caveat that these couldn't be independently verified at build time; the
honeypot's value doesn't depend on that, since the attack *shapes* it
detects are worth watching for regardless) and tries to keep an attacker
engaged through recon → grooming → triggering → payload delivery while
capturing everything they send.

It's a second, separate decoy from `magnusbilling-honeypot` — same droplet,
different ports (8080/8443, see docker-compose.yml's comment on why), and
deliberately **not** merged into MagnusBilling: it farms a different
attacker population (targeted PHP-RCE exploitation vs. VoIP panel
credential stuffing) and shouldn't risk the existing MagnusBilling dataset.

## What's built vs. deferred

This shipped in a staged first pass, per an explicit scope decision:

**Built**: persona (headers, phpinfo, keep-alive, PHPSESSID), full request
classification/tagging, believable OOM-trigger response behavior, session
correlation + campaign-phase progression + escalation detection, HTTPS with
JA4 fingerprinting (reusing the pattern from `magnusbilling-tls`),
content-addressed capture storage with quotas, IOC extraction, JSONL +
Postgres `events` output, a replay tool, and tagging unit tests.

**Deferred** (by deliberate choice, not oversight):
- **Rolling pcap** — needs `NET_RAW`/`NET_ADMIN`, which breaks this whole
  stack's `cap_drop: ALL` posture on every other service. Skipped for now;
  per-request raw capture (full headers/body, order and casing preserved)
  already covers session replay for almost everything pcap would add.
- **OpenCTI/pycti output** — a new external system/credential this project
  doesn't otherwise touch. Not built; would be a follow-up behind its own
  flag once there's an actual OpenCTI endpoint to point it at.
- **Detonation mode** (section 9 of the original spec) — only the export
  shape matters for now: the JSONL `request` events plus the raw capture
  store already contain everything a future replay-to-a-disposable-VM tool
  would need (full raw bytes, per-connection request index, timing via
  `@timestamp`). No forwarding pipeline exists yet.

## Running it

It's wired into the repo's root `docker-compose.yml` as `php-vuln-honeypot`.
From the repo root:

```bash
docker compose up -d --build php-vuln-honeypot
```

HTTP on 8080, HTTPS (self-signed, no domain needed) on 8443. Both bind to
`BIND_IP` like every other service here.

## Configuration

Everything tunable lives in [`app/config.py`](app/config.py), overridable
via environment variables (wired through `docker-compose.yml`):

| Env var | Default | What |
|---|---|---|
| `PHP_APACHE_BANNER` | `Apache/2.4.62 (Debian)` | `Server` header |
| `PHP_VERSION_PERSONA` | `8.3.29` | `X-Powered-By` + phpinfo version |
| `PHP_TLS_CERT_CN` | `www` | Self-signed cert CN; empty disables the HTTPS listener entirely |
| `PHP_DISPLAY_ERRORS` | `true` | Whether OOM 500s include the PHP fatal-error text |
| `PHP_OOM_500_RATIO` | `0.7` | Fraction of OOM triggers answered with 500 vs. a silent connection drop |
| `PHP_OOM_LATENCY_MIN_MS` / `_MAX_MS` | `300` / `1500` | Jittered delay before an OOM response |
| `PHP_TAG_*` | see `config.py` | The section-3 tag thresholds (header-flood count, empty-file-part count, nesting depth, cookie size, param-flood count, filler-run length) |
| `PHP_PER_IP_DAILY_QUOTA_MB` | `256` | Per-source-IP daily capture storage quota |
| `PHP_GLOBAL_QUOTA_GB` | `20` | Total capture storage quota |
| `PHP_SESSION_IDLE_MINUTES` | `30` | Session-correlation idle window |

Self-protection limits (header count/size caps, multipart part/header
caps, body size caps, read timeouts) are **not** environment-configurable
on purpose — they protect this process itself from being OOM'd or
slowlorised by the very attacks it's trying to observe, so they shouldn't
move without a code change and a reason.

## Where data lands

- **Postgres** `events` table (`source = 'php_vuln'`), same as every other
  honeypot here — `event_type` is `probe`/`trigger`/`payload`, `extra`
  carries the full per-request record (tags, CVE hints, session/campaign
  info, JA4 if HTTPS, capture result, extracted IOCs).
- **JSONL** at `/data/events.jsonl` inside the container (`php_vuln_data`
  volume) — one line per request, one line per closed session summary
  (`"event": "session_summary"`).
- **Raw captures** under `/data/captures` (same volume) — gzip, named by
  the SHA-256 of their own (possibly-truncated) content, in a two-level
  directory fanout. Only requests tagged with something beyond plain
  `recon.*` get stored; everything else is logged as metadata only.

## Tuning thresholds after the fact

Change a `PHP_TAG_*` value (or anything in `app/config.py`), then re-run
classification against what's already been captured without touching the
live service:

```bash
python3 services/php-vuln-honeypot/replay.py --all
# or a single capture:
python3 services/php-vuln-honeypot/replay.py <sha256-or-path>
```

## Tests

```bash
cd services/php-vuln-honeypot/tests
python3 test_tagging.py
```

Synthetic structural patterns only (oversized header counts, deep
bracket-nesting, repeated-byte filler, etc.) — no working exploit payloads,
per the section-8 ask. Covers every tag in the section-3 table plus a
negative case (a normal request should carry no tags beyond `recon.*`/none).
