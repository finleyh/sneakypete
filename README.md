# voip-honeypot

Docker Compose stack: SIP + AMI + web login decoys, plus a Cowrie SSH
honeypot, all logging into one Postgres `events` table.

## Services / ports

| Service | Port |
|---|---|
| `sip-honeypot` | 5060/udp, bound to `BIND_IP` (default all interfaces) |
| `ami-honeypot` | 5038/tcp, bound to `BIND_IP` (default all interfaces) |
| `magnusbilling-honeypot` | 80/tcp, bound to `BIND_IP` (default all interfaces) |
| `magnusbilling-tls` | 443/tcp, bound to `BIND_IP` — HTTPS front for the web decoy (self-signed cert, JA4 fingerprinting), proxies to `magnusbilling-honeypot` |
| `php-vuln-honeypot` | 8080/tcp + 8443/tcp, bound to `BIND_IP` — emulated vulnerable Apache+mod_php decoy, see [services/php-vuln-honeypot/README.md](services/php-vuln-honeypot/README.md) |
| `stun-server` | 3478/udp, bound to `BIND_IP` (default all interfaces) — self-hosted STUN for `magnusbilling-honeypot`'s WebRTC VPN-leak check |
| `cowrie` (SSH) | 22/tcp, bound to `BIND_IP` (default all interfaces) |
| `ssh-log-shipper` | — (no listener, ships Cowrie's log into Postgres) |
| `postgres` | 5432/tcp, bound only to `TAILSCALE_IP` |

## Event schema

See [db/init/001_schema.sql](db/init/001_schema.sql). One `events` table for
all services: `source`, `event_type`, `src_ip`, `username`, `password`,
`success`, `session_id`, `raw`, plus a `extra` JSONB column for
protocol-specific fields.

**Querying from Trino**: Trino's PostgreSQL connector doesn't support the
native `INET` type `src_ip` uses, and silently drops that column instead of
erroring. Query [`events_trino`](db/init/003_trino_ip_views.sql) /
`js_events_trino` from Trino instead of `events`/`js_events` directly — same
columns, with `src_ip` cast to text.

## Setup

```bash
cp .env.example .env
```

Edit `.env`:
- `PG_PASSWORD` — set a real secret.
- `TAILSCALE_IP` — this host's tailnet IP (`tailscale ip -4`). Postgres binds
  only to this address.
- `BIND_IP` — optional. IP the honeypot listeners (sip/ami/magnusbilling/
  cowrie) bind to; defaults to `0.0.0.0` (all interfaces) if unset. Set this
  to pin the decoys to one interface on a multi-homed host.

```bash
docker compose up -d --build
```

## Operational notes

- Every honeypot listener binds its real port on all interfaces by default
  (override with `BIND_IP` to pin to one interface). Only Postgres is
  restricted to the tailnet — don't expose 5432 publicly.
- Per-IP rate limiting ([common/ratelimit.py](common/ratelimit.py)) caps
  attempts/connections per source IP and temporarily bans noisy scanners.
  In-memory per-process only, not shared across restarts.
- SIP is UDP: like any UDP service, source IPs aren't verifiable, so it
  carries some inherent reflection/amplification risk. Responses are kept
  small and rate-limited.
- SIP auth attempts are logged as raw Digest fields (realm/nonce/response),
  not plaintext — crack offline (e.g. hashcat mode 5500) if needed. AMI logs
  plaintext credentials directly; the web login's `password` field is
  whatever the client sent, which for a real MagnusBilling client is an
  uppercase SHA1 hash, not plaintext (see below).
- `ami-honeypot` isn't just a login wall: a small seeded list of real-world
  AMI defaults (`AMI_DEFAULT_CREDS`, e.g. `admin`/`amp111` — FreePBX's
  infamous default) succeeds, and the session continues with a small fake
  PBX (`Originate`, `Command`, `SIPpeers`/`PJSIPShowEndpoints`,
  `CoreShowChannels`, `Status`, `UpdateConfig`, `QueueStatus`/`QueueAdd`,
  `DBGet`/`DBPut`) so you see what an attacker actually does with a working
  session — including toll-fraud `Originate` attempts and backdoor peers
  added via `UpdateConfig`. The deeper layer (fake in-progress calls,
  queues, AstDB) is behind `AMI_RICH_EMULATION` (default `true`) — set it to
  `false` to fall back to static empty responses without a code change.
- `magnusbilling-honeypot` serves an unmodified copy of MagnusBilling's real
  boot page and replicates its actual `index.php/authentication/login`
  request/response contract (client-side `SHA1(password)`, exact failure
  JSON) instead of a generic fake login form — see
  [services/magnusbilling-honeypot/NOTICE.md](services/magnusbilling-honeypot/NOTICE.md)
  for where each piece came from.
- Every `magnusbilling` event carries a **JA4H** fingerprint
  ([common/ja4h.py](common/ja4h.py), from FoxIO's JA4+ suite) in
  `extra.ja4h` (plus the unhashed `extra.ja4h_r`). It's computed from the
  request's method/version/header shape, so it identifies the client
  *software* regardless of the User-Agent it claims — curl spoofing a Chrome
  UA still fingerprints as curl. Cluster scanners with e.g.
  `json_extract_scalar(extra, '$.ja4h')` in Trino. (JA4T, the TCP
  fingerprint, isn't captured — it'd need a packet-capture sidecar.)
- `magnusbilling-tls` serves the same decoy over HTTPS on 443 with a
  self-signed snakeoil-style cert (CN from `TLS_CERT_CN`, persisted in the
  `tls_cert` volume so its fingerprint stays stable across restarts, like a
  real box). No domain or Let's Encrypt involved — that's how most real VoIP
  installs look anyway, and scanners don't validate certs. Before the
  handshake it peeks each raw ClientHello and computes its **JA4** TLS
  fingerprint ([common/ja4.py](common/ja4.py)); every connection gets a
  `tls_handshake` event with `extra.ja4`/`ja4_r`, SNI/ALPN and whether the
  handshake succeeded — so handshake-only scanners and clients that reject
  the cert are fingerprinted too. HTTP requests are then proxied to
  `magnusbilling-honeypot`, whose events carry `extra.scheme = 'https'`,
  `dst_port = 443`, and the JA4 alongside JA4H. The real client IP/port and
  JA4 travel in one `X-Honeypot-Conn` header that the decoy trusts only from
  a docker-network peer (and the front strips any copy a client sends), so
  it can't be spoofed from outside. Speaking plain HTTP to 443 gets Apache's
  genuine "You're speaking plain HTTP to an SSL-enabled server port" 400.
- `php-vuln-honeypot` is a second, separate web decoy (not merged into
  MagnusBilling) emulating a vulnerable Apache+mod_php install, farming a
  different attacker population — targeted PHP-RCE exploitation rather than
  VoIP panel credential stuffing. On alternate ports (8080/8443) since
  MagnusBilling already owns 80/443 on this droplet's one public IP and its
  routes collide. No real PHP interpreter anywhere — see
  [services/php-vuln-honeypot/README.md](services/php-vuln-honeypot/README.md)
  for the full design (request tagging, session/campaign correlation,
  content-addressed capture storage, what's deferred and why).
- `bootstrap.js` also gathers WebRTC ICE candidates against our own
  `stun-server` (not a third-party STUN host — nothing external sees this
  happen) to check for a real public IP that leaks outside a visitor's VPN/
  proxy tunnel. The server compares any leaked public IP against the HTTP
  connection's `src_ip` and stores the result in `js_events` (`kind =
  'webrtc_leak'`, `data.vpn_suspected` / `data.leaked_public_ips`). Only
  fires for an actual browser visit — most current traffic is non-JS
  automated scanning (curl/zgrab/etc.), so this mainly matters for manual/
  human visitors.
- Containers run as non-root with `cap_drop: ALL`, `no-new-privileges`, and
  read-only root filesystems, except Cowrie (needs to persist session/
  download data).
- No TLS/443 configured.

## Verifying a deployment

```bash
docker compose exec postgres psql -U "$PG_USER" -d "$PG_DATABASE" \
  -c "SELECT ts, source, event_type, host(src_ip), username, password FROM events ORDER BY ts DESC LIMIT 20;"
```
