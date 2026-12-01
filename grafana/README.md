# Grafana dashboards

## voip_honeypot_dashboard.json

Imports into Grafana as-is: **Dashboards → New → Import**, upload or paste
the JSON. On first load it asks you to pick a datasource for the
`DS_TRINO` variable — point it at whatever datasource your Grafana has
configured against `dev-trino.trashcollector.dev`, catalog `honeypot1_db`.
No datasource UID or plugin ID is hardcoded, so this imports cleanly
regardless of which Trino/Presto plugin you're running.

17 panels across 6 rows: Overview, Top Offenders, SIP/Toll Fraud, AMI/PBX
Takeover, SSH (Cowrie), and Web Decoys & Privacy (JA4H clustering,
php-vuln-honeypot's attack-tag/campaign-phase/escalation panels, WebRTC
VPN-leak detections). Every query targets `events_trino`/`js_events_trino`
(not the base `events`/`js_events` tables) since Trino's PostgreSQL
connector can't see the native `INET` `src_ip` column — see the root
README's Trino note.

Every panel uses Grafana's `$__timeFilter(ts)` / `$__timeGroup(ts, ...)`
macros against the dashboard's time range picker, so it respects whatever
window you select (default last 7 days).

Regenerate/edit panels via [`gen_dashboard.py`](gen_dashboard.py) rather
than hand-editing the JSON — it's a small Python script building the panel
list programmatically, easier to add/adjust a panel in than the raw
dashboard JSON.
