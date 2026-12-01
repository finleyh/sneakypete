import json

# Hardcoded rather than a ${DS_TRINO} template variable: Grafana resolved
# the variable for each panel's top-level "datasource" field on import, but
# left the literal "${DS_TRINO}" string unresolved inside each target's own
# "datasource" field -- the query itself never knew which datasource to run
# against. Using the real identity directly on both sidesteps that
# mismatch entirely. This ties the dashboard to this one Grafana instance;
# if you move it to another, update this one constant.
DS = {"type": "trino-datasource", "uid": "cffsnzf5d5vk0f"}
TABLE_PATH = "honeypot1_db.public.events_trino"
JS_TABLE_PATH = "honeypot1_db.public.js_events_trino"

panels = []
next_id = [1]
y = [0]


def row(title):
    p = {
        "id": next_id[0], "type": "row", "title": title, "collapsed": False,
        "gridPos": {"h": 1, "w": 24, "x": 0, "y": y[0]}, "panels": [],
    }
    next_id[0] += 1
    y[0] += 1
    panels.append(p)


def panel(title, viz, sql, x, w, h, fmt=1, extra_field_config=None, description=""):
    # fmt is the Trino plugin's sqlds.FormatQueryOption enum, an int on the
    # wire (0 = time series, 1 = table) -- NOT the "table"/"time_series"
    # strings some other Grafana SQL plugins use. Sending a string here
    # fails with "cannot unmarshal string into Go struct field
    # Query.format of type sqlds.FormatQueryOption".
    fc = {"defaults": {"custom": {}}, "overrides": []}
    if extra_field_config:
        fc["defaults"].update(extra_field_config)
    p = {
        "id": next_id[0],
        "type": viz,
        "title": title,
        "description": description,
        "datasource": DS,
        "gridPos": {"h": h, "w": w, "x": x, "y": y[0]},
        "fieldConfig": fc,
        "targets": [{
            "refId": "A", "datasource": DS, "format": fmt, "rawSql": sql.strip(),
            # Without these, Grafana's shared SQL editor (Postgres/MySQL/
            # Trino-family plugins all use it) defaults to visual
            # query-builder mode and constructs its OWN query from empty
            # builder state, ignoring rawSql entirely -- the exact "no data,
            # query doesn't match the json" symptom.
            "editorMode": "code", "rawQuery": True,
        }],
    }
    if viz == "timeseries":
        p["options"] = {"legend": {"displayMode": "list", "placement": "bottom"}, "tooltip": {"mode": "multi"}}
    if viz == "piechart":
        p["options"] = {"legend": {"displayMode": "table", "placement": "right", "values": ["value", "percent"]}}
    if viz == "bargauge":
        p["options"] = {"displayMode": "gradient", "orientation": "horizontal", "reduceOptions": {"calcs": ["lastNotNull"]}}
    if viz == "stat":
        p["options"] = {"reduceOptions": {"calcs": ["lastNotNull"]}, "colorMode": "value", "graphMode": "area"}
    next_id[0] += 1
    panels.append(p)


# ============================================================ Overview
row("Overview")
panel(
    "Events & Unique Attacking IPs", "timeseries",
    """
    SELECT $__timeGroup(ts, '1d') AS time,
           count(*) AS total_events,
           count(DISTINCT src_ip) AS unique_source_ips
    FROM {t}
    WHERE $__timeFilter(ts)
    GROUP BY 1
    ORDER BY 1
    """.format(t=TABLE_PATH),
    x=0, w=12, h=8, fmt=0,
    description="Fixes the original example: count(event_type) always equals count(*) since event_type is NOT NULL. Unique source IPs is the more interesting second series.",
)
panel(
    "Events by Service", "timeseries",
    """
    SELECT $__timeGroup(ts, '1d') AS time, source, count(*) AS events
    FROM {t}
    WHERE $__timeFilter(ts)
    GROUP BY 1, 2
    ORDER BY 1
    """.format(t=TABLE_PATH),
    x=12, w=12, h=8, fmt=0,
    description="Stack/multi-series by source (sip/ssh/ami/magnusbilling/php_vuln) to see which decoy is getting hit.",
)
panel(
    "Event Type Breakdown", "piechart",
    """
    SELECT event_type, count(*) AS events
    FROM {t}
    WHERE $__timeFilter(ts)
    GROUP BY 1
    ORDER BY 2 DESC
    """.format(t=TABLE_PATH),
    x=0, w=24, h=8,
)
y[0] += 8

# ============================================================ Top Offenders
row("Top Offenders")
panel(
    "Top Source IPs", "table",
    """
    SELECT src_ip, count(*) AS events, count(DISTINCT source) AS services_hit,
           min(ts) AS first_seen, max(ts) AS last_seen
    FROM {t}
    WHERE $__timeFilter(ts)
    GROUP BY src_ip
    ORDER BY events DESC
    LIMIT 25
    """.format(t=TABLE_PATH),
    x=0, w=24, h=8,
)
panel(
    "Top Credential Pairs Attempted (all services)", "table",
    """
    SELECT source, username, password, count(*) AS attempts
    FROM {t}
    WHERE $__timeFilter(ts) AND event_type IN ('auth_attempt', 'auth_attempt_plaintext') AND username IS NOT NULL
    GROUP BY 1, 2, 3
    ORDER BY attempts DESC
    LIMIT 25
    """.format(t=TABLE_PATH),
    x=0, w=12, h=9,
)
panel(
    "Successful Logins (Honeypot Let Them In)", "table",
    """
    SELECT ts, source, src_ip, username, password
    FROM {t}
    WHERE $__timeFilter(ts) AND success = true
    ORDER BY ts DESC
    LIMIT 50
    """.format(t=TABLE_PATH),
    x=12, w=12, h=9,
    description="AMI default-cred logins and cowrie's deliberately-permissive SSH logins. Volume here is expected by design, not an incident.",
)
y[0] += 9

# ============================================================ SIP / Toll Fraud
row("SIP / Toll Fraud")
panel(
    "SIP Toll-Fraud Dial Targets", "table",
    """
    SELECT json_extract_scalar(extra, '$.uri') AS dialed_uri,
           count(*) AS attempts,
           count(DISTINCT src_ip) AS distinct_sources
    FROM {t}
    WHERE $__timeFilter(ts) AND source = 'sip' AND event_type = 'auth_attempt'
      AND json_extract_scalar(extra, '$.uri') LIKE 'sip:%@%'
    GROUP BY 1
    ORDER BY 2 DESC
    LIMIT 25
    """.format(t=TABLE_PATH),
    x=0, w=12, h=9,
    description="Real phone numbers/prefixes attackers try to route calls through once a digest challenge completes -- the actual toll-fraud destinations, not registration noise against the server's own address.",
)
panel(
    "SIP Scanner / Softphone User-Agents", "table",
    """
    SELECT json_extract_scalar(extra, '$.user_agent') AS user_agent,
           count(*) AS requests,
           count(DISTINCT src_ip) AS distinct_sources
    FROM {t}
    WHERE $__timeFilter(ts) AND source = 'sip' AND json_extract_scalar(extra, '$.user_agent') IS NOT NULL
    GROUP BY 1
    ORDER BY 2 DESC
    LIMIT 20
    """.format(t=TABLE_PATH),
    x=12, w=12, h=9,
    description="SIPVicious-style tooling rotates fake softphone User-Agents across requests -- high distinct_sources on an oddly specific UA string is the tell.",
)
y[0] += 9

# ============================================================ AMI / PBX Takeover
row("AMI / PBX Takeover")
panel(
    "AMI Post-Auth Actions Attempted", "bargauge",
    """
    SELECT json_extract_scalar(extra, '$.action') AS action, count(*) AS attempts
    FROM {t}
    WHERE $__timeFilter(ts) AND source = 'ami' AND event_type = 'session_action'
    GROUP BY 1
    ORDER BY 2 DESC
    """.format(t=TABLE_PATH),
    x=0, w=12, h=10,
    description="What attackers do once a default-credential AMI login succeeds. GetConfig/Command dominate; Originate/UpdateConfig are the ones that matter most.",
)
panel(
    "AMI Originate / RCE Attempts", "table",
    """
    SELECT json_extract_scalar(extra, '$.fields.channel') AS channel,
           json_extract_scalar(extra, '$.fields.application') AS application,
           json_extract_scalar(extra, '$.fields.data') AS data,
           count(*) AS attempts
    FROM {t}
    WHERE $__timeFilter(ts) AND source = 'ami' AND json_extract_scalar(extra, '$.action') = 'Originate'
    GROUP BY 1, 2, 3
    ORDER BY attempts DESC
    LIMIT 20
    """.format(t=TABLE_PATH),
    x=12, w=12, h=10,
    description="The real payload: Originate's Application+Data fields, not Exten/Context (which real-world attackers barely use). Watch for System() shelling out, or SET+FILE() writing into extensions.conf -- both are live RCE attempts, not toll fraud.",
)
y[0] += 10

# ============================================================ SSH
row("SSH (Cowrie)")
panel(
    "Malware Download Hashes", "table",
    """
    SELECT json_extract_scalar(extra, '$.shasum') AS sha256, count(*) AS downloads,
           min(ts) AS first_seen, max(ts) AS last_seen
    FROM {t}
    WHERE $__timeFilter(ts) AND source = 'ssh' AND event_type = 'file_download'
    GROUP BY 1
    ORDER BY 2 DESC
    LIMIT 15
    """.format(t=TABLE_PATH),
    x=0, w=12, h=9,
    description="Same hash recurring across a wide time range = one campaign/worm still active, not new each time.",
)
panel(
    "Commands Executed Post-Login", "table",
    """
    SELECT raw AS command, count(*) AS occurrences
    FROM {t}
    WHERE $__timeFilter(ts) AND source = 'ssh' AND event_type = 'command' AND raw IS NOT NULL
    GROUP BY 1
    ORDER BY 2 DESC
    LIMIT 20
    """.format(t=TABLE_PATH),
    x=12, w=12, h=9,
    description="uname fingerprinting dominates by volume (bot recon); look further down the list for anything that isn't recon -- that's a human or a more targeted script.",
)
y[0] += 9

# ============================================================ Web decoys + privacy
row("Web Decoys & Privacy")
panel(
    "JA4H Fingerprint Clusters (MagnusBilling)", "table",
    """
    SELECT json_extract_scalar(extra, '$.ja4h') AS ja4h,
           json_extract_scalar(extra, '$.user_agent') AS claimed_user_agent,
           count(*) AS requests,
           count(DISTINCT src_ip) AS distinct_ips
    FROM {t}
    WHERE $__timeFilter(ts) AND source = 'magnusbilling' AND json_extract_scalar(extra, '$.ja4h') IS NOT NULL
    GROUP BY 1, 2
    ORDER BY distinct_ips DESC
    LIMIT 20
    """.format(t=TABLE_PATH),
    x=0, w=12, h=9,
    description="One JA4H fingerprint shared by many distinct IPs claiming the SAME browser UA = one tool/botnet behind all of them, regardless of the UA string.",
)
panel(
    "PHP-Vuln: Attack Tag Frequency", "bargauge",
    """
    SELECT tag, count(*) AS occurrences
    FROM {t}
    CROSS JOIN UNNEST(CAST(json_extract(extra, '$.tags') AS ARRAY(VARCHAR))) AS t(tag)
    WHERE $__timeFilter(ts) AND source = 'php_vuln'
    GROUP BY 1
    ORDER BY 2 DESC
    """.format(t=TABLE_PATH),
    x=12, w=12, h=9,
    description="Which CVE-2026-109618/109619-shaped attack pattern is actually being tried, by volume.",
)
panel(
    "PHP-Vuln: Campaign Phase Funnel", "bargauge",
    """
    SELECT json_extract_scalar(extra, '$.session.campaign_phase') AS phase,
           count(DISTINCT json_extract_scalar(extra, '$.session.id')) AS sessions
    FROM {t}
    WHERE $__timeFilter(ts) AND source = 'php_vuln'
    GROUP BY 1
    """.format(t=TABLE_PATH),
    x=0, w=12, h=8,
    description="Distinct sessions reaching each phase (recon -> grooming -> trigger -> payload). A healthy funnel shrinks fast; payload-phase sessions are the ones worth reading in full.",
)
panel(
    "PHP-Vuln: High-Priority Escalations", "table",
    """
    SELECT session_id, min(ts) AS first_seen, max(ts) AS last_seen, count(*) AS requests,
           array_join(array_agg(DISTINCT src_ip), ', ') AS src_ips,
           array_join(array_agg(DISTINCT tag), ', ') AS all_tags
    FROM {t}
    CROSS JOIN UNNEST(CAST(json_extract(extra, '$.tags') AS ARRAY(VARCHAR))) AS t(tag)
    WHERE $__timeFilter(ts) AND source = 'php_vuln'
      AND session_id IN (
        SELECT DISTINCT session_id FROM {t}
        WHERE source = 'php_vuln' AND json_extract_scalar(extra, '$.session.escalated') = 'true'
      )
    GROUP BY session_id
    ORDER BY last_seen DESC
    LIMIT 25
    """.format(t=TABLE_PATH),
    x=12, w=12, h=8,
    description="Sessions where a trigger (OOM/upload-progress shape) was followed by an actual payload tag, aggregated across the whole session rather than one row -- these are the ones to read the raw capture for.",
)
panel(
    "WebRTC VPN/Proxy Leaks Detected", "table",
    """
    SELECT ts, src_ip, user_agent,
           json_format(json_extract(data, '$.leaked_public_ips')) AS leaked_public_ips
    FROM {jt}
    WHERE $__timeFilter(ts) AND kind = 'webrtc_leak' AND json_extract_scalar(data, '$.vpn_suspected') = 'true'
    ORDER BY ts DESC
    LIMIT 25
    """.format(jt=JS_TABLE_PATH),
    x=0, w=24, h=8,
    description="A real public IP leaked through WebRTC that differs from the HTTP connection's src_ip -- the visitor's real address despite a VPN/proxy. Note: some hits here are crawler infrastructure (e.g. YisouSpider) with diverse internal proxying rather than deliberate VPN use -- check the User-Agent before treating a hit as a human evading detection.",
)

dashboard = {
    "annotations": {"list": [{"builtIn": 1, "datasource": {"type": "grafana", "uid": "-- Grafana --"}, "enable": True, "hide": True, "name": "Annotations & Alerts", "type": "dashboard"}]},
    "editable": True,
    "fiscalYearStartMonth": 0,
    "graphTooltip": 1,
    "links": [],
    "panels": panels,
    "preload": False,
    "schemaVersion": 39,
    "tags": ["honeypot", "trino", "voip-honeypot"],
    "templating": {"list": []},
    "time": {"from": "now-7d", "to": "now"},
    "timepicker": {},
    "timezone": "",
    "title": "VOIP Honeypot Telemetry",
    "uid": "voip-honeypot-telemetry",
    "version": 1,
}

out_path = "/tmp/claude-1000/-home-dnedry-projects-voip-honeypot/7842e580-7375-4925-8b24-5bd849f2e0bb/scratchpad/voip_honeypot_dashboard.json"
with open(out_path, "w") as f:
    json.dump(dashboard, f, indent=2)
print(f"wrote {out_path}, {len(panels)} top-level panel/row entries")
