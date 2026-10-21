from __future__ import annotations

import time
import uuid

import config

_PHASE_ORDER = ["recon", "grooming", "trigger", "payload"]
_TRIGGER_TAGS_PREFIXES = ("php.oom.", "php.ini.")
_TRIGGER_TAGS_EXACT = {"php.upload_progress"}
_GROOM_PREFIX = "php.groom."
_RECON_PREFIX = "recon."
_PAYLOAD_PREFIX = "payload."


def _phase_for_tags(tags: set[str]) -> str | None:
    best = None
    for t in tags:
        if t.startswith(_PAYLOAD_PREFIX):
            phase = "payload"
        elif t in _TRIGGER_TAGS_EXACT or t.startswith(_TRIGGER_TAGS_PREFIXES):
            phase = "trigger"
        elif t.startswith(_GROOM_PREFIX):
            phase = "grooming"
        elif t.startswith(_RECON_PREFIX):
            phase = "recon"
        else:
            continue
        if best is None or _PHASE_ORDER.index(phase) > _PHASE_ORDER.index(best):
            best = phase
    return best


class Session:
    def __init__(self, src_ip: str):
        self.session_id = str(uuid.uuid4())
        self.src_ip = src_ip
        self.first_seen = time.time()
        self.last_seen = self.first_seen
        self.request_count = 0
        self.multipart_post_count = 0
        self.response_500_count = 0
        self.response_drop_count = 0
        self.tags_seen: set[str] = set()
        self.user_agents: set[str] = set()
        self.phase = "recon"
        self.trigger_seen = False
        self.escalated = False

    def touch(self, tags: set[str], is_multipart_post: bool, response_kind: str, user_agent: str | None) -> bool:
        """Updates the session with one request's outcome. Returns True the
        moment this session first qualifies as a high-priority escalation
        (a php.oom.*/php.upload_progress trigger earlier, a payload.* tag
        now or previously, both within this session)."""
        self.last_seen = time.time()
        self.request_count += 1
        if is_multipart_post:
            self.multipart_post_count += 1
        if response_kind == "500":
            self.response_500_count += 1
        elif response_kind == "drop":
            self.response_drop_count += 1
        self.tags_seen |= tags
        if user_agent:
            self.user_agents.add(user_agent)

        phase = _phase_for_tags(tags)
        if phase and _PHASE_ORDER.index(phase) > _PHASE_ORDER.index(self.phase):
            self.phase = phase

        if any(t in _TRIGGER_TAGS_EXACT or t.startswith(_TRIGGER_TAGS_PREFIXES) for t in tags):
            self.trigger_seen = True

        has_payload = any(t.startswith(_PAYLOAD_PREFIX) for t in tags) or any(
            t.startswith(_PAYLOAD_PREFIX) for t in self.tags_seen
        )
        if self.trigger_seen and has_payload and not self.escalated:
            self.escalated = True
            return True
        return False

    def summary(self) -> dict:
        return {
            "event": "session_summary",
            "session_id": self.session_id,
            "src_ip": self.src_ip,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "duration_seconds": round(self.last_seen - self.first_seen, 3),
            "request_count": self.request_count,
            "multipart_post_count": self.multipart_post_count,
            "response_500_count": self.response_500_count,
            "response_drop_count": self.response_drop_count,
            "tags_seen": sorted(self.tags_seen),
            "user_agents": sorted(self.user_agents),
            "campaign_phase": self.phase,
            "escalated": self.escalated,
        }


class SessionTracker:
    """Sessions key on src_ip + idle window (section 4). Connection id and
    per-connection request index are tracked by the caller (one per TCP
    connection, cheap to keep there) and just passed through into the
    per-request JSONL line -- they don't need session-level state here."""

    def __init__(self):
        self._sessions: dict[str, Session] = {}

    def get_active_or_new(self, src_ip: str) -> tuple[Session, dict | None]:
        existing = self._sessions.get(src_ip)
        if existing and time.time() - existing.last_seen <= config.SESSION_IDLE_WINDOW_SECONDS:
            return existing, None
        closed_summary = existing.summary() if existing else None
        fresh = Session(src_ip)
        self._sessions[src_ip] = fresh
        return fresh, closed_summary

    def sweep_idle(self) -> list[dict]:
        """Call periodically to close+emit sessions that went idle without a
        follow-up request (which is otherwise the only thing that finalizes
        one in get_active_or_new)."""
        now = time.time()
        closed = []
        for ip, sess in list(self._sessions.items()):
            if now - sess.last_seen > config.SESSION_IDLE_WINDOW_SECONDS:
                closed.append(sess.summary())
                del self._sessions[ip]
        return closed
