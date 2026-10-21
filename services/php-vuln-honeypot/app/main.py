from __future__ import annotations

import asyncio
import logging
import random
import socket
import ssl
import sys
import time
import urllib.parse
import uuid

sys.path.insert(0, "/app/common")

from db import log_event  # noqa: E402
from ja4 import ClientHelloError, ja4, parse_client_hello, tls_version_name  # noqa: E402
from ratelimit import PerIpLimiter  # noqa: E402
from selfsigned import ensure_cert  # noqa: E402

import config
import httpparse
import ioc
import multipart
import pages
import sessions
import storage
import tagging
from jsonl import JsonlSink

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("honeypot.php")

limiter = PerIpLimiter(max_attempts=120, window_seconds=60.0, ban_seconds=300.0, max_concurrent_per_ip=8)
store = storage.CaptureStore()
sess_tracker = sessions.SessionTracker()
jsonl: JsonlSink


class NotTLS(Exception):
    def __init__(self, data: bytes):
        self.data = data


async def _apply_oom_behavior(writer: asyncio.StreamWriter) -> str:
    """Section 2: jittered latency, then mostly a 500 (with the real PHP
    fatal-error text if the persona has display_errors on), sometimes an
    abrupt drop to mimic a worker crashing under the real bug. Returns the
    response_kind ('500' or 'drop')."""
    delay = random.uniform(config.OOM_LATENCY_MIN_MS, config.OOM_LATENCY_MAX_MS) / 1000.0
    await asyncio.sleep(delay)
    if random.random() < config.OOM_RESPONSE_500_RATIO:
        body = b""
        if config.DISPLAY_ERRORS_PERSONA:
            size = random.choice([134217728, 268435456])
            tried = random.choice([20480, 65536, 1048576, 4194304])
            body = (
                f"<br />\n<b>Fatal error</b>:  Allowed memory size of {size} bytes exhausted "
                f"(tried to allocate {tried} bytes) in <b>Unknown</b> on line <b>0</b><br />\n"
            ).encode()
        writer.write(pages.response(500, body, extra_headers=[]))
        try:
            await writer.drain()
        except Exception:
            pass
        return "500"
    try:
        writer.close()
    except Exception:
        pass
    return "drop"


def _route_response(req: httpparse.Request, phpsessid: str, new_sessid: str | None) -> tuple[int, bytes, list[bytes], str | None]:
    """Returns (status, body, extra_headers, set_cookie_sessid_or_None) for
    everything that ISN'T an OOM-triggered path -- normal persona behavior.
    `phpsessid` is already resolved (existing or freshly generated) by the
    caller, so it's the same id used for any upload-progress bookkeeping."""
    path = req.path

    if path in ("/", "/index.php"):
        return 200, pages.INDEX_HTML, [], new_sessid
    if path == "/login.php":
        return 200, pages.login_page(req.method), [], new_sessid
    if path == "/upload.php":
        return 200, pages.UPLOAD_HTML, [], new_sessid
    if path == "/contact.php":
        return 200, pages.contact_page(req.method), [], new_sessid
    if path in ("/phpinfo.php", "/info.php"):
        import phpinfo_page
        return 200, phpinfo_page.render(), [], new_sessid
    if path == "/upload_progress.php":
        progress = _UPLOAD_PROGRESS.get(phpsessid)
        return 200, pages.upload_progress_json(progress), [b"Content-Type: application/json"], new_sessid
    return 404, pages.NOT_FOUND_HTML, [], new_sessid


def _cookie_value(req: httpparse.Request, name: str) -> str | None:
    cookie = req.header("cookie")
    if not cookie:
        return None
    for part in cookie.split(";"):
        k, _, v = part.strip().partition("=")
        if k == name:
            return v
    return None


# Session-scoped fake upload state: PHPSESSID -> {"current": int, "total": int}.
# In-memory only, like everything else in this decoy -- it's just enough so
# a later GET to /upload_progress.php looks like it's reading real PHP
# session state, per section 2's "answer later GETs ... the way a normal
# app would".
_UPLOAD_PROGRESS: dict[str, dict] = {}


async def handle_request(
    req: httpparse.Request, body: bytes, raw_full: bytes, framing: str,
    src_ip: str, src_port: int, dst_port: int, scheme: str,
    tls_meta: dict | None, conn_id: str, req_index: int, writer: asyncio.StreamWriter,
) -> str:
    """Classifies + responds to one request. Returns 'keep-alive'|'close'|'dropped'."""
    content_type = req.header("content-type") or ""
    is_multipart = content_type.lower().startswith("multipart/form-data")
    parts = None
    multipart_limit_tripped = False
    if is_multipart:
        boundary = multipart.extract_boundary(content_type)
        if boundary:
            parts, multipart_limit_tripped = multipart.parse_multipart(body, boundary)

    tags = tagging.classify(req, body, req.header("content-length"), framing, parts, multipart_limit_tripped)
    is_trigger = bool(tags & {"php.oom.chunked_multipart", "php.oom.part_header_flood",
                               "php.oom.empty_file_parts", "php.oom.deep_nesting", "php.oom.large_body"})

    phpsessid = _cookie_value(req, "PHPSESSID")
    new_sessid = None
    if phpsessid is None:
        new_sessid = uuid.uuid4().hex
        phpsessid = new_sessid

    if parts and multipart.has_upload_progress_field(parts):
        total = len(body)
        _UPLOAD_PROGRESS[phpsessid] = {"current": total, "total": total, "rate": total}

    response_kind: str
    status = 0
    if is_trigger:
        response_kind = await _apply_oom_behavior(writer)
    else:
        status, resp_body, extra_headers, _ = _route_response(req, phpsessid, new_sessid)
        set_cookie = [f"Set-Cookie: PHPSESSID={new_sessid}; Path=/".encode()] if new_sessid else []
        writer.write(pages.response(status, resp_body, extra_headers + set_cookie))
        try:
            await writer.drain()
        except Exception:
            response_kind = "drop"
        else:
            response_kind = str(status)

    should_store = bool(tags) and not tagging.is_plain_recon(tags)
    capture_result = None
    if should_store:
        capture_result = store.put(src_ip, raw_full[: 1 << 30])

    iocs = None
    if any(t.startswith("payload.") for t in tags):
        iocs = ioc.extract(raw_full)

    if multipart_limit_tripped:
        tags.add("parser.limit_tripped")

    session, closed = sess_tracker.get_active_or_new(src_ip)
    if closed:
        await jsonl.write(closed)
    escalated = session.touch(tags, is_multipart and req.method == "POST", response_kind, req.header("user-agent"))
    if escalated:
        logger.warning("HIGH PRIORITY: session %s (src=%s) tripped a trigger then sent a payload tag", session.session_id, src_ip)

    record = {
        "event": "request",
        "@timestamp": time.time(),
        "source": {"ip": src_ip, "port": src_port},
        "destination": {"port": dst_port},
        "network": {"connection_id": conn_id, "transport": "tcp"},
        "http": {
            "request": {
                "method": req.method, "index_on_connection": req_index,
                "headers_order": [h[0] for h in req.headers],
                "body_bytes": len(body),
            },
            "response": {"status_code": status if response_kind not in ("drop",) else None, "outcome": response_kind},
        },
        "url": {"path": req.path, "query": req.query, "scheme": scheme},
        "user_agent": {"original": req.header("user-agent")},
        "tls": tls_meta,
        "tags": sorted(tags),
        "cve": tagging.cve_hints(tags),
        "session": {"id": session.session_id, "campaign_phase": session.phase, "escalated": session.escalated},
        "capture": capture_result,
        "ioc": iocs,
    }
    await jsonl.write(record)

    extra = {k: v for k, v in record.items() if k not in ("event", "@timestamp")}
    await log_event(
        source="php_vuln", event_type=("trigger" if is_trigger else ("payload" if any(t.startswith("payload.") for t in tags) else "probe")),
        src_ip=src_ip, src_port=src_port, dst_port=dst_port,
        session_id=session.session_id, raw=f"{req.method} {req.path}?{req.query}"[:500],
        extra=extra,
    )

    if response_kind == "drop":
        return "dropped"
    conn_header = (req.header("connection") or "").lower()
    if req.version == "1.0" and "keep-alive" not in conn_header:
        return "close"
    if "close" in conn_header:
        return "close"
    return "keep-alive"


async def _read_body(reader: asyncio.StreamReader, req: httpparse.Request) -> tuple[bytes, str]:
    framing, declared = httpparse.body_framing(req)
    if framing == "length":
        n = min(declared, config.MAX_BODY_BYTES)
        try:
            data = await asyncio.wait_for(reader.readexactly(n), config.READ_TIMEOUT_SECONDS)
        except (asyncio.IncompleteReadError, asyncio.TimeoutError):
            data = b""
        return data, framing
    if framing == "chunked":
        out = bytearray()
        while len(out) < config.MAX_BODY_BYTES:
            try:
                chunk, size = await httpparse.read_body_chunk_sizes(reader)
            except (httpparse.ParseError, asyncio.TimeoutError):
                break
            if size == 0:
                break
            out += chunk
        return bytes(out), framing
    if framing == "unframed":
        data = await httpparse.drain_unframed_body(reader)
        return data, framing
    return b"", framing


async def handle_connection(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, src_ip: str, src_port: int, dst_port: int, scheme: str, tls_meta: dict | None) -> None:
    conn_id = uuid.uuid4().hex[:12]
    req_index = 0
    try:
        while req_index < config.KEEP_ALIVE_MAX_REQUESTS:
            try:
                req = await asyncio.wait_for(httpparse.read_request_head(reader), config.KEEP_ALIVE_TIMEOUT_SECONDS)
            except (httpparse.ConnectionGone, asyncio.TimeoutError):
                break
            except httpparse.LimitExceeded as e:
                logger.info("limit tripped from %s: %s", src_ip, e)
                await jsonl.write({"event": "parser_limit_tripped", "@timestamp": time.time(), "source": {"ip": src_ip}, "reason": str(e)})
                break
            except httpparse.ParseError:
                writer.write(pages.response(400, b"", []))
                try:
                    await writer.drain()
                except Exception:
                    pass
                break

            req_index += 1
            body, framing = await _read_body(reader, req)
            raw_full = req.raw_head + body
            outcome = await handle_request(req, body, raw_full, framing, src_ip, src_port, dst_port, scheme, tls_meta, conn_id, req_index, writer)
            if outcome in ("close", "dropped"):
                break
    except (ConnectionResetError, BrokenPipeError):
        pass
    except Exception:
        logger.exception("error handling connection from %s:%s", src_ip, src_port)
    finally:
        limiter.connection_closed(src_ip)
        try:
            writer.close()
        except Exception:
            pass


async def handle_plain(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    peer = writer.get_extra_info("peername")
    src_ip, src_port = (peer[0], peer[1]) if peer else ("unknown", 0)
    if not limiter.allow_connection(src_ip):
        writer.close()
        return
    limiter.connection_opened(src_ip)
    await handle_connection(reader, writer, src_ip, src_port, config.HTTP_PORT, "http", None)


async def peek_client_hello(loop: asyncio.AbstractEventLoop, sock: socket.socket) -> bytes:
    deadline = loop.time() + 5.0
    seen = 0
    while True:
        try:
            data = sock.recv(65536, socket.MSG_PEEK)
        except (BlockingIOError, InterruptedError):
            data = b""
        if data:
            if data[0] != 0x16:
                raise NotTLS(data)
            try:
                parse_client_hello(data)
                return data
            except ClientHelloError as e:
                if not str(e).startswith("truncated") or len(data) >= 65536:
                    raise
        if loop.time() >= deadline:
            raise asyncio.TimeoutError
        if len(data) == seen:
            await asyncio.sleep(0.02)
        seen = len(data)


async def handle_tls_socket(loop: asyncio.AbstractEventLoop, ctx: ssl.SSLContext, sock: socket.socket, addr: tuple) -> None:
    src_ip, src_port = addr[0], addr[1]
    if not limiter.allow_connection(src_ip):
        sock.close()
        return
    limiter.connection_opened(src_ip)
    sock.setblocking(False)
    owned = True
    try:
        try:
            raw = await peek_client_hello(loop, sock)
        except NotTLS:
            await loop.sock_sendall(sock, pages.response(400, pages.PLAINTEXT_ON_TLS_PORT_HTML))
            return
        except asyncio.TimeoutError:
            return

        try:
            hello = parse_client_hello(raw)
            fp, fp_raw = ja4(hello)
        except ClientHelloError:
            return
        tls_meta = {"ja4": fp, "ja4_r": fp_raw, "version": tls_version_name(hello), "sni": hello["sni"],
                    "alpn": [a.decode("latin-1") for a in hello["alpn"]]}

        reader = asyncio.StreamReader(limit=65536)
        protocol = asyncio.StreamReaderProtocol(reader)
        try:
            transport, _ = await loop.connect_accepted_socket(lambda: protocol, sock, ssl=ctx, ssl_handshake_timeout=10.0)
        except Exception:
            return
        owned = False
        writer = asyncio.StreamWriter(transport, protocol, reader, loop)
        await handle_connection(reader, writer, src_ip, src_port, config.TLS_PORT, "https", tls_meta)
    except Exception:
        logger.exception("error handling TLS connection from %s:%s", src_ip, src_port)
    finally:
        limiter.connection_closed(src_ip)
        if owned:
            try:
                sock.close()
            except Exception:
                pass


async def _tls_listener(loop: asyncio.AbstractEventLoop) -> None:
    cert_path, key_path = ensure_cert(config.CERT_DIR, config.CERT_CN)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_path, key_path)
    ctx.set_alpn_protocols(["http/1.1"])

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", config.TLS_PORT))
    srv.listen(128)
    srv.setblocking(False)
    logger.info("TLS listening on 0.0.0.0:%s (cert CN=%s)", config.TLS_PORT, config.CERT_CN)
    while True:
        sock, addr = await loop.sock_accept(srv)
        asyncio.create_task(handle_tls_socket(loop, ctx, sock, addr))


async def _sweep_loop() -> None:
    while True:
        await asyncio.sleep(60)
        for summary in sess_tracker.sweep_idle():
            await jsonl.write(summary)


async def main() -> None:
    global jsonl
    jsonl = JsonlSink()
    tasks = [asyncio.create_task(_sweep_loop())]

    server = await asyncio.start_server(handle_plain, "0.0.0.0", config.HTTP_PORT)
    logger.info("PHP-vuln decoy listening on 0.0.0.0:%s (persona=%s / PHP %s)", config.HTTP_PORT, config.APACHE_BANNER, config.PHP_VERSION)
    tasks.append(asyncio.create_task(server.serve_forever()))

    if config.CERT_CN:
        loop = asyncio.get_running_loop()
        tasks.append(asyncio.create_task(_tls_listener(loop)))

    await asyncio.gather(*tasks)


if __name__ == "__main__":
    asyncio.run(main())
