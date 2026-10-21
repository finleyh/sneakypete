import json
import time

import config

_STATUS_TEXT = {200: "OK", 400: "Bad Request", 404: "Not Found", 500: "Internal Server Error"}


def _http_date() -> str:
    return time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime())


def response(status: int, body: bytes, extra_headers: list[bytes] | None = None) -> bytes:
    """Apache-style header order/casing: Date, Server, [X-Powered-By for
    .php-flavored responses], Content-Length, Connection, Keep-Alive,
    Content-Type."""
    content_type = b"text/html; charset=UTF-8"
    for h in extra_headers or []:
        if h.lower().startswith(b"content-type:"):
            content_type = h.split(b":", 1)[1].strip()
            break

    lines = [
        f"HTTP/1.1 {status} {_STATUS_TEXT.get(status, 'OK')}".encode(),
        f"Date: {_http_date()}".encode(),
        f"Server: {config.APACHE_BANNER}".encode(),
    ]
    if status != 400:
        lines.append(f"X-Powered-By: PHP/{config.PHP_VERSION}".encode())
    lines.append(f"Content-Length: {len(body)}".encode())
    lines.append(b"Connection: keep-alive")
    lines.append(f"Keep-Alive: timeout={int(config.KEEP_ALIVE_TIMEOUT_SECONDS)}, max={config.KEEP_ALIVE_MAX_REQUESTS}".encode())
    lines.append(b"Content-Type: " + content_type)
    for h in extra_headers or []:
        if not h.lower().startswith(b"content-type:"):
            lines.append(h)
    return b"\r\n".join(lines) + b"\r\n\r\n" + body


_PAGE_CSS = "body{font-family:sans-serif;max-width:640px;margin:40px auto}input,button{display:block;margin:8px 0;padding:6px}"

INDEX_HTML = f"""<!DOCTYPE html><html><head><title>Welcome</title><style>{_PAGE_CSS}</style></head>
<body><h1>It works!</h1>
<p>This is the default welcome page used to test the correct operation of the Apache2 server after installation.</p>
<ul><li><a href="/login.php">Login</a></li><li><a href="/upload.php">Upload</a></li><li><a href="/contact.php">Contact</a></li></ul>
</body></html>""".encode()

UPLOAD_HTML = f"""<!DOCTYPE html><html><head><title>Upload</title><style>{_PAGE_CSS}</style></head>
<body><h1>File Upload</h1>
<form method="post" enctype="multipart/form-data" action="/upload.php">
<input type="hidden" name="MAX_FILE_SIZE" value="2097152">
<input type="file" name="userfile">
<button type="submit">Upload</button>
</form></body></html>""".encode()

NOT_FOUND_HTML = f"""<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head><title>404 Not Found</title></head><body>
<h1>Not Found</h1><p>The requested URL was not found on this server.</p>
<hr><address>{config.APACHE_BANNER} Server</address></body></html>""".encode()

PLAINTEXT_ON_TLS_PORT_HTML = f"""<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head>
<title>400 Bad Request</title>
</head><body>
<h1>Bad Request</h1>
<p>Your browser sent a request that this server could not understand.<br />
Reason: You're speaking plain HTTP to an SSL-enabled server port.<br />
Instead use the HTTPS scheme to access this URL, please.<br />
</p>
<hr>
<address>{config.APACHE_BANNER} Server at {config.CERT_CN or 'www'} Port {config.TLS_PORT}</address>
</body></html>
""".encode()


def login_page(method: str) -> bytes:
    msg = ""
    if method == "POST":
        msg = '<p style="color:red">Invalid username or password.</p>'
    return f"""<!DOCTYPE html><html><head><title>Login</title><style>{_PAGE_CSS}</style></head>
<body><h1>Login</h1>{msg}
<form method="post" action="/login.php">
<input type="text" name="username" placeholder="Username">
<input type="password" name="password" placeholder="Password">
<button type="submit">Sign in</button>
</form></body></html>""".encode()


def contact_page(method: str) -> bytes:
    msg = '<p>Thanks, we\'ll be in touch.</p>' if method == "POST" else ""
    return f"""<!DOCTYPE html><html><head><title>Contact</title><style>{_PAGE_CSS}</style></head>
<body><h1>Contact Us</h1>{msg}
<form method="post" action="/contact.php">
<input type="text" name="name" placeholder="Name">
<input type="email" name="email" placeholder="Email">
<textarea name="message" placeholder="Message"></textarea>
<button type="submit">Send</button>
</form></body></html>""".encode()


def upload_progress_json(progress: dict | None) -> bytes:
    if not progress:
        return json.dumps({"success": False, "error": "no upload in progress"}).encode()
    return json.dumps({
        "success": True,
        "current": progress["current"],
        "total": progress["total"],
        "rate": progress["rate"],
    }).encode()
