import os

# Persona. "Look vulnerable" only -- there's no real PHP here, these strings
# just go in response headers and the phpinfo() page.
APACHE_BANNER = os.environ.get("PHP_APACHE_BANNER", "Apache/2.4.62 (Debian)")
PHP_VERSION = os.environ.get("PHP_VERSION_PERSONA", "8.3.29")
SERVER_API = "Apache 2.0 Handler"

# php.ini values the phpinfo() page and real enforcement below both honor,
# so a careful attacker can't catch the two disagreeing.
MEMORY_LIMIT_BYTES = 128 * 1024 * 1024
POST_MAX_SIZE_BYTES = 8 * 1024 * 1024
MAX_FILE_UPLOADS = 20
MAX_INPUT_NESTING_LEVEL = 64
SESSION_UPLOAD_PROGRESS_ENABLED = True
DISPLAY_ERRORS_PERSONA = os.environ.get("PHP_DISPLAY_ERRORS", "true").strip().lower() in ("1", "true", "yes")

# Tag thresholds (section 3) -- kept in one place so they're easy to tune.
PART_HEADER_FLOOD_COUNT = int(os.environ.get("PHP_TAG_PART_HEADER_FLOOD", "100"))
EMPTY_FILE_PARTS_COUNT = int(os.environ.get("PHP_TAG_EMPTY_FILE_PARTS", "30"))
DEEP_NESTING_LEVELS = int(os.environ.get("PHP_TAG_DEEP_NESTING", "16"))
OVERSIZED_COOKIE_BYTES = int(os.environ.get("PHP_TAG_OVERSIZED_COOKIE", "6000"))
PARAM_FLOOD_COUNT = int(os.environ.get("PHP_TAG_PARAM_FLOOD", "1000"))
FILLER_RUN_BYTES = int(os.environ.get("PHP_TAG_FILLER_RUN", "256"))

# Response behavior for OOM-shaped requests (section 2).
OOM_RESPONSE_500_RATIO = float(os.environ.get("PHP_OOM_500_RATIO", "0.7"))  # rest = connection drop
OOM_LATENCY_MIN_MS = int(os.environ.get("PHP_OOM_LATENCY_MIN_MS", "300"))
OOM_LATENCY_MAX_MS = int(os.environ.get("PHP_OOM_LATENCY_MAX_MS", "1500"))

# Self-protection limits (section 7) -- these bound what an attacker can make
# THIS process do, independent of the persona-facing thresholds above.
MAX_HEADER_COUNT = 200
MAX_HEADER_BLOCK_BYTES = 64 * 1024
MAX_HEADERS_PER_MULTIPART_PART = 500
MAX_MULTIPART_PARTS = 5000
MAX_BODY_BYTES = 128 * 1024 * 1024  # hard abort past this, regardless of Content-Length claimed
READ_TIMEOUT_SECONDS = 15.0
KEEP_ALIVE_TIMEOUT_SECONDS = 5.0
KEEP_ALIVE_MAX_REQUESTS = 100

# Capture (section 5).
MAX_STORED_BODY_BYTES = 64 * 1024 * 1024
PER_IP_DAILY_QUOTA_BYTES = int(os.environ.get("PHP_PER_IP_DAILY_QUOTA_MB", "256")) * 1024 * 1024
GLOBAL_QUOTA_BYTES = int(os.environ.get("PHP_GLOBAL_QUOTA_GB", "20")) * 1024 * 1024 * 1024
STORE_DIR = os.environ.get("PHP_STORE_DIR", "/data/captures")

# Session correlation (section 4).
SESSION_IDLE_WINDOW_SECONDS = int(os.environ.get("PHP_SESSION_IDLE_MINUTES", "30")) * 60

HTTP_PORT = int(os.environ.get("PHP_HTTP_PORT", "80"))
TLS_PORT = int(os.environ.get("PHP_TLS_PORT", "443"))
CERT_DIR = os.environ.get("PHP_CERT_DIR", "/certs")
CERT_CN = os.environ.get("PHP_TLS_CERT_CN", "")  # empty = HTTP only, no TLS listener
JSONL_PATH = os.environ.get("PHP_JSONL_PATH", "/data/events.jsonl")
