"""Environment variables, tunables, and shared regex/selector constants.

Credentials and the target URL come from the environment (see .env.example)
so nothing sensitive is hardcoded into source. Everything else here is a
constant shared by two or more of the other modules in this package.
"""

import os
import re
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()


def require_env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Missing required environment variable: {name} (see .env.example)")
    return value


BASE_URL = require_env("BASE_URL")
USERNAME = require_env("CRAWLER_USERNAME")
PASSWORD = require_env("CRAWLER_PASSWORD")

OUT_DIR = Path("crawl_output")
RAW_DIR = OUT_DIR / "raw"
MANIFEST_FILE = OUT_DIR / "manifest.csv"
PASSWORDS_FILE = OUT_DIR / "passwords.txt"
LEADS_FILE = OUT_DIR / "leads.txt"
STATE_FILE = OUT_DIR / "state.json"

# Skip loading crawl_output/ from a previous run and start a genuinely
# fresh crawl - e.g. to confirm nothing was missed before final submission.
FRESH_CRAWL = os.environ.get("FRESH_CRAWL", "").lower() in ("1", "true", "yes")

TARGET_PASSWORD_COUNT = 8
REQUEST_TIMEOUT_MS = 20000

# Crawler-trap defense: some paths (e.g. /report/?page=N) generate an
# effectively unbounded number of distinct URLs that differ only by query
# string (auto-incrementing pagination, tracking params like utm_source/
# ref/v/hl...). Once we've queued this many distinct URLs sharing the same
# path, stop adding more from that path - high enough to still sample real
# paginated/tracked content, low enough to not crawl forever.
MAX_URLS_PER_PATH = 20

PASSWORD_RE = re.compile(rb"VISUALPING\{[0-9a-fA-F]{16}\}")

# The site's homepage prints this exact string as a worked example of the
# password format ("the example above is not one of the seven/eight - it is
# only here to show you the format", per task.text) - it must never be
# counted as a real find even though it matches PASSWORD_RE.
DECOY_PASSWORD = b"VISUALPING{0000deadbeef0000}"

# Bare 16-hex-char string with no VISUALPING{} wrapper - seen in image
# metadata fields (e.g. a JPEG comment) that otherwise look like a password
# with the wrapper stripped. Layer 3 wraps and reports these as candidates
# rather than silently dropping or silently trusting them.
BARE_HEX_RE = re.compile(rb"^[0-9a-fA-F]{16}$")

# A numeric JS array literal, e.g. [86, 73, 83, ...] - the shape used by
# String.fromCharCode.apply(null, [...]) to assemble a string at runtime
# instead of writing it as a literal. Layer 4 decodes these and checks
# whether the result is a password.
JS_CHARCODE_ARRAY_RE = re.compile(rb"\[\s*\d+\s*(?:,\s*\d+\s*)+\]")

# Relative-URL patterns to pull out of JS/CSS text (including inline
# <script> blocks in HTML pages, not just external .js/.css files), since a
# password or a page might only be reachable via a route defined in script
# rather than linked from any <a> tag. Covers plain window.location
# redirects and location.assign()/replace() in addition to url()/import/
# fetch()/href=/src=.
JS_CSS_URL_RE = re.compile(
    r"""(?:url\(\s*['"]?|import\s+['"]|from\s+['"]|fetch\(\s*['"]|sourceMappingURL=|"""
    r"""href\s*[:=]\s*['"]|src\s*[:=]\s*['"]|location(?:\.(?:assign|replace))?\s*[:=(]\s*['"])([^'")\s]+)"""
)

# Belt-and-suspenders: pull href/src/action/data-* references straight out of
# the rendered HTML too, in case navigation is JS-driven (onclick router)
# rather than a plain <a href>.
HTML_ATTR_URL_RE = re.compile(
    r"""(?:href|src|action|data-(?:href|url|link|target))\s*=\s*['"]([^'"]+)['"]"""
)

# <meta http-equiv="refresh" content="N;url=..."> is navigation a browser
# follows automatically but that never appears as an <a>/href/src attribute,
# so none of the patterns above would catch it.
META_TAG_RE = re.compile(r"<meta\b[^>]*>", re.IGNORECASE)
META_REFRESH_URL_RE = re.compile(r"""url\s*=\s*([^'";]+)""", re.IGNORECASE)

DOM_LINK_SELECTOR = (
    "a[href], link[href], script[src], img[src], iframe[src], "
    "source[src], form[action], area[href]"
)
DOM_LINK_EXTRACT_JS = (
    "els => els.map(e => e.getAttribute('href') || e.getAttribute('src') "
    "|| e.getAttribute('action')).filter(Boolean)"
)
