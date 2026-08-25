"""The five cost-ordered layers a crawl runs through, cheapest first, each
stopping the moment every password has already been found.

Layer 1 (FetchAndDiscoverLayer) owns the BFS frontier and *all* link
discovery - raw JS/CSS reference extraction (including inline <script>
blocks in HTML, e.g. window.location redirects), <meta refresh> redirects,
and rendered-DOM extraction - because without full discovery, "the
frontier is empty" would no longer mean "we've seen the whole site." It
also does the cheapest password check (regex over each response's
body/headers), since that's free once the bytes are already in hand. A
per-path visit cap (MAX_URLS_PER_PATH) defends against crawler traps like
infinite ?page=N pagination or endless tracking-param combinations.

Layers 2-5 only run once Layer 1 has exhausted the frontier without
finding every password, and none of them issues any new requests - they
all replay evidence Layer 1 already collected: cookies observed while
rendering (Layer 2), image EXIF tags/PNG text chunks already saved to
crawl_output/raw/ (Layer 3), JS/CSS bodies re-checked for runtime-decoded
char-code arrays (Layer 4), and OCR over image pixels (Layer 5, the most
expensive of all, so it runs last). Because Layers 3-5 read purely from
report.manifest_rows + the cached raw/ bytes rather than from Layer 1's
in-memory state, loading a previous run's manifest.csv back into
manifest_rows on startup (see CrawlReport.load_manifest) lets them all
run again - with newer detection logic - without re-crawling anything.
"""

import hashlib
import io
import json
from pathlib import Path

from .config import (
    BASE_URL,
    RAW_DIR,
    REQUEST_TIMEOUT_MS,
    DOM_LINK_SELECTOR,
    DOM_LINK_EXTRACT_JS,
    MAX_URLS_PER_PATH,
    TARGET_PASSWORD_COUNT,
)
from .urls import same_origin, normalize_url, path_of
from .scanning import (
    find_js_css_references,
    find_html_attribute_references,
    find_meta_refresh_references,
    find_charcode_passwords,
    decode_exif_user_comment,
    find_xmp_iptc_blob,
    wrap_bare_hex_candidate,
    is_image,
    is_script_or_style,
    looks_like_html,
)


class FetchAndDiscoverLayer:
    """Layer 1: raw fetch + body/header regex scan + all link discovery,
    plus a regex scan of the post-render DOM for any HTML page (in case a
    password is injected by JS and never appears in the raw response body
    at all - see scan_rendered_dom)."""

    name = "Layer 1: Fetch & Discover"

    def __init__(self, report):
        self.report = report
        self.to_visit = [BASE_URL]
        # Single source of truth for "have we already queued/fetched this
        # URL". Anything added to to_visit is added here at the same time,
        # so a URL can never be crawled twice.
        self.visited = {BASE_URL}
        # How many distinct URLs we've queued per path, e.g. "/report/" -
        # defends against crawler traps like infinite ?page=N pagination.
        self.path_visit_counts = {}
        # (url, cookie) pairs observed while rendering, for Layer 2 to scan
        # later - collected here since only this layer renders pages.
        self.observed_cookies = []
        # url -> the `source` it was first enqueued with (e.g.
        # "rendered-dom", "js/css-reference"), for the manifest's
        # discovered_via column.
        self.discovery_source = {BASE_URL: "seed"}

    # -- the visited hashset ------------------------------------------------

    def enqueue(self, url, base, source):
        """Resolve `url` against `base` and add it to the frontier, unless
        we've already seen it, it's not a same-origin http(s) URL, or its
        path has already hit MAX_URLS_PER_PATH distinct query variants."""
        resolved = normalize_url(url, base)
        if not resolved or not resolved.startswith("http"):
            return
        if not same_origin(resolved, BASE_URL):
            return
        if resolved in self.visited:
            return

        path = path_of(resolved)
        count = self.path_visit_counts.get(path, 0)
        if count >= MAX_URLS_PER_PATH:
            return
        self.path_visit_counts[path] = count + 1

        self.visited.add(resolved)
        self.to_visit.append(resolved)
        self.discovery_source[resolved] = source

    # -- persistence ----------------------------------------------------

    def save_raw(self, url, body: bytes):
        h = hashlib.sha1(url.encode()).hexdigest()[:16]
        path = RAW_DIR / h
        try:
            path.write_bytes(body)
        except Exception:
            pass
        return str(path)

    # -- discovery from a fetched body --------------------------------------

    def discover_js_css_references(self, url, body: bytes):
        try:
            text = body.decode("utf-8", errors="ignore")
        except Exception:
            return
        for ref in find_js_css_references(text):
            self.enqueue(ref, url, "js/css-reference")

    def discover_meta_refresh(self, url, body: bytes):
        try:
            html = body.decode("utf-8", errors="ignore")
        except Exception:
            return
        for ref in find_meta_refresh_references(html):
            self.enqueue(ref, url, "meta-refresh")

    # -- fetching + cheap regex scan -----------------------------------------

    def fetch_url(self, request_ctx, url, source):
        """Fetch `url` as raw bytes (no rendering), record it, run the
        cheap body/header password regex, and discover any JS/CSS-embedded
        references. Returns (response, body, content_type) or None on
        request failure."""
        try:
            resp = request_ctx.get(url, timeout=REQUEST_TIMEOUT_MS)
        except Exception as e:
            self.report.add_manifest_row(url, "ERROR", str(e), 0, source, "")
            return None

        try:
            body = resp.body()
        except Exception:
            body = b""

        content_type = resp.headers.get("content-type", "")
        raw_path = self.save_raw(url, body)
        self.report.add_manifest_row(url, resp.status, content_type, len(body), source, raw_path)

        self.report.add_password_hits(url, body, "body")
        header_blob = json.dumps(dict(resp.headers)).encode(errors="ignore")
        self.report.add_password_hits(url, header_blob, "headers")

        # Resolve relative references against resp.url (post-redirect), not
        # the requested url - a redirected resource's own relative
        # imports/url(...)/meta-refresh must resolve against where it
        # actually lives.
        is_html = looks_like_html(resp.status, content_type)
        if is_script_or_style(content_type, url) or is_html:
            # Run on HTML bodies too, not just external .js/.css files, so
            # inline <script> redirects (window.location = "...", etc.)
            # get caught even when nothing links to them as an <a>/href.
            self.discover_js_css_references(resp.url, body)
        if is_html:
            self.discover_meta_refresh(resp.url, body)

        return resp, body, content_type

    # -- rendering with a real browser ---------------------------------------

    def discover_dom_links(self, page):
        # Resolve relative links against page.url (the URL actually loaded,
        # after any redirects) rather than the URL we requested - otherwise
        # a redirected page's relative hrefs resolve to the wrong location.
        base_url = page.url

        try:
            hrefs = page.eval_on_selector_all(DOM_LINK_SELECTOR, DOM_LINK_EXTRACT_JS)
        except Exception:
            hrefs = []
        for href in hrefs:
            self.enqueue(href, base_url, "rendered-dom")

        try:
            html = page.content()
        except Exception:
            html = ""
        for ref in find_html_attribute_references(html):
            self.enqueue(ref, base_url, "html-attr-sweep")

    def discover_network_responses(self, responses, page_url):
        """Queue up any same-origin sub-resource the browser actually
        requested while rendering the page (scripts, XHR/fetch, images...)."""
        for response in responses:
            if same_origin(response.url, BASE_URL):
                self.enqueue(response.url, page_url, "network-response")

    def scan_rendered_dom(self, page):
        """Regex-scan the post-render DOM (not just the raw pre-JS response
        body fetch_url() already scanned) for a password. The homepage's
        own script removes a rules <li> after load - proof this site can
        inject/mutate content via JS that never appears in the raw HTML
        source, so a password could be injected the same way and would be
        invisible to a raw-body-only scan."""
        try:
            html = page.content()
        except Exception:
            return
        self.report.add_password_hits(page.url, html.encode(errors="ignore"), "rendered-dom")

    def observe_cookies(self, browser_ctx, url):
        try:
            cookies = browser_ctx.cookies()
        except Exception:
            return
        for cookie in cookies:
            self.observed_cookies.append((url, cookie))

    def render_and_extract(self, browser_ctx, url):
        page = browser_ctx.new_page()
        responses_seen = []

        def on_response(response):
            responses_seen.append(response)

        # Playwright wraps whatever we pass here and needs to attach an
        # attribute to it, so it must be a plain function - list.append is a
        # built-in method and doesn't support that.
        page.on("response", on_response)

        try:
            page.goto(url, wait_until="networkidle", timeout=REQUEST_TIMEOUT_MS)
        except Exception as e:
            print(f"  [render-error] {url}: {e}")
            page.close()
            return

        self.observe_cookies(browser_ctx, url)
        self.discover_dom_links(page)
        self.discover_network_responses(responses_seen, page.url)
        self.scan_rendered_dom(page)

        page.close()

    # -- entry point ----------------------------------------------------

    def run(self, browser_ctx):
        request_ctx = browser_ctx.request

        while self.to_visit and not self.report.found_all_passwords():
            url = self.to_visit.pop(0)
            print(f"[visit] ({self.report.password_count()}/{TARGET_PASSWORD_COUNT}) {url}")

            # A 403 here (e.g. the geo-gated /status/eu-region/, served only
            # to German IPs) is recorded like any other status; it is not
            # retried, since the block is on the real source IP. Re-running
            # from a German egress turns it into a 200, and state.py re-queues it.
            fetched = self.fetch_url(request_ctx, url, self.discovery_source.get(url, "queue"))
            if fetched is None:
                continue

            resp, _body, content_type = fetched
            if looks_like_html(resp.status, content_type):
                self.render_and_extract(browser_ctx, url)


class CookieScanLayer:
    """Layer 2: scan cookies Layer 1 observed while rendering pages, for
    passwords hidden in cookie values."""

    name = "Layer 2: Cookie Scan"

    def __init__(self, report):
        self.report = report

    def run(self, observed_cookies):
        for url, cookie in observed_cookies:
            if self.report.found_all_passwords():
                return
            print(f"[cookie-scan] ({self.report.password_count()}/{TARGET_PASSWORD_COUNT}) {url} ({cookie.get('name')})")
            blob = json.dumps(cookie).encode(errors="ignore")
            self.report.add_password_hits(url, blob, f"cookie:{cookie.get('name')}")


class ImageScanLayer:
    """Layer 3: decode every image Layer 1 already fetched and inspect its
    EXIF tags (the top-level IFD plus the Exif/GPS/Interop sub-IFDs, e.g.
    tag 37510 UserComment, none of which Pillow's getexif() alone
    surfaces), PNG text chunks, and any XMP packet / Photoshop APP13-IPTC
    block (a metadata channel entirely separate from EXIF/PNG-text that
    needs its own raw-byte search). A bare 16-hex-char value with no
    VISUALPING{} wrapper (e.g. a JPEG comment) is only a guess at the
    password shape, not a match - it's surfaced as a lead
    (crawl_output/leads.txt) for manual review, never counted as a find."""

    name = "Layer 3: Image Metadata Scan"

    # IFD pointer tags - where UserComment/GPS/Interop tags actually live;
    # img.getexif() alone only returns the top-level IFD, not these.
    SUB_IFD_TAGS = [(0x8769, "Exif"), (0x8825, "GPS"), (0xA005, "Interop")]
    USER_COMMENT_TAG = 37510

    def __init__(self, report):
        self.report = report

    def run(self):
        try:
            from PIL import Image
            from PIL.ExifTags import TAGS, GPSTAGS
        except ImportError:
            return

        # No found_all_passwords() early-exit here: this layer can produce
        # lower-confidence "candidate" hits (wrapped bare hex), which must
        # never pre-empt scanning the rest of the images just because they
        # happened to satisfy the count first - always scan every image
        # once this layer is needed at all, so Layers 4/5 get a complete,
        # trustworthy picture instead of an arbitrary partial one.
        for row in self.report.manifest_rows:
            if not is_image(row["content_type"]):
                continue
            print(f"[image-scan] ({self.report.password_count()}/{TARGET_PASSWORD_COUNT}) {row['url']}")
            self._scan_one(row["url"], row["raw_path"], Image, TAGS, GPSTAGS)

    def _report_metadata_value(self, url, tag, value: bytes, where: str):
        self.report.add_password_hits(url, value, where)
        candidate = wrap_bare_hex_candidate(value)
        if candidate is not None:
            # A bare hex value with no VISUALPING{} wrapper is only a
            # guess, not a match - surface it as a lead for manual review,
            # but never count it toward found_all_passwords().
            self.report.add_lead(url, candidate, where)

    def _scan_one(self, url, raw_path, Image, TAGS, GPSTAGS):
        try:
            body = Path(raw_path).read_bytes()
            img = Image.open(io.BytesIO(body))
        except Exception:
            return

        sub_ifd_tag_ids = {tag_id for tag_id, _ in self.SUB_IFD_TAGS}
        exif = img.getexif() or {}
        for tag_id, value in exif.items():
            if tag_id in sub_ifd_tag_ids:
                continue
            tag = TAGS.get(tag_id, tag_id)
            self._report_metadata_value(url, tag, str(value).encode(errors="ignore"), f"exif:{tag}")

        for ifd_tag, ifd_name in self.SUB_IFD_TAGS:
            try:
                sub_ifd = exif.get_ifd(ifd_tag) or {}
            except Exception:
                sub_ifd = {}
            names = GPSTAGS if ifd_name == "GPS" else TAGS
            for tag_id, value in sub_ifd.items():
                tag = names.get(tag_id, tag_id)
                if ifd_name == "Exif" and tag_id == self.USER_COMMENT_TAG and isinstance(value, bytes):
                    value = decode_exif_user_comment(value)
                else:
                    value = value if isinstance(value, bytes) else str(value).encode(errors="ignore")
                self._report_metadata_value(url, tag, value, f"{ifd_name.lower()}:{tag}")

        # PNG text chunks / other info dict (comment, description, etc.)
        for key, value in (img.info or {}).items():
            blob = value if isinstance(value, bytes) else str(value).encode(errors="ignore")
            self._report_metadata_value(url, key, blob, f"image-info:{key}")

        # XMP packet / Photoshop APP13-IPTC block - a metadata channel
        # entirely separate from EXIF/PNG-text that Pillow's getexif()/
        # img.info never surface, so it needs its own raw-byte search.
        xmp_iptc = find_xmp_iptc_blob(body)
        if xmp_iptc is not None:
            self._report_metadata_value(url, "xmp/iptc", xmp_iptc, "xmp-iptc")


class JSCharCodeScanLayer:
    """Layer 4: replay JS/CSS bodies Layer 1 already fetched and look for
    numeric char-code array literals (the shape used by
    String.fromCharCode.apply(null, [...]) to assemble a string at runtime),
    decoding each and checking for a password - a plain body regex can never
    catch this since the literal string never appears in the source."""

    name = "Layer 4: JS Char-code Decode Scan"

    def __init__(self, report):
        self.report = report

    def run(self):
        # No found_all_passwords() early-exit: this layer only ever
        # produces confirmed hits (no candidate-wrapping), so it should
        # always run to completion once needed, rather than being cut
        # short by a lower-confidence candidate hit from Layer 3.
        for row in self.report.manifest_rows:
            if not is_script_or_style(row["content_type"], row["url"]):
                continue
            print(f"[charcode-scan] ({self.report.password_count()}/{TARGET_PASSWORD_COUNT}) {row['url']}")
            self._scan_one(row["url"], row["raw_path"])

    def _scan_one(self, url, raw_path):
        try:
            body = Path(raw_path).read_bytes()
        except Exception:
            return
        for pw in find_charcode_passwords(body):
            self.report.add_password_hits(url, pw.encode(), "js-charcode-array")


class ImageOCRLayer:
    """Layer 5: the most expensive check, so it runs last - decode every
    image Layer 1 already fetched and OCR its pixels. Catches passwords
    drawn as text directly into the image with no EXIF/PNG-text metadata
    trace at all (so Layer 3 can never find them)."""

    name = "Layer 5: Image OCR Scan"

    # Restrict tesseract to exactly the characters VISUALPING{<hex>} can
    # contain. Without this, default OCR reliably misreads a hex '1' as
    # letter 'l' in this font (e.g. "e1c2..." -> "elc2..."), which then
    # fails to match PASSWORD_RE since 'l' isn't a valid hex digit - a
    # whitelist removes the ambiguity instead of trying to correct for it
    # after the fact.
    TESSERACT_CONFIG = "--psm 7 -c tessedit_char_whitelist=VISUALPNG{}0123456789abcdef"

    def __init__(self, report):
        self.report = report

    def run(self):
        try:
            from PIL import Image
            import pytesseract
        except ImportError:
            return

        # No found_all_passwords() early-exit, for the same reason as
        # Layer 4: this layer always runs to completion once needed, so a
        # lower-confidence Layer 3 candidate hit can never prevent it from
        # scanning every image.
        for row in self.report.manifest_rows:
            if not is_image(row["content_type"]):
                continue
            print(f"[ocr-scan] ({self.report.password_count()}/{TARGET_PASSWORD_COUNT}) {row['url']}")
            self._scan_one(row["url"], row["raw_path"], Image, pytesseract)

    def _scan_one(self, url, raw_path, Image, pytesseract):
        try:
            body = Path(raw_path).read_bytes()
            img = Image.open(io.BytesIO(body))
            text = pytesseract.image_to_string(img, config=self.TESSERACT_CONFIG)
        except Exception:
            return
        self.report.add_password_hits(url, text.encode(errors="ignore"), "ocr")
