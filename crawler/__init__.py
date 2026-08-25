"""
VisualPing take-home crawler.

Goal: starting from the homepage, discover every page and every resource a
real browser would load, and scan all of it (not just visible page text) for
strings matching VISUALPING{<16 hex chars>}.

Run it with `python3 main.py` from the project root, after `pip install -r
requirements.txt` and creating a `.env` (see `.env.example`) with BASE_URL,
CRAWLER_USERNAME, CRAWLER_PASSWORD. Layer 5 (OCR) additionally needs the
`tesseract` binary on PATH (e.g. `brew install tesseract`) - it degrades to
a no-op if unavailable, same as Layers 3/4 do if Pillow isn't installed.


How I crawled the whole site
----------------------------
The crawl is driven by a real headless browser (Playwright/Chromium), not
plain requests + BeautifulSoup, for two reasons:
  - Some navigation only exists in the DOM after JavaScript runs (links
    inserted client-side, routed content) - a static HTML fetch never sees
    them. The task even warns: "not every link is an <a> tag in the source."
  - Passwords are not guaranteed to sit in rendered page text. They can hide
    in JS/CSS source (sometimes only as a runtime-decoded char-code array),
    HTTP response headers, cookies, or inside images - in EXIF/text-chunk
    metadata, or drawn into the pixels with no metadata trace at all.

Discovery + scanning run as five cost-ordered layers, cheapest first, so a
later (more expensive) layer only runs if passwords are still missing (see
layers.py for the detail of each):

  Layer 1 - FetchAndDiscover: BFS over same-origin URLs from the homepage.
    It owns *all* link discovery, from every channel a browser would use -
    not just <a href>, but rendered-DOM links after JS, href/src in raw
    HTML, JS/CSS references (import / url() / fetch / ...), and every
    sub-resource the browser itself requested while rendering. Each fetched
    body + headers is regex-scanned immediately (the cheapest check).
  Layer 2 - CookieScan:   cookies observed while rendering.     (no new requests)
  Layer 3 - ImageScan:    image EXIF + PNG text-chunk metadata. (no new requests)
  Layer 4 - JSCharCodeScan: decode String.fromCharCode arrays in JS/CSS. (no new requests)
  Layer 5 - ImageOCR:     OCR image pixels; most expensive, so last. (no new requests)

Layers 2-5 only replay bytes Layer 1 already fetched, so they add no crawl
cost - they just look at that same evidence in new ways.


How I'd know the crawl was complete
-----------------------------------
"Complete" means Layer 1's frontier is empty: a full pass in which every
discovery channel above produced zero *new* same-origin URLs. Because
discovery covers the non-<a> channels (rendered DOM, JS/CSS references,
network sub-resources), an empty frontier genuinely means "a browser could
not click or load its way to any page we haven't already fetched" - not just
"no more <a> tags." There is no page-count cap; the visited hashset is what
makes the crawl finite, so nothing is ever dropped for hitting a limit.

The one deliberate guard is a per-path cap (MAX_URLS_PER_PATH) on infinite
query-string traps like /report/?page=N, which generate unbounded distinct
URLs of the same template page - sampled, not chased forever.

Completeness is auditable after the fact: every fetched URL is logged to
crawl_output/manifest.csv with its status, content-type, bytes, and how it
was discovered. Every 200 was scanned by all applicable layers; the only
non-200 is the geo-gated page below.

Caveat - the geo-gated page: /status/eu-region/ returns 403 unless the
request comes from a German (DE) IP (its body says "This page is only
visible to Germany region. Your IP is from Canada."). It holds a password,
so the crawl is only truly complete when run from a German egress, e.g.
behind a VPN. A previously-403'd URL is re-queued on the next run (see
state.py), so finishing it just means re-running from Germany - no
FRESH_CRAWL needed.


Resuming: unless the FRESH_CRAWL env var is set, startup loads a previous
run's manifest.csv/passwords.txt/state.json back in (see state.py and
CrawlReport.load_manifest/load_passwords), so a rerun only fetches URLs it
hasn't already cached and only reports passwords it hasn't already found -
and since Layers 3-5 read purely from the cached manifest/raw bytes, rerunning
after a detection-logic change finds new hits without re-crawling at all.

Everything found is written to ./crawl_output/ for evidence:
  - manifest.csv       one row per URL fetched: status, content-type, bytes, source
  - passwords.txt      deduped passwords found, with which URL(s) they came from
  - raw/               raw bytes of every fetched resource, sha1-named
  - state.json          frontier state (visited/to_visit/observed cookies), for resuming

Package layout:
  - config.py    environment variables, tunables, shared regex/selector constants
  - urls.py      URL resolution/classification (pure functions, no state)
  - scanning.py  password/reference extraction from response bodies (pure functions)
  - report.py    CrawlReport: records findings, loads/writes crawl_output/, prints the summary
  - state.py     frontier state persistence (crawl_output/state.json), for resuming
  - layers.py    one class per layer: FetchAndDiscoverLayer, CookieScanLayer,
                 ImageScanLayer, JSCharCodeScanLayer, ImageOCRLayer
  - engine.py    Crawler: runs the five layers in order against BASE_URL
"""

from .engine import Crawler

__all__ = ["Crawler"]
