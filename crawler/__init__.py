"""
VisualPing take-home crawler.

Starting from the homepage, discover every page and resource a real browser
would load and scan all of it (not just visible page text) for strings
matching VISUALPING{<16 hex chars>}. Discovery + scanning run as five
cost-ordered layers - cheapest first, each later layer running only if
passwords are still missing: FetchAndDiscover, CookieScan, ImageScan,
JSCharCodeScan, ImageOCR (see layers.py for what each does).

See README.md for how to run, the full crawl/completeness write-up, and the
per-module layout.
"""

from .engine import Crawler

__all__ = ["Crawler"]
