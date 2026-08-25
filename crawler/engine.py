"""Crawler: runs the five scanning layers (see layers.py) against BASE_URL
in cost order, stopping early the moment every password is found. See
crawler/__init__.py for the full strategy write-up.

Unless FRESH_CRAWL is set, a previous run's crawl_output/ (manifest.csv,
passwords.txt, state.json) is loaded back in first, so a rerun doesn't
re-fetch URLs or re-find passwords it already has - it only does new work:
continuing an unfinished frontier, or replaying already-cached bytes
through improved detection logic in Layers 3-5.
"""

from playwright.sync_api import sync_playwright

from .config import (
    USERNAME,
    PASSWORD,
    OUT_DIR,
    RAW_DIR,
    TARGET_PASSWORD_COUNT,
    FRESH_CRAWL,
)
from .report import CrawlReport
from .state import load_state, write_state
from .layers import (
    FetchAndDiscoverLayer,
    CookieScanLayer,
    ImageScanLayer,
    JSCharCodeScanLayer,
    ImageOCRLayer,
)


class Crawler:
    def __init__(self):
        OUT_DIR.mkdir(exist_ok=True)
        RAW_DIR.mkdir(exist_ok=True)

        self.report = CrawlReport()
        self.fetch_layer = FetchAndDiscoverLayer(self.report)
        self.cookie_layer = CookieScanLayer(self.report)
        self.image_layer = ImageScanLayer(self.report)
        self.charcode_layer = JSCharCodeScanLayer(self.report)
        self.ocr_layer = ImageOCRLayer(self.report)

        if FRESH_CRAWL:
            print("[fresh] FRESH_CRAWL set, ignoring any cached crawl_output/")
        else:
            self.report.load_manifest()
            self.report.load_passwords()
            load_state(self.fetch_layer, self.report.manifest_rows)
            if self.report.manifest_rows:
                print(
                    f"[resume] loaded {len(self.report.manifest_rows)} cached URLs, "
                    f"{self.report.password_count()} known passwords, "
                    f"{len(self.fetch_layer.to_visit)} still queued"
                )

    def crawl(self):
        with sync_playwright() as pw:
            browser = pw.chromium.launch()
            browser_ctx = browser.new_context(
                http_credentials={"username": USERNAME, "password": PASSWORD},
                ignore_https_errors=True,
            )

            # Run the layers cheapest-first, stopping as soon as every
            # password has already been found instead of always running
            # every layer. Layers 1-2 only ever produce confirmed hits, so
            # it's safe to stop right after either of them. Layers 3-5 can
            # produce lower-confidence "candidate" hits (Layer 3's wrapped
            # bare hex) - once any of them is needed at all, run all three
            # to completion as a group instead of stopping between them,
            # so a candidate hit found early can never pre-empt a more
            # confident layer (4 or 5) from running at all.
            confirmed_layers = [
                (self.fetch_layer, lambda: self.fetch_layer.run(browser_ctx)),
                (self.cookie_layer, lambda: self.cookie_layer.run(self.fetch_layer.observed_cookies)),
            ]
            replay_layers = [
                (self.image_layer, lambda: self.image_layer.run()),
                (self.charcode_layer, lambda: self.charcode_layer.run()),
                (self.ocr_layer, lambda: self.ocr_layer.run()),
            ]
            for layer, run_layer in confirmed_layers:
                print(f"\n=== {layer.name} ===")
                run_layer()
                if self.report.found_all_passwords():
                    break
            else:
                for layer, run_layer in replay_layers:
                    print(f"\n=== {layer.name} ===")
                    run_layer()

            if self.report.found_all_passwords():
                print(f"\n[stop] found all {TARGET_PASSWORD_COUNT} passwords, stopping early")
            elif not self.fetch_layer.to_visit:
                print("\n[stop] frontier exhausted, whole site visited, all layers run")
                # /status/eu-region/ 403s unless the request comes from a
                # German (DE) IP - re-run from a German egress (e.g. a VPN)
                # to fetch it and any password it holds.
                print(
                    "[hint] http://54.214.7.161/status/eu-region/ returned 403 "
                    "(geo-gated to Germany). Re-run from a German IP (e.g. a VPN) "
                    "to fetch it and any password it holds."
                )

            browser.close()

        write_state(self.fetch_layer)
        self.report.write(visited_count=len(self.fetch_layer.visited))
