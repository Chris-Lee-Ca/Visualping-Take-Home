#!/usr/bin/env python3
"""Entry point. See crawler/__init__.py for the full strategy write-up.

Usage:
    pip install -r requirements.txt
    cp .env.example .env   # fill in BASE_URL / CRAWLER_USERNAME / CRAWLER_PASSWORD
    python3 main.py

    # Reruns resume from ./crawl_output/ by default (no re-fetching, no
    # re-finding already-known passwords). For a genuine from-scratch
    # recrawl instead:
    FRESH_CRAWL=1 python3 main.py
"""

from crawler import Crawler

if __name__ == "__main__":
    Crawler().crawl()
