"""Frontier state persistence: lets a rerun pick up where the last one left
off instead of re-crawling from BASE_URL every time.

FetchAndDiscoverLayer's visited/to_visit/path_visit_counts/observed_cookies
only ever lived in memory before this - load_state()/write_state() round-trip
them through crawl_output/state.json. If state.json doesn't exist yet but a
manifest.csv from an older run does, the state is derived from the manifest
instead (visited = every URL we have a manifest row for, to_visit = empty,
since a manifest only exists once a crawl has run to completion or been
interrupted after writing it).
"""

import json

from .config import BASE_URL, STATE_FILE


def load_state(fetch_layer, manifest_rows):
    # A state.json that exists but is empty/corrupt (e.g. from a run that
    # was killed mid-write) must still fall through to the manifest-derived
    # branch below, not silently leave the frontier empty.
    loaded = False
    if STATE_FILE.exists():
        try:
            data = json.loads(STATE_FILE.read_text())
        except (json.JSONDecodeError, OSError):
            data = None
        if data is not None:
            fetch_layer.visited = set(data.get("visited", [BASE_URL]))
            fetch_layer.to_visit = data.get("to_visit", [])
            fetch_layer.path_visit_counts = data.get("path_visit_counts", {})
            fetch_layer.observed_cookies = [
                (url, cookie) for url, cookie in data.get("observed_cookies", [])
            ]
            loaded = True

    if not loaded and manifest_rows:
        from .urls import path_of

        fetch_layer.visited = {row["url"] for row in manifest_rows} | {BASE_URL}
        fetch_layer.to_visit = []
        counts = {}
        for row in manifest_rows:
            path = path_of(row["url"])
            counts[path] = counts.get(path, 0) + 1
        fetch_layer.path_visit_counts = counts

    if manifest_rows:
        # Whether state came from state.json or was just derived from the
        # manifest above, a row with a non-2xx status (403 blocked, ERROR,
        # etc.) shouldn't be treated as permanently done - re-queue it (if
        # not already queued) so a resumed run retries it. This is what lets
        # the geo-gated /status/eu-region/ (403 from a non-German IP) be
        # picked up automatically on a later run made from a German egress,
        # without a full FRESH_CRAWL.
        def succeeded(row):
            try:
                return 200 <= int(row["status"]) < 300
            except (KeyError, ValueError, TypeError):
                return False

        queued = set(fetch_layer.to_visit)
        for row in manifest_rows:
            if not succeeded(row) and row["url"] not in queued:
                fetch_layer.to_visit.append(row["url"])
                queued.add(row["url"])


def write_state(fetch_layer):
    STATE_FILE.write_text(
        json.dumps(
            {
                "visited": sorted(fetch_layer.visited),
                "to_visit": fetch_layer.to_visit,
                "path_visit_counts": fetch_layer.path_visit_counts,
                "observed_cookies": [list(pair) for pair in fetch_layer.observed_cookies],
            }
        )
    )
