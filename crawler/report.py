"""CrawlReport: owns everything found during a crawl (manifest rows +
password hits) and knows how to write it out to ./crawl_output/ for evidence
and print a run summary. The Crawler records into this; it never touches
the output files directly.
"""

import csv

from .config import OUT_DIR, MANIFEST_FILE, PASSWORDS_FILE, LEADS_FILE, TARGET_PASSWORD_COUNT, DECOY_PASSWORD
from .scanning import find_passwords


class CrawlReport:
    def __init__(self):
        self.manifest_rows = []
        self.passwords = {}  # password -> set of "url (where found)" strings
        # Unconfirmed leads (e.g. a bare 16-hex value with no VISUALPING{}
        # wrapper) - surfaced for manual review but never counted as a find.
        self.leads = []

    def add_manifest_row(self, url, status, content_type, nbytes, source, raw_path):
        self.manifest_rows.append(
            {
                "url": url,
                "status": status,
                "content_type": content_type,
                "bytes": nbytes,
                "discovered_via": source,
                "raw_path": raw_path,
            }
        )

    def add_password_hits(self, url, data: bytes, where: str):
        for pw in find_passwords(data):
            self.passwords.setdefault(pw, set()).add(f"{url} ({where})")
            print(f"  [FOUND] {pw}  <-  {url} ({where})")

    def add_lead(self, url, value: bytes, where: str):
        note = f"{value.decode(errors='ignore')}  <-  {url} ({where})"
        self.leads.append(note)
        print(f"  [lead] {note}  (no VISUALPING{{}} wrapper - not counted)")

    def password_count(self) -> int:
        return len(self.passwords)

    def found_all_passwords(self) -> bool:
        return self.password_count() >= TARGET_PASSWORD_COUNT

    def load_manifest(self):
        """Load a previous run's manifest.csv, if any, into manifest_rows -
        this alone is what lets Layers 3-5 (which only read manifest_rows +
        the cached raw/ bytes) run again without re-crawling anything."""
        if not MANIFEST_FILE.exists():
            return
        with open(MANIFEST_FILE, newline="") as f:
            for row in csv.DictReader(f):
                row["bytes"] = int(row["bytes"]) if row.get("bytes") else 0
                self.manifest_rows.append(row)

    def load_passwords(self):
        """Load a previous run's passwords.txt, if any, into self.passwords
        so already-confirmed passwords carry over instead of needing to be
        re-found every run. The decoy is skipped defensively even though it
        should never have been written in the first place, and so is any
        password whose only source(s) are candidate hits (an older run may
        have written some before candidates stopped being counted) - those
        aren't confirmed matches and shouldn't silently start counting
        toward found_all_passwords() just because they're on disk."""
        if not PASSWORDS_FILE.exists():
            return
        decoy = DECOY_PASSWORD.decode()
        from_prefix = "    from: "
        loaded = {}
        current_pw = None
        with open(PASSWORDS_FILE) as f:
            for line in f:
                line = line.rstrip("\n")
                if not line:
                    continue
                if line.startswith(from_prefix):
                    if current_pw is not None:
                        loaded.setdefault(current_pw, set()).add(line[len(from_prefix):])
                    continue
                current_pw = None if line == decoy else line
        for pw, sources in loaded.items():
            if any("(candidate:" not in s for s in sources):
                self.passwords[pw] = sources

    def write_manifest(self):
        with open(OUT_DIR / "manifest.csv", "w", newline="") as f:
            writer = csv.DictWriter(
                f, fieldnames=["url", "status", "content_type", "bytes", "discovered_via", "raw_path"]
            )
            writer.writeheader()
            for row in self.manifest_rows:
                writer.writerow(row)

    def write_passwords(self):
        with open(PASSWORDS_FILE, "w") as f:
            for pw, sources in sorted(self.passwords.items()):
                f.write(f"{pw}\n")
                for source in sorted(sources):
                    f.write(f"    from: {source}\n")

    def write_leads(self):
        with open(LEADS_FILE, "w") as f:
            for note in self.leads:
                f.write(f"{note}\n")

    def print_summary(self, visited_count: int):
        print("\n=== SUMMARY ===")
        print(f"URLs visited: {visited_count}")
        print(f"Passwords found: {self.password_count()} / {TARGET_PASSWORD_COUNT}")
        for pw in sorted(self.passwords):
            print(f"  {pw}")
        if self.leads:
            print(f"Unconfirmed leads (not counted, see crawl_output/leads.txt): {len(self.leads)}")

    def write(self, visited_count: int):
        self.write_manifest()
        self.write_passwords()
        self.write_leads()
        self.print_summary(visited_count)
