"""Re-open the scored or linked pages of the November 2026 starter-kit audit and compare each
with the copy saved on the day it was read. Report #5 (pages move, so they are re-opened before quoting).

It uses the audit's own fetcher and text extraction (kit_audit.fetch, kit_audit.extract), hashes
the extracted text and compares the hash with the one recorded in the index of saved copies. For a
page that differs it prints the changed lines. It writes nothing: the copies of 2026-11-29 are the
evidence and are never overwritten. They are third-party pages and are not published; the public
repository carries their index (reports/findings/kit-audit-pages-2026-11/index.json), so here a page
that differs is reported without its changed lines.

Run from the repository root:

    python reports/findings/src/reopen_pages.py

Earlier runs: 2026-11-30 at 11:19 UTC and at 15:38 UTC,
22 of 23 identical both times; the one that differed changed only its own "last updated" line.
"""
import datetime as dt
import difflib
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kit_audit as ka  # noqa: E402


def main():
    index = json.load(open(ka.PAGES / "index.json", encoding="utf-8"))
    print("start", dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    same = total = 0
    for page_id, entry in index.items():
        if not entry.get("scored_or_linked"):
            continue
        total += 1
        try:
            status, final, body = ka.fetch(entry["url"])
        except Exception as error:  # a page that cannot be opened is reported, not skipped silently
            print(f"ERROR {page_id}  {type(error).__name__}: {error}")
            continue
        _container, _title, text = ka.extract(body.decode("utf-8", "replace"))
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        if digest == entry["sha256_text"]:
            same += 1
            moved = final if final != entry["final_url"] else ""
            print(f"SAME  {page_id}  {status}  {moved}")
        else:
            saved = ka.PAGES / f"{page_id}.txt"
            if not saved.exists():  # the saved copies are not published
                print(f"DIFF  {page_id}  {status}  final={final}  (saved copy not published; changed lines not shown)")
                continue
            old = saved.read_text(encoding="utf-8").splitlines()
            new = text.splitlines()
            changed = [line for line in difflib.unified_diff(old, new, lineterm="", n=0)
                       if line[:1] in "+-" and line[:3] not in ("+++", "---")]
            print(f"DIFF  {page_id}  {status}  final={final}  changed lines: {len(changed)}")
            for line in changed[:12]:
                print("      ", line[:200])
    print("end", dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
          f"{same} of {total} identical")


if __name__ == "__main__":
    main()
