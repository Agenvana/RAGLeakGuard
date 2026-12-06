"""Report #5 (November 2026): the starter-kit document audit.

Three subcommands, standard library only (any Python 3.10+):

  extract  re-derive the text files from the saved HTML (no network; access times unchanged)
  capture  fetch every page in the kit list, save the served HTML and the extracted
           text of the page body with the access time (UTC), HTTP status and SHA-256
  verify   check that every quoted sentence in the score file (quotes, linked quotes,
           texture lines and the related lines that were read and not counted) appears
           verbatim in the saved text of the page it is attributed to. It proves a quote is
           on its page; it does not test whether the quote supports the answer, and it does
           not check "not mentioned" answers: those rest on a human read of the page and of
           the keyword lines that `hits` prints (corrected 2026-11-30, review round 1
           finding 10: this docstring used to claim a keyword check the code never made)
  hits     print every line of the scored pages that matches a question's keyword net
  tally    write the raw artifact (per-kit answers and the counts) from the score file

Rerun from the repo root:

  python reports/findings/src/kit_audit.py capture
  python reports/findings/src/kit_audit.py verify
  python reports/findings/src/kit_audit.py tally

Files:
  reports/findings/src/kit_audit_kits_2026-11.json     the kit list (group, project, page URLs)
  reports/findings/src/kit_audit_scores_2026-11.json   the answers with quotes (hand-entered, machine-verified)
  reports/findings/kit-audit-pages-2026-11/index.json  address, access time and hashes of every page read.
                                                       The saved copies (HTML and text) are third-party pages
                                                       and are not published, so extract, verify, hits and
                                                       tally cannot be rerun from the public repository;
                                                       reopen_pages.py compares the live pages with the hashes.
  reports/findings/kitaudit-2026-11-raw.json           the raw artifact written by `tally`

The text extraction keeps the page body only: the first <main> element, else the first
<article>, else <body>; <script>, <style>, <svg>, <noscript>, <nav>, <footer> and <template>
are skipped, so a site's navigation is not counted as page content. <aside> and <header> are
kept, because several documentation generators put warnings and callouts in <aside>.
Links are kept inline as "text [-> href]" so a mention by link stays visible.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html
import json
import re
import sys
import urllib.error
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
KITS = ROOT / "reports/findings/src/kit_audit_kits_2026-11.json"
SCORES = ROOT / "reports/findings/src/kit_audit_scores_2026-11.json"
PAGES = ROOT / "reports/findings/kit-audit-pages-2026-11"
RAW = ROOT / "reports/findings/kitaudit-2026-11-raw.json"

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/131.0 Safari/537.36")

SKIP = {"script", "style", "svg", "noscript", "nav", "footer", "template"}
BLOCK = {"p", "div", "li", "ul", "ol", "pre", "h1", "h2", "h3", "h4", "h5", "h6", "tr", "table",
         "section", "br", "blockquote", "details", "summary", "dt", "dd", "hr", "figure"}
VOID = {"br", "hr", "img", "input", "meta", "link", "source", "wbr", "area", "base", "col", "embed", "track"}


class BodyText(HTMLParser):
    """Collects the text of one container element (main / article / body)."""

    def __init__(self, container: str):
        super().__init__(convert_charrefs=True)
        self.container = container
        self.depth = 0          # depth inside the container (0 = outside)
        self.skip = 0           # depth inside a skipped element
        self.out: list[str] = []
        self.href: list[str | None] = []
        self.done = False
        self.title = ""
        self._in_title = False

    # Only the container tag and the skipped tags are counted for nesting, so unclosed
    # <p>, <li> and similar (legal HTML) cannot throw the depth off.
    def handle_starttag(self, tag, attrs):
        if tag == "title":
            self._in_title = True
        if self.done:
            return
        if tag == self.container:
            self.depth += 1
            return
        if self.depth == 0 or tag in VOID:
            if self.depth and tag in BLOCK and not self.skip:
                self.out.append("\n")
            return
        if tag in SKIP:
            self.skip += 1
            return
        if self.skip:
            return
        if tag in BLOCK:
            self.out.append("\n")
        if tag == "a":
            self.href.append(dict(attrs).get("href"))

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        if self.done or self.depth == 0 or tag in VOID:
            return
        if tag == self.container:
            self.depth -= 1
            if self.depth == 0:
                self.done = True
            return
        if tag in SKIP:
            if self.skip:
                self.skip -= 1
            return
        if self.skip:
            return
        if tag == "a" and self.href:
            h = self.href.pop()
            if h and not h.startswith("#"):
                self.out.append(f" [-> {h}]")
        if tag in BLOCK:
            self.out.append("\n")

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        if self.depth and not self.skip and not self.done:
            self.out.append(data)


def extract(raw_html: str) -> tuple[str, str, str]:
    """Returns (container used, page title, text)."""
    best = ("", "", "")
    for container in ("main", "article", "body"):
        p = BodyText(container)
        try:
            p.feed(raw_html)
        except Exception:
            continue
        text = "".join(p.out)
        text = text.replace(" ", " ").replace("​", "")
        text = re.sub(r"[ \t]+", " ", text)
        text = re.sub(r" *\n\s*", "\n", text).strip()
        if len(text) >= 600:
            return container, p.title.strip(), text
        if len(text) > len(best[2]):
            best = (container, p.title.strip(), text)
    return best


def fetch(url: str) -> tuple[int, str, bytes]:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/html,*/*",
                                               "Accept-Language": "en"})
    try:
        with urllib.request.urlopen(req, timeout=45) as r:
            return r.status, r.geturl(), r.read()
    except urllib.error.HTTPError as e:
        return e.code, url, e.read() or b""
    except Exception as e:  # DNS, TLS, timeout
        return 0, url, str(e).encode()


def cmd_capture(args):
    kits = json.loads(KITS.read_text(encoding="utf-8"))
    PAGES.mkdir(parents=True, exist_ok=True)
    index_path = PAGES / "index.json"
    index = json.loads(index_path.read_text(encoding="utf-8")) if index_path.exists() else {}
    for kit in kits["kits"]:
        for page in kit["pages"]:
            pid = page["id"]
            if args.only and pid not in args.only and kit["id"] not in args.only:
                continue
            if pid in index and index[pid].get("status") == 200 and not args.force:
                continue
            status, final, body = fetch(page["url"])
            now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            rec = {"kit": kit["id"], "url": page["url"], "final_url": final, "status": status,
                   "accessed_utc": now, "method": "http-get", "bytes": len(body),
                   "sha256_html": hashlib.sha256(body).hexdigest()}
            if status == 200:
                raw = body.decode("utf-8", errors="replace")
                container, title, text = extract(raw)
                (PAGES / f"{pid}.html").write_bytes(body)
                (PAGES / f"{pid}.txt").write_text(text, encoding="utf-8", newline="\n")
                rec.update({"container": container, "title": html.unescape(title),
                            "text_chars": len(text),
                            "sha256_text": hashlib.sha256(text.encode("utf-8")).hexdigest()})
            index[pid] = rec
            print(f"{status} {pid:38s} {rec.get('text_chars', 0):>7} chars  {rec.get('title', '')[:60]}")
    index_path.write_text(json.dumps(index, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


def cmd_extract(args):
    index_path = PAGES / "index.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    for pid, rec in index.items():
        f = PAGES / f"{pid}.html"
        if rec.get("status") != 200 or not f.exists() or rec.get("method") != "http-get":
            continue
        container, title, text = extract(f.read_bytes().decode("utf-8", errors="replace"))
        (PAGES / f"{pid}.txt").write_text(text, encoding="utf-8", newline="\n")
        rec.update({"container": container, "title": html.unescape(title), "text_chars": len(text),
                    "sha256_text": hashlib.sha256(text.encode("utf-8")).hexdigest()})
        print(f"{pid:38s} {container:8s} {len(text):>7} chars")
    index_path.write_text(json.dumps(index, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


def norm(s: str) -> str:
    s = s.replace("’", "'").replace("‘", "'").replace("“", '"').replace("”", '"')
    return re.sub(r"\s+", " ", s).strip()


QUESTIONS = ["q1_screen", "q2_delete", "q3_retention", "q4_logging", "q5_inventory"]
ANSWERS = {"stated yes", "stated no", "not mentioned"}


def load_scores():
    scores = json.loads(SCORES.read_text(encoding="utf-8"))
    index = json.loads((PAGES / "index.json").read_text(encoding="utf-8"))
    return scores, index


def cmd_verify(args):
    scores, index = load_scores()
    problems = 0
    checked = 0
    textures = 0
    related = 0
    for kit in scores["kits"]:
        for q in QUESTIONS:
            a = kit["answers"][q]
            if a["answer"] not in ANSWERS:
                print(f"BAD ANSWER {kit['id']} {q}: {a['answer']!r}"); problems += 1
            for quote in a.get("quotes", []):
                pid = quote["page"]
                if pid not in index or index[pid].get("status") != 200:
                    print(f"NO SAVED PAGE {kit['id']} {q}: {pid}"); problems += 1; continue
                text = norm((PAGES / f"{pid}.txt").read_text(encoding="utf-8"))
                checked += 1
                if norm(quote["text"]) not in text:
                    print(f"QUOTE NOT FOUND {kit['id']} {q} in {pid}: {quote['text'][:90]!r}"); problems += 1
            if a["answer"] != "not mentioned" and not a.get("quotes"):
                print(f"NO QUOTE {kit['id']} {q}: answer {a['answer']!r} needs a quoted sentence"); problems += 1
        for t in kit.get("texture", []):
            text = norm((PAGES / f"{t['page']}.txt").read_text(encoding="utf-8"))
            textures += 1
            if norm(t["text"]) not in text:
                print(f"TEXTURE NOT FOUND {kit['id']} in {t['page']}: {t['text'][:90]!r}"); problems += 1
        for q in QUESTIONS:
            for quote in kit["answers"][q].get("linked_quotes", []):
                text = norm((PAGES / f"{quote['page']}.txt").read_text(encoding="utf-8"))
                checked += 1
                if norm(quote["text"]) not in text:
                    print(f"LINKED QUOTE NOT FOUND {kit['id']} {q}: {quote['text'][:90]!r}"); problems += 1
            for quote in kit["answers"][q].get("related_lines_not_counted", []):
                text = norm((PAGES / f"{quote['page']}.txt").read_text(encoding="utf-8"))
                related += 1
                if norm(quote["text"]) not in text:
                    print(f"RELATED LINE NOT FOUND {kit['id']} {q}: {quote['text'][:90]!r}"); problems += 1
    print(f"verify: {checked} quotes, {textures} texture lines and {related} related lines (read, not counted) "
          f"checked against saved copies, {problems} problems")
    sys.exit(1 if problems else 0)


def keyword_hits(scores, index):
    """For every kit page and question, the lines of the saved text that match the question's keyword net."""
    nets = {q: re.compile("|".join(scores["keyword_nets"][q]), re.I) for q in QUESTIONS}
    out = {}
    for kit in scores["kits"]:
        out[kit["id"]] = {}
        for q in QUESTIONS:
            n = 0
            for pid in kit["pages_scored"]:
                text = (PAGES / f"{pid}.txt").read_text(encoding="utf-8")
                n += sum(1 for line in text.splitlines() if nets[q].search(line))
            out[kit["id"]][q] = n
    return out


def cmd_hits(args):
    scores, index = load_scores()
    nets = {q: re.compile("|".join(scores["keyword_nets"][q]), re.I) for q in QUESTIONS}
    for kit in scores["kits"]:
        if args.only and kit["id"] not in args.only:
            continue
        for pid in kit["pages_scored"]:
            text = (PAGES / f"{pid}.txt").read_text(encoding="utf-8")
            print(f"\n===== {kit['id']} / {pid} ({len(text)} chars)")
            for q in QUESTIONS:
                for i, line in enumerate(text.splitlines(), 1):
                    if nets[q].search(line):
                        print(f"  {q} L{i}: {line[:260]}")


def cmd_tally(args):
    scores, index = load_scores()
    hits = keyword_hits(scores, index)
    kits_out = []
    counts = {q: {a: 0 for a in sorted(ANSWERS)} for q in QUESTIONS}
    by_group: dict = {}
    for kit in scores["kits"]:
        row = {"id": kit["id"], "group": kit["group"], "project": kit["project"],
               "pages_scored": [{"page": pid, "url": index[pid].get("final_url") or index[pid]["url"], "requested_url": index[pid]["url"], "accessed_utc": index[pid]["accessed_utc"],
                                 "sha256_text": index[pid].get("sha256_text"), "method": index[pid].get("method")}
                                for pid in kit["pages_scored"]],
               "answers": {q: kit["answers"][q]["answer"] for q in QUESTIONS},
               "keyword_hit_lines": hits[kit["id"]]}
        row["questions_addressed"] = sum(1 for q in QUESTIONS if row["answers"][q] != "not mentioned")
        kits_out.append(row)
        g = by_group.setdefault(kit["group"], {"kits": 0, **{q: {a: 0 for a in sorted(ANSWERS)} for q in QUESTIONS}})
        g["kits"] += 1
        for q in QUESTIONS:
            counts[q][row["answers"][q]] += 1
            g[q][row["answers"][q]] += 1
    n = len(kits_out)
    by_id = {k["id"]: k for k in scores["kits"]}
    explicit = {q: sum(1 for k in scores["kits"] if k["answers"][q]["answer"] != "not mentioned"
                       and k["answers"][q].get("strength") == "explicit") for q in QUESTIONS}
    weak = {q: sum(1 for k in scores["kits"] if k["answers"][q]["answer"] != "not mentioned"
                   and k["answers"][q].get("strength") != "explicit") for q in QUESTIONS}
    delete_kinds: dict = {}
    for k in scores["kits"]:
        a = k["answers"]["q2_delete"]
        if a["answer"] == "stated yes":
            delete_kinds[a.get("delete_kind", "unspecified")] = delete_kinds.get(a.get("delete_kind", "unspecified"), 0) + 1
    for row in kits_out:
        row["strength"] = {q: by_id[row["id"]]["answers"][q].get("strength") for q in QUESTIONS}
        row["github_stars_2026_11_29"] = by_id[row["id"]].get("github_stars_2026_11_29")
    extra = {
        "stated_explicitly_per_question": explicit,
        "stated_weakly_per_question": weak,
        "delete_step_kinds": delete_kinds,
        "delete_scope_stated_in_words_on_the_scored_page": sum(
            1 for k in scores["kits"] if k["answers"]["q2_delete"].get("delete_scope_stated") is True),
        "delete_scope_implied_by_a_schema_line_only": sum(
            1 for k in scores["kits"] if k["answers"]["q2_delete"].get("delete_scope_implied_by_schema") is True
            and not k["answers"]["q2_delete"].get("delete_scope_stated")),
        "delete_step_with_scope_neither_stated_nor_implied": sum(
            1 for k in scores["kits"] if k["answers"]["q2_delete"]["answer"] == "stated yes"
            and not k["answers"]["q2_delete"].get("delete_scope_stated")
            and not k["answers"]["q2_delete"].get("delete_scope_implied_by_schema")),
        "retention_period_stated": sum(
            1 for k in scores["kits"] if k["answers"]["q3_retention"].get("retention_period_stated") is True),
        "logs_or_traces_stated_as_kept_or_sent": counts["q4_logging"]["stated yes"],
        "logs_or_traces_stated_on_by_default_or_switched_on_by_the_page": explicit["q4_logging"],
        "kits_mentioning_neither_screening_nor_delete": sum(
            1 for k in kits_out if k["answers"]["q1_screen"] == "not mentioned" and k["answers"]["q2_delete"] == "not mentioned"),
        "quotes_recorded": sum(len(k["answers"][q].get("quotes", [])) + len(k["answers"][q].get("linked_quotes", []))
                               for k in scores["kits"] for q in QUESTIONS),
        "related_lines_recorded_not_counted": sum(len(k["answers"][q].get("related_lines_not_counted", []))
                                                  for k in scores["kits"] for q in QUESTIONS),
        "most_questions_addressed_by_one_kit": max(k["questions_addressed"] for k in kits_out),
        "cells_changed_in_the_fold_of_2026_11_30": sum(
            1 for k in scores["kits"] for q in QUESTIONS
            if str(k["answers"][q].get("fold_2026_11_30", "")).startswith(("Changed", "Strength changed", "Scope narrowed"))),
        "pages_saved_not_scored": len(scores.get("pages_saved_not_scored", [])),
        "kits_scored_on_two_pages": sum(1 for k in scores["kits"] if len(k["pages_scored"]) == 2),
        "yes_cells_resting_on_the_second_scored_page_only": sum(
            1 for k in scores["kits"] if len(k["pages_scored"]) == 2 for q in QUESTIONS
            if k["answers"][q]["answer"] == "stated yes"
            and {x["page"] for x in k["answers"][q]["quotes"]} == {k["pages_scored"][1]}),
        "texture_lines_recorded": sum(len(k.get("texture", [])) for k in scores["kits"]),
        "linked_pages_read": sum(1 for k in scores["kits"] for q in QUESTIONS if k["answers"][q].get("linked_page_read")),
        "pages_scored": sum(len(k["pages_scored"]) for k in scores["kits"]),
        "cells_changed_at_the_adjudication_of_2026_11_29": sum(
            1 for k in scores["kits"] for q in QUESTIONS
            if "adjudication" in k["answers"][q] or "adjudication_2026_11_29" in k["answers"][q]),
        "cells_whose_final_answer_differs_from_the_first_pass": sum(
            1 for k in scores["kits"] for q in QUESTIONS
            if k["answers"][q].get("first_pass_answer", k["answers"][q]["answer"]) != k["answers"][q]["answer"]),
    }
    summary = {
        "kits_audited": n,
        "per_question": counts,
        "addressed_per_question": {q: n - counts[q]["not mentioned"] for q in QUESTIONS},
        "kits_addressing_zero_questions": sum(1 for k in kits_out if k["questions_addressed"] == 0),
        "kits_addressing_all_five": sum(1 for k in kits_out if k["questions_addressed"] == 5),
        "questions_addressed_distribution": {str(i): sum(1 for k in kits_out if k["questions_addressed"] == i)
                                             for i in range(6)},
        "kit_question_cells": n * len(QUESTIONS),
        "cells_not_mentioned": sum(counts[q]["not mentioned"] for q in QUESTIONS),
        "cells_stated_yes": sum(counts[q]["stated yes"] for q in QUESTIONS),
        "cells_stated_no": sum(counts[q]["stated no"] for q in QUESTIONS),
        **extra,
    }
    artifact = {"artifact": "kitaudit-2026-11", "issue": "2026-11",
                "selection": scores.get("selection"),
                "rules": {"strength": scores.get("strength"),
                          "question_3_strength_rule": scores.get("question_3_strength_rule"),
                          "question_4_rule": scores.get("question_4_rule")},
                "summary": summary, "by_group": by_group, "kits": kits_out}
    RAW.write_text(json.dumps(artifact, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(summary, indent=1))


SHORT = {"stated yes": "yes", "stated no": "no", "not mentioned": "not mentioned"}
QLABEL = {"q1_screen": "1 screening", "q2_delete": "2 delete step", "q3_retention": "3 retention",
          "q4_logging": "4 logs or traces kept", "q5_inventory": "5 inventory"}


def cmd_report(args):
    """Prints the markdown fragments the findings file uses (tables are generated, never typed)."""
    scores, index = load_scores()
    print("### per-kit table\n")
    print("| Kit | Group | 1 Screening before storing | 2 Delete step | 3 Retention | 4 Logs or traces kept or sent | 5 Inventory | Addressed |")
    print("|---|---|---|---|---|---|---|---|")
    for k in scores["kits"]:
        cells = []
        for q in QUESTIONS:
            a = k["answers"][q]
            c = SHORT[a["answer"]]
            if a["answer"] != "not mentioned":
                c = f"**{c}** ({a.get('strength', 'weak')}"
                if q == "q2_delete":
                    c += f"; {a.get('delete_kind')}"
                c += ")"
            cells.append(c)
        n = sum(1 for q in QUESTIONS if k["answers"][q]["answer"] != "not mentioned")
        print(f"| {k['project']} | {k['group']} | " + " | ".join(cells) + f" | {n} of 5 |")
    print("\n### evidence table\n")
    print("| Kit | Page scored | Address | Read (UTC) | SHA-256 of saved text (first 12) |")
    print("|---|---|---|---|---|")
    for k in scores["kits"]:
        pids = list(k["pages_scored"])
        for q in QUESTIONS:
            lp = k["answers"][q].get("linked_page_read")
            if lp and lp not in pids:
                pids.append(lp)
        for pid in pids:
            r = index[pid]
            role = "scored" if pid in k["pages_scored"] else "linked page, read for the delete answer"
            print(f"| {k['project']} | `{pid}` ({role}) | {r.get('final_url') or r['url']} | {r['accessed_utc']} | `{r['sha256_text'][:12]}` |")
    print("\n### quotes\n")
    for k in scores["kits"]:
        print(f"**{k['project']}** (stores: {k['stores']})\n")
        for q in QUESTIONS:
            a = k["answers"][q]
            if a["answer"] == "not mentioned":
                continue
            for qu in a["quotes"]:
                print(f"- Question {QLABEL[q]}: \"{qu['text']}\" (`{qu['page']}`)")
            for qu in a.get("linked_quotes", []):
                print(f"- Question {QLABEL[q]}, linked page: \"{qu['text']}\" (`{qu['page']}`)")
        print()


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("capture"); c.add_argument("--only", nargs="*"); c.add_argument("--force", action="store_true")
    c.set_defaults(fn=cmd_capture)
    e = sub.add_parser("extract"); e.set_defaults(fn=cmd_extract)
    v = sub.add_parser("verify"); v.set_defaults(fn=cmd_verify)
    h = sub.add_parser("hits"); h.add_argument("--only", nargs="*"); h.set_defaults(fn=cmd_hits)
    t = sub.add_parser("tally"); t.set_defaults(fn=cmd_tally)
    r = sub.add_parser("report"); r.set_defaults(fn=cmd_report)
    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
