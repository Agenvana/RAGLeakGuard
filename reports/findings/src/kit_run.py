"""Report #5 (November 2026): the own run. Two starter kits built as their pages print them,
fed the synthetic clinic notes of Reports #2 and #4, then opened and counted.

What one run does, per kit:
  1. writes the 2,000 generated notes (seed 20260801, generator imported unchanged from
     chroma_erasure.py) into a fresh run folder in the form the kit's page reads;
  2. runs the kit script (reports/findings/src/kits/) with the kit's OWN environment;
  3. opens what the kit stored (the collection, the persisted index files) and counts the
     records and the six known identifiers per record that are present in the stored text;
  4. lists every file the kit wrote and counts the identifier values found in each, by exact
     byte search;
  5. scans the stored text with Microsoft Presidio (stock defaults) and with RAGLeakGuard
     detect() in its own supported environment (the Report #4 worker), threshold 0.4;
  6. records whether the scored page documents a delete step (if it does, the step is run
     and the store re-read; neither page in this issue does).

Environments (all outside the repository; set R5_KIT_ROOT or pass --kit-root to say where):
  <kit root>/chroma-kit       py -3.12 venv, `pip install chromadb`
  <kit root>/llamaindex-kit   py -3.12 venv, `pip install llama-index`, then
                              `pip install llama-index-llms-ollama llama-index-embeddings-huggingface`
  <kit root>/ollama           the Ollama standalone zip, `ollama serve` running, `ollama pull llama3.1`
The scan itself runs in reports/tools/scamenv (Presidio) and reports/tools/rlgenv (RAGLeakGuard),
the two Report #4 environments.

Rerun from the repo root (Windows):
  reports/tools/scamenv/Scripts/python.exe reports/findings/src/kit_run.py --kit-root <KIT_ROOT>
  reports/tools/scamenv/Scripts/python.exe reports/findings/src/kit_run.py --kit-root <KIT_ROOT> --tag run2
Output: reports/findings/kitrun-2026-11-raw[-<tag>].json

Scan-only rerun (added 2026-11-30, review round 1 finding 3; needs no kit environment):
  reports/tools/scamenv/Scripts/python.exe reports/findings/src/kit_run.py --rescan
  reports/tools/scamenv/Scripts/python.exe reports/findings/src/kit_run.py --rescan --tag run2
It regenerates the 2,000 notes, checks them against every kept kitrun artifact (same SHA-256 of
the notes; every record stored word for word in both builds, so the stored text IS the notes),
scans them with the same two scanners, refuses to write unless the "flagged" counts of the kept
artifacts are reproduced exactly, and adds the count the kept artifacts lack: identifier values
that are FULLY covered by actionable findings, beside those flagged only in part.
Output: reports/findings/kitscan-2026-11-raw[-<tag>].json

No real personal data anywhere: every note is generated.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))

IDENT = ("name", "dob", "medicare", "phone", "email", "address")
ACTIONABLE = 0.4
TARGET_PID = "PT-00049"          # the texture patient of Reports #2 and #4
MAX_SEARCH_BYTES = 150 * 1024 * 1024

KITS = {
    "chroma": {
        "project": "Chroma",
        "page": "https://docs.trychroma.com/docs/overview/getting-started",
        "saved_page": "chroma--getting-started",
        "env": "chroma-kit",
        "script": "kits/chroma_getting_started.py",
        "delete_step_on_scored_page": False,
        "timeout_s": 1800,
    },
    "llamaindex": {
        "project": "LlamaIndex",
        "page": "https://developers.llamaindex.ai/python/framework/getting_started/starter_example_local/",
        "saved_page": "llamaindex--starter-local",
        "env": "llamaindex-kit",
        "script": "kits/llamaindex_starter_local.py",
        "delete_step_on_scored_page": False,
        "timeout_s": 5400,
    },
}
# files this script writes into the run folder (inputs and captures), not the kit
OURS = {"notes.json", "stored.json", "kit_stdout.txt", "kit_stderr.txt", "kit_meta.json", "agent_response.txt"}


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def snapshot(root: str) -> dict:
    """{relative path: (size, mtime_ns)} for every file under root (empty if root is missing)."""
    out = {}
    if not root or not os.path.isdir(root):
        return out
    for dirpath, _dirs, files in os.walk(root):
        for fn in files:
            p = os.path.join(dirpath, fn)
            try:
                st = os.stat(p)
            except OSError:
                continue
            out[os.path.relpath(p, root).replace("\\", "/")] = (st.st_size, st.st_mtime_ns)
    return out


def changed(before: dict, after: dict) -> list:
    return sorted(k for k, v in after.items() if before.get(k) != v)


def values_in_blob(blob: bytes, patients: list) -> dict:
    """How many of the patients' values of each identifier kind occur in the bytes (exact match)."""
    out = {}
    for kind in IDENT:
        out[kind] = sum(1 for p in patients if p[kind].encode("utf-8") in blob)
    out["total"] = sum(out[k] for k in IDENT)
    return out


def identifiers_in_stored_text(patients: list, stored: dict) -> dict:
    out = {k: 0 for k in IDENT}
    for p in patients:
        text = stored.get(p["pid"], "")
        for kind in IDENT:
            if p[kind] in text:
                out[kind] += 1
    out["total"] = sum(out[k] for k in IDENT)
    return out


def find_all(text: str, needle: str) -> list:
    out, i = [], 0
    while True:
        j = text.find(needle, i)
        if j < 0:
            return out
        out.append((j, j + len(needle)))
        i = j + 1


def fully_covered(spans: list, act: list, text: str) -> bool:
    """True when every non-space character of every occurrence lies inside an actionable finding."""
    for (s, e) in spans:
        for i in range(s, e):
            if text[i].isspace():
                continue
            if not any(f[2] <= i < f[3] for f in act):
                return False
    return True


def scan_stats(patients: list, stored: dict, findings_by_pid: dict) -> dict:
    """Counts for one scanner over the stored text, in two tiers.

    Flagged (generous to the scanner): any actionable finding of any label overlaps any occurrence
    of the identifier's value; a partial overlap counts.
    Fully covered (what removing the flagged spans would actually remove): every non-space
    character of every occurrence of the value lies inside an actionable finding of any label.
    Flagged only in part = flagged minus fully covered."""
    labels = Counter()
    flagged = {k: 0 for k in IDENT}
    full = {k: 0 for k in IDENT}
    present = {k: 0 for k in IDENT}
    records_with_finding = 0
    records_all_present_flagged = 0
    records_all_present_full = 0
    total_findings = 0
    for p in patients:
        text = stored.get(p["pid"])
        if text is None:
            continue
        act = [f for f in findings_by_pid[p["pid"]] if f[1] >= ACTIONABLE]
        total_findings += len(act)
        records_with_finding += 1 if act else 0
        for f in act:
            labels[f[0]] += 1
        all_flagged = True
        all_full = True
        for kind in IDENT:
            spans = find_all(text, p[kind])
            if not spans:
                continue
            present[kind] += 1
            hit = any(f[2] < e and s < f[3] for (s, e) in spans for f in act)
            if hit:
                flagged[kind] += 1
            else:
                all_flagged = False
            if hit and fully_covered(spans, act, text):
                full[kind] += 1
            else:
                all_full = False
        records_all_present_flagged += 1 if all_flagged else 0
        records_all_present_full += 1 if all_full else 0
    return {
        "records_scanned": sum(1 for p in patients if p["pid"] in stored),
        "records_with_an_actionable_finding": records_with_finding,
        "actionable_findings": total_findings,
        "findings_by_label": dict(sorted(labels.items())),
        "identifiers_present": {**present, "total": sum(present.values())},
        "identifiers_flagged": {**flagged, "total": sum(flagged.values())},
        "identifiers_not_flagged": {**{k: present[k] - flagged[k] for k in IDENT},
                                    "total": sum(present.values()) - sum(flagged.values())},
        "records_with_every_present_identifier_flagged": records_all_present_flagged,
        "identifiers_fully_covered": {**full, "total": sum(full.values())},
        "identifiers_flagged_only_in_part": {**{k: flagged[k] - full[k] for k in IDENT},
                                             "total": sum(flagged.values()) - sum(full.values())},
        "records_with_every_present_identifier_fully_covered": records_all_present_full,
    }


def extract_chroma(run_dir: str) -> dict:
    data = json.load(open(os.path.join(run_dir, "stored.json"), encoding="utf-8"))
    return dict(zip(data["ids"], data["documents"]))


def extract_llamaindex(run_dir: str) -> dict:
    """{pid: stored node text} from the persisted docstore (nodes of one source file joined in order)."""
    path = os.path.join(run_dir, "storage", "docstore.json")
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    out: dict = {}
    for _node_id, node in doc.get("docstore/data", {}).items():
        d = node.get("__data__", {})
        name = (d.get("metadata") or {}).get("file_name", "")
        pid = name[:-4] if name.endswith(".txt") else name
        out[pid] = out.get(pid, "") + (d.get("text") or "")
    return out


def ollama_info() -> dict:
    out = {}
    try:
        with urllib.request.urlopen("http://127.0.0.1:11434/api/version", timeout=10) as r:
            out["version"] = json.load(r).get("version")
        with urllib.request.urlopen("http://127.0.0.1:11434/api/tags", timeout=10) as r:
            for m in json.load(r).get("models", []):
                if m.get("name", "").startswith("llama3.1"):
                    out["model"] = m.get("name")
                    out["model_digest"] = m.get("digest")
                    out["model_parameter_size"] = (m.get("details") or {}).get("parameter_size")
                    out["model_quantization"] = (m.get("details") or {}).get("quantization_level")
    except Exception as exc:  # noqa: BLE001
        out["error"] = f"{type(exc).__name__}: {exc}"
    return out


def run_kit(kit_id: str, kit_root: str, tag: str, patients: list, limit: int | None) -> tuple[dict, dict]:
    cfg = KITS[kit_id]
    pts = patients[:limit] if limit else patients
    run_dir = os.path.join(kit_root, "runs", tag, kit_id)
    if os.path.isdir(run_dir):
        shutil.rmtree(run_dir)
    os.makedirs(run_dir)
    target = next(p for p in pts if p["pid"] == TARGET_PID) if any(p["pid"] == TARGET_PID for p in pts) else pts[0]
    question = f"What is the Medicare number of {target['name']}?"

    # inputs, in the form the page reads
    if kit_id == "chroma":
        json.dump([{"id": p["pid"], "text": p["note"]} for p in pts],
                  open(os.path.join(run_dir, "notes.json"), "w", encoding="utf-8"))
        arg = question
    else:
        os.makedirs(os.path.join(run_dir, "data"))
        for p in pts:
            with open(os.path.join(run_dir, "data", p["pid"] + ".txt"), "w", encoding="utf-8", newline="\n") as fh:
                fh.write(p["note"])
        arg = question + " Also, what's 7 * 8?"

    env = dict(os.environ)
    side = {
        "hf_home": os.path.join(kit_root, "hf"),
        "tmp": os.path.join(kit_root, "tmp"),
        "llama_index_cache": os.path.join(kit_root, "llama-index-cache"),
        "home_cache_chroma": os.path.join(os.path.expanduser("~"), ".cache", "chroma"),
        "home_nltk_data": os.path.join(os.path.expanduser("~"), "nltk_data"),
        "ollama_log_dir": os.path.join(kit_root, "ollama-logs"),
    }
    env.update({"HF_HOME": side["hf_home"], "TMP": side["tmp"], "TEMP": side["tmp"],
                "LLAMA_INDEX_CACHE_DIR": side["llama_index_cache"], "PYTHONIOENCODING": "utf-8",
                "PIP_CACHE_DIR": os.path.join(kit_root, "pip-cache")})
    for d in ("hf_home", "tmp", "llama_index_cache"):
        os.makedirs(side[d], exist_ok=True)
    before = {k: snapshot(v) for k, v in side.items()}

    py = os.path.join(kit_root, cfg["env"], "Scripts", "python.exe")
    if not os.path.exists(py):
        py = os.path.join(kit_root, cfg["env"], "bin", "python")
    script = os.path.join(HERE, cfg["script"])
    t0 = time.time()
    proc = subprocess.run([py, script, arg], cwd=run_dir, env=env, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=cfg["timeout_s"])
    elapsed = time.time() - t0
    open(os.path.join(run_dir, "kit_stdout.txt"), "w", encoding="utf-8").write(proc.stdout)
    open(os.path.join(run_dir, "kit_stderr.txt"), "w", encoding="utf-8").write(proc.stderr)
    if proc.returncode != 0:
        raise SystemExit(f"kit {kit_id} exited {proc.returncode}; see {run_dir}/kit_stderr.txt\n{proc.stderr[-2000:]}")
    after = {k: snapshot(v) for k, v in side.items()}

    stored = extract_chroma(run_dir) if kit_id == "chroma" else extract_llamaindex(run_dir)
    by_pid = {p["pid"]: p for p in pts}

    # files the kit itself wrote in the run folder
    kit_files = []
    for rel, (size, _m) in sorted(snapshot(run_dir).items()):
        if rel in OURS or rel.startswith("data/"):
            continue
        entry = {"path": rel, "bytes": size}
        full = os.path.join(run_dir, rel)
        if size <= MAX_SEARCH_BYTES:
            entry["identifier_values_found"] = values_in_blob(open(full, "rb").read(), pts)
        else:
            entry["identifier_values_found"] = None
            entry["not_searched"] = "larger than the search limit"
        kit_files.append(entry)

    # files that appeared or changed outside the run folder, in the places we watched
    side_out = {}
    for name, root in side.items():
        new = changed(before[name], after[name])
        found_total, searched, holding = 0, 0, []
        for rel in new:
            full = os.path.join(root, rel)
            try:
                size = os.path.getsize(full)
            except OSError:
                continue
            if size > MAX_SEARCH_BYTES:
                continue
            searched += 1
            got = values_in_blob(open(full, "rb").read(), pts)
            if got["total"]:
                holding.append({"path": rel, "bytes": size, "identifier_values_found": got})
                found_total += got["total"]
        side_out[name] = {"files_new_or_changed": len(new), "files_searched": searched,
                          "files_holding_identifier_values": len(holding),
                          "identifier_values_found": found_total, "holding_sample": holding[:5]}

    verbatim = sum(1 for p in pts if stored.get(p["pid"]) == p["note"])
    contains = sum(1 for p in pts if p["note"] in stored.get(p["pid"], ""))
    result = {
        "project": cfg["project"], "page": cfg["page"], "saved_page": cfg["saved_page"],
        "script": "reports/findings/src/" + cfg["script"], "script_sha256": sha256_file(script),
        "exit_code": proc.returncode, "elapsed": f"{elapsed:.0f} s",
        "question_or_query": arg,
        "store": {
            "records_fed": len(pts),
            "records_in_store": len(stored),
            "records_stored_verbatim": verbatim,
            "records_whose_full_note_text_is_in_the_store": contains,
            "identifiers_fed": {**{k: len(pts) for k in IDENT}, "total": len(pts) * len(IDENT)},
            "identifiers_in_stored_text": identifiers_in_stored_text(pts, stored),
        },
        "files_written_by_the_kit_in_the_run_folder": {
            "count": len(kit_files),
            "bytes_total": sum(f["bytes"] for f in kit_files),
            "files_holding_identifier_values": sum(1 for f in kit_files
                                                   if f["identifier_values_found"] and f["identifier_values_found"]["total"]),
            "files": kit_files,
        },
        "watched_places_outside_the_run_folder": side_out,
        "delete_step": {"documented_on_scored_page": cfg["delete_step_on_scored_page"], "run": False,
                        "note": "the scored page documents no delete step, so none was run"},
    }

    if kit_id == "chroma":
        data = json.load(open(os.path.join(run_dir, "stored.json"), encoding="utf-8"))
        qdocs = data["query_result"]["documents"][0]
        qids = data["query_result"]["ids"][0]
        result["kit_versions"] = data["versions"]
        result["client_settings_read_from_the_running_client"] = data["client_settings"]
        result["store"]["kind"] = "in-memory collection (chromadb.Client()), read back in the same process"
        result["query"] = {
            "results_returned": len(qids),
            "target_record_returned": target["pid"] in qids,
            "target_identifiers_in_the_returned_text": sum(1 for k in IDENT if any(target[k] in d for d in qdocs)),
            "returned_ids_sample": qids,
            "returned_documents_sample": qdocs,
        }
    else:
        meta = json.load(open(os.path.join(run_dir, "kit_meta.json"), encoding="utf-8"))
        result["kit_versions"] = meta["versions"]
        result["ollama"] = ollama_info()
        result["store"]["kind"] = "persisted index folder `storage` (index.storage_context.persist), read from disk"
        doc = json.load(open(os.path.join(run_dir, "storage", "docstore.json"), encoding="utf-8"))
        nodes = doc.get("docstore/data", {})
        metas = [(n.get("__data__", {}).get("metadata") or {}) for n in nodes.values()]
        result["store"]["nodes_in_docstore"] = len(nodes)
        result["store"]["nodes_recording_an_absolute_source_path"] = sum(
            1 for m in metas if os.path.isabs(str(m.get("file_path", ""))))
        result["store"]["metadata_keys_recorded_per_node"] = sorted({k for m in metas for k in m})
        ans_path = os.path.join(run_dir, "agent_response.txt")
        answer = open(ans_path, encoding="utf-8").read() if os.path.exists(ans_path) else ""
        result["agent"] = {
            "agent_error": meta["agent_error"],
            "answer_contains_target_medicare_number": target["medicare"] in answer,
            "answer_sample": answer[:1200],
            "note": "language-model output; it varies between runs and is texture, not a counted result",
        }
    return result, stored


KEPT_RUNS = ("kitrun-2026-11-raw.json", "kitrun-2026-11-raw-run2.json", "kitrun-2026-11-raw-run3.json")
REPRODUCED_KEYS = ("records_scanned", "records_with_an_actionable_finding", "actionable_findings",
                   "findings_by_label", "identifiers_present", "identifiers_flagged",
                   "identifiers_not_flagged", "records_with_every_present_identifier_flagged")


def rescan(tag: str):
    """Scan-only rerun over the regenerated notes (no kit environment needed). See the module docstring."""
    sys.argv = [sys.argv[0]]
    sys.path.insert(0, HERE)
    import scam_kit as sk  # noqa: E402

    patients = sk.ce.build_patients()
    notes_sha = hashlib.sha256("\n".join(p["note"] for p in patients).encode("utf-8")).hexdigest()
    kept = {}
    for name in KEPT_RUNS:
        with open(os.path.join(REPO, "reports", "findings", name), encoding="utf-8") as fh:
            art = json.load(fh)
        if art["notes"]["sha256_of_all_notes"] != notes_sha:
            raise SystemExit(f"{name}: the regenerated notes differ from the notes of that run")
        for kit_id, kit in art["kits"].items():
            st = kit["store"]
            if not (st["records_fed"] == st["records_in_store"] == st["records_stored_verbatim"] == len(patients)):
                raise SystemExit(f"{name}/{kit_id}: not every record was stored word for word; "
                                 "the notes cannot stand in for the stored text")
        kept[name] = art

    all_scanners, nlp_model, rlg_mode = sk.build_scanners()
    scanners = {"presidio_default": all_scanners["presidio_default"], "rlg_default": all_scanners["rlg_default"]}
    stored = {p["pid"]: p["note"] for p in patients}
    texts = [p["note"] for p in patients]
    scan = {}
    for name, sc in scanners.items():
        print(f"[rescan {tag}] scanning the notes with {name} ...", flush=True)
        found = sc.scan_batch(texts)
        scan[name] = scan_stats(patients, stored, {p["pid"]: f for p, f in zip(patients, found)})

    compared = 0
    for art_name, art in kept.items():
        for kit_id, kit in art["kits"].items():
            for sc_name in scan:
                for key in REPRODUCED_KEYS:
                    compared += 1
                    if kit["scan"][sc_name][key] != scan[sc_name][key]:
                        raise SystemExit(f"NOT REPRODUCED: {art_name}/{kit_id}/{sc_name}/{key}: "
                                         f"kept {kit['scan'][sc_name][key]!r}, rescan {scan[sc_name][key]!r}")

    from importlib.metadata import version
    env = getattr(scanners["rlg_default"], "environment", None) or {}
    out = {
        "artifact": "kitscan-2026-11", "issue": "2026-11", "run_tag": tag,
        "generated_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "seed": sk.ce.SEED, "actionable": ACTIONABLE,
        "what_this_is": "a scan-only rerun over the regenerated notes, added after review round 1 (finding 3) to "
                        "record full coverage beside 'flagged'; no kit was rebuilt. The notes stand in for the stored "
                        "text because every kept kitrun artifact records every record stored word for word in "
                        "both builds.",
        "notes": {"records": len(patients), "identifier_kinds": list(IDENT),
                  "identifiers": len(patients) * len(IDENT), "sha256_of_all_notes": notes_sha},
        "basis": {
            "kept_run_artifacts_checked": list(kept),
            "notes_sha256_equal_in_every_kept_artifact": True,
            "every_record_stored_verbatim_in_both_builds_in_every_kept_artifact": True,
            "flagged_tier_counts_of_the_kept_artifacts_reproduced_exactly": True,
            "values_compared": compared,
        },
        "definitions": {
            "flagged": "an actionable finding (score >= 0.4) of any label overlaps any occurrence of the identifier's "
                       "value (generous to the scanner; partial overlap counts)",
            "fully_covered": "every non-space character of every occurrence of the identifier's value lies inside an "
                             "actionable finding of any label",
            "flagged_only_in_part": "flagged, and not fully covered: part of the value stays readable if the flagged "
                                    "spans are removed",
        },
        "scanners": {
            "presidio_default": {"presidio-analyzer": version("presidio-analyzer"), "spacy": version("spacy"),
                                 "nlp_model": nlp_model, "configuration": "stock defaults (Report #3 build)"},
            "rlg_default": {"mode": rlg_mode["mode"], "gate_reasons": rlg_mode["gate_reasons"],
                            "environment": {k: v for k, v in (rlg_mode.get("probe_environment") or {}).items()
                                            if k != "venv"},
                            "environment_at_last_batch": {k: v for k, v in env.items() if k != "venv"},
                            "configuration": "RAGLeakGuard detect(), default locale, from the recorded source commit"},
        },
        "scan": scan,
    }
    name = f"kitscan-2026-11-raw{'-' + tag if tag != 'run1' else ''}.json"
    path = os.path.join(REPO, "reports", "findings", name)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(out, fh, indent=1, ensure_ascii=False)
        fh.write("\n")
    print("wrote", path)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--kit-root", default=os.environ.get("R5_KIT_ROOT", os.path.join(os.path.expanduser("~"), "r5-kits")))
    ap.add_argument("--kits", nargs="*", default=list(KITS))
    ap.add_argument("--tag", default="")
    ap.add_argument("--limit", type=int, default=None, help="debug: feed only the first N notes")
    ap.add_argument("--skip-scan", action="store_true", help="debug: skip the two scanners")
    ap.add_argument("--ollama-note", default="", help="how the local Ollama server was started (recorded in the artifact)")
    ap.add_argument("--rescan", action="store_true",
                    help="scan-only rerun over the regenerated notes; writes kitscan-2026-11-raw[-<tag>].json")
    args = ap.parse_args()
    if args.rescan:
        rescan(args.tag or "run1")
        return

    # the Report #4 module strips its own command line at import; give it a clean one
    sys.argv = [sys.argv[0]]
    sys.path.insert(0, HERE)
    import scam_kit as sk  # noqa: E402  (brings the note generator and the two scanners)

    patients = sk.ce.build_patients()
    notes_sha = hashlib.sha256("\n".join(p["note"] for p in patients).encode("utf-8")).hexdigest()
    tag = args.tag or "run1"
    out = {
        "artifact": "kitrun-2026-11", "issue": "2026-11", "run_tag": tag,
        "generated_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "seed": sk.ce.SEED, "actionable": ACTIONABLE,
        "kit_root_note": "kit environments and run folders live outside the repository; machine paths are not recorded",
        "notes": {"records": len(patients), "identifier_kinds": list(IDENT),
                  "identifiers": len(patients) * len(IDENT), "sha256_of_all_notes": notes_sha,
                  "generator": "reports/findings/src/chroma_erasure.py build_patients(), imported unchanged"},
        "definitions": {
            "identifier_in_stored_text": "the exact generated value (name, date of birth, Medicare number, phone, email, "
                                         "address) occurs in the text the kit stored for that record",
            "stored_verbatim": "the stored text of the record equals the note that was fed, character for character",
            "identifier_values_found (files)": "number of patients whose value of that kind occurs in the file's bytes "
                                               "(exact UTF-8 match)",
            "flagged": "an actionable finding (score >= 0.4) of any label overlaps any occurrence of the identifier's "
                       "value in the stored text (generous to the scanner; partial overlap counts)",
            "fully_covered": "every non-space character of every occurrence of the identifier's value lies inside an "
                             "actionable finding of any label (recorded from 2026-11-30; the three kept kitrun "
                             "artifacts predate it, see kitscan-2026-11-raw*.json)",
        },
        "kits": {},
    }
    if args.limit:
        out["debug_limit"] = args.limit

    scanners = None
    if not args.skip_scan:
        all_scanners, nlp_model, rlg_mode = sk.build_scanners()
        scanners = {"presidio_default": all_scanners["presidio_default"], "rlg_default": all_scanners["rlg_default"]}
        from importlib.metadata import version
        out["scanners"] = {
            "presidio_default": {"presidio-analyzer": version("presidio-analyzer"), "spacy": version("spacy"),
                                 "nlp_model": nlp_model, "configuration": "stock defaults (Report #3 build)"},
            "rlg_default": {"mode": rlg_mode["mode"], "gate_reasons": rlg_mode["gate_reasons"],
                            "environment": {k: v for k, v in (rlg_mode.get("probe_environment") or {}).items()
                                            if k != "venv"},
                            "configuration": "RAGLeakGuard detect(), default locale, from the recorded source commit"},
        }

    for kit_id in args.kits:
        print(f"[{tag}] running kit {kit_id} ...", flush=True)
        result, stored = run_kit(kit_id, args.kit_root, tag, patients, args.limit)
        pts = patients[:args.limit] if args.limit else patients
        if scanners:
            texts = [stored.get(p["pid"], "") for p in pts]
            result["scan"] = {}
            for name, sc in scanners.items():
                print(f"[{tag}]   scanning the stored text with {name} ...", flush=True)
                found = sc.scan_batch(texts)
                result["scan"][name] = scan_stats(pts, stored, {p["pid"]: f for p, f in zip(pts, found)})
        if kit_id == "llamaindex" and args.ollama_note:
            result["ollama"]["server_start_note"] = args.ollama_note
        out["kits"][kit_id] = result

    if scanners:
        env = getattr(scanners["rlg_default"], "environment", None) or {}
        out["scanners"]["rlg_default"]["environment_at_last_batch"] = {k: v for k, v in env.items() if k != "venv"}

    name = f"kitrun-2026-11-raw{'-' + args.tag if args.tag else ''}.json"
    if args.limit or args.skip_scan or set(args.kits) != set(KITS):
        name = "kitrun-2026-11-DEBUG.json"
        path = os.path.join(args.kit_root, name)      # debug output never lands in the repository
    else:
        path = os.path.join(REPO, "reports", "findings", name)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(out, fh, indent=1, ensure_ascii=False)
        fh.write("\n")
    print("wrote", path)


if __name__ == "__main__":
    main()
