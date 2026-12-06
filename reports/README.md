# The AI Data Security Report

A monthly, methods-open report on where AI pipelines actually leak data. Measured, not guessed: every number is produced by open-source scripts with fixed seeds (in this repository), on synthetic data, and can be reproduced on your machine.

| # | Issue | PDF |
|---|---|---|
| 1 | **Your AI's Privacy Filter Speaks American. It Missed 1 in 3 Australian IDs.** (July 2026) | [Download](AI-Data-Security-Report-01-2026-07.pdf) |
| 2 | **We Asked an AI Database to Delete 100 Patients. All 100 Were Still There.** (August 2026) | [Download](AI-Data-Security-Report-02-2026-08.pdf) |
| 3 | **We Audited Five Voice-AI Platforms. Three Document Recording On by Default. Four Quick-Starts Never Mention Retention.** (September 2026) | [Download](AI-Data-Security-Report-03-2026-09.pdf) |
| 4 | **What Redaction Left Behind in 200 Synthetic Patient Calls.** After a simulated redaction, in the spoken-form transcripts, 60 of the 80 scripted calls that held a complete fake-invoice kit still held it under RAGLeakGuard 0.1.1 (tested source installation); 0 of 80 under Presidio default. Counts of what remained, so lower is better. (October 2026) | [Download](AI-Data-Security-Report-04-2026-10.pdf) |
| 5 | **The Landmine in the Agents You Ship.** 14 kits. None of their scored pages mentions screening input for personal data before storage or embedding. In two builds, each store kept all 2,000 synthetic clinic notes exactly as supplied. We scored 21 pages as read on 29 November 2026. (November 2026) | [Download](AI-Data-Security-Report-05-2026-11.pdf) |

**Issue #2 evidence:** `findings/src/chroma_erasure.py` reproduces every figure on chromadb 1.5.9 with a fixed seed and fully synthetic data; the pinned environment is `tools/requirements-chroma.txt`, and the raw results for all three tagged runs are in `findings/`. Rerun, from the repository root:

    python -m venv reports/tools/chromaenv
    reports/tools/chromaenv/Scripts/python.exe -m pip install -r reports/tools/requirements-chroma.txt
    reports/tools/chromaenv/Scripts/python.exe reports/findings/src/chroma_erasure.py

(On macOS, substitute `reports/tools/chromaenv/bin/python`.) Findings were disclosed upstream before publication: [chroma-core/chroma#7662](https://github.com/chroma-core/chroma/issues/7662).

**Issue #3 evidence:** `findings/src/voice_transcripts.py` reproduces every scan and memory figure with a fixed seed on 200 scripted calls from synthetic patients (roster `findings/src/voice_roster_2026-09.json`, derived from the public Synthea generator); the pinned environment is `tools/requirements-voice.txt`, and the raw results for all three tagged runs are in `findings/`. The retention-defaults audit is `findings/PLATFORM-POSTURE-MATRIX.md`: every cell carries the vendor's page, the verbatim sentence and the date it was read, and rows are appended, never rewritten, when a vendor's documentation changes. The data package and verification log are in `findings/FINDINGS-2026-09.md`. Rerun, from the repository root:

    python -m venv reports/tools/voiceenv
    reports/tools/voiceenv/Scripts/python.exe -m pip install -r reports/tools/requirements-voice.txt
    reports/tools/voiceenv/Scripts/python.exe reports/findings/src/voice_transcripts.py

(On macOS, substitute `reports/tools/voiceenv/bin/python`.) Vendor defaults are dated 14 September 2026 and change; the matrix is re-verified quarterly.

**Issue #4 evidence:** `findings/src/scam_kit.py` re-runs the measurement: the 2,000 synthetic clinic notes of Issue #2 and the 200 scripted calls of Issue #3 (both generators imported unchanged, seeds `20260801` and `20260914`) scanned by four configurations (Microsoft Presidio stock defaults; Presidio with its Australian recognisers on; RAGLeakGuard 0.1.1 default and `--locale au`, from source commit `47dedfe`), every finding at or above 0.4 masked, and what each record still showed counted per record. Two pinned environments are required (`tools/requirements-scamkit.txt` for the script and the Presidio pair; `tools/requirements-rlg.txt` for the RAGLeakGuard worker `findings/src/rlg_scan_worker.py`, built from this package's `detect` extra); the script probes the RAGLeakGuard environment and stops if it is outside the package's pins. Raw results for all three tagged runs are in `findings/` (`scamkit-2026-10-v2-raw*.json`, the measured artifacts; `scamkit-2026-10-raw*.json`, the first version, kept for the record). The six files are metadata-redacted publication copies of the measured artifacts: two environment fields that held machine-local paths (`environment.ragleakguard_mode.python`, `environment.ragleakguard.venv`) read `<LOCAL_VENV>` placeholders; every measurement, synthetic sample, version, measured commit, timestamp and configuration field is as measured, checked by a recursive comparison with the originals (SHA-256 of the published files in the findings package header). Regression checks: `findings/src/test_scam_kit.py` (23 checks). The data package and verification log are in `findings/FINDINGS-2026-10.md`. Rerun, from the repository root, Python 3.12:

    py -3.12 -m venv reports/tools/scamenv
    reports/tools/scamenv/Scripts/python.exe -m pip install -r reports/tools/requirements-scamkit.txt
    git worktree add ../RAGLeakGuard-measured 47dedfe5c6adb1134372f0f810e9a7dca4b9d8d0
    py -3.12 -m venv reports/tools/rlgenv
    reports/tools/rlgenv/Scripts/python.exe -m pip install -e "../RAGLeakGuard-measured[detect]"
    reports/tools/rlgenv/Scripts/python.exe -m pip install -r reports/tools/requirements-rlg.txt
    reports/tools/scamenv/Scripts/python.exe reports/findings/src/scam_kit.py run4
    reports/tools/scamenv/Scripts/python.exe -m unittest reports/findings/src/test_scam_kit.py

(On macOS substitute `python3.12 -m venv` and `.../bin/python`.) The worktree holds the product at the measured commit `47dedfe5c6adb1134372f0f810e9a7dca4b9d8d0`; that commit predates these scripts, so the product is installed from a worktree rather than checked out in place. The script records the commit it scanned with. All counts are synthetic exposure measurements on scripted fixtures with a simulated redaction; the comparison is between configured pipelines, not a product ranking, and the report names this tool's own gaps (the Medicare pattern, spoken-form numbers).

**Issue #5 evidence:** a document audit and an own run. *The audit:* `findings/src/kit_audit.py` scored 14 kits for building AI agents against five questions. The kit list and the pool it was chosen from are in `findings/src/kit_audit_kits_2026-11.json`, the answers with the verbatim quote behind each are in `findings/src/kit_audit_scores_2026-11.json`, and the tally is `findings/kitaudit-2026-11-raw.json`. 21 pages were scored for the 14 kits, as read on 2026-11-29; an answer records what the scored page said that day, not what a product can do. The saved copies of those third-party pages are not published: `findings/kit-audit-pages-2026-11/index.json` carries each page's address, access time and SHA-256, the short quotes are in the score file, and `findings/src/reopen_pages.py` opens the 21 scored pages and the two linked pages as they are today and compares each with its recorded hash. The audit's capture, verify and tally steps read the saved copies, so they cannot be rerun from this repository. *The own run:* `findings/src/kit_run.py` follows the documented storage steps of two of the kits (Chroma's "Getting Started" and LlamaIndex's "Starter Tutorial (Using Local LLMs)"; listings in `findings/src/kits/`, each with its differences from the page listed) on the 2,000 synthetic clinic notes of Issue #2 (generator imported unchanged, seed `20260801`), reads back what each store holds and scans it with the two Issue #4 scanner environments. The two builds are not a sample of the 14. The kits were installed unpinned, as their pages instruct; the versions that resolved on 2026-11-29 are frozen in `tools/requirements-kit-chroma.txt` and `tools/requirements-kit-llamaindex.txt`. Raw results are in `findings/`: three kept runs (`kitrun-2026-11-raw*.json`), three scan-only reruns of 2026-11-30 (`kitscan-2026-11-raw*.json`) and an earlier set of three runs, kept for the record and used for no figure (`kitrun-2026-11-attempt1-raw*.json`). The ten artifacts are publication copies of the measured files: nine are byte-identical, and in the audit tally three metadata fields that named a private planning file or the author by her first name are reworded, checked by a recursive comparison with the original (SHA-256 of the published files in the findings package header). *The check of the report's section 6:* `findings/src/find_in_store.py` (standard library only) searches a folder you name for one exact text; `findings/src/find_in_store_demo.py` builds a three-note demonstration store to try it on. Regression checks: `findings/src/test_kit_run.py` (19 checks). The data package and verification log are in `findings/FINDINGS-2026-11.md`, with the full commands for the own run (two kit environments outside the repository and a local Ollama). What runs from the repository root with any Python 3.10+:

    python reports/findings/src/reopen_pages.py
    python -m unittest reports/findings/src/test_kit_run.py
    python reports/findings/src/find_in_store.py <folder your agent's store writes to> "<the text to look for>"

All notes are synthetic. Third-party pages change: `reopen_pages.py` reports which of them differ today from the copy read on 2026-11-29.

**Historical issue #1 evidence:** `scripts/benchmark.py` used 280 labelled identifiers and 28 US/AU format variants; `scripts/clinic_eval.py` used a 100-record synthetic clinic store and the then-current Chroma connector. The released result is tied to its historical source snapshot and does not establish current connector availability or safety. Direct local Chroma scanning is now disabled. All fixture data is synthetic; see [benchmark reproducibility](../docs/BENCHMARK_REPRODUCIBILITY.md).

Author: Wen-Chia "Belle" Chang · Agenvana
