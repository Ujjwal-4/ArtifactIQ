# ArtifactIQ Desktop

ArtifactIQ is a native PySide6 forensic workbench. Each case keeps its index, analyst decisions, and hash-linked custody ledger in a local SQLite database. Existing desktop case folders open directly.

## Run on Windows

From the project folder in PowerShell, create the environment once and launch the app.

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py
```

For later launches, run just the last command. Store cases, captures and reports outside the repository. Local evidence and installers are excluded from the public source tree.

## Investigate a case

1. Choose **New Case** or **Open Case**. The investigation dashboard links to case activity, findings, and custody records.
2. Choose **Add Data Source** to index a raw disk image, folder, or individual evidence file. Files and images can receive a SHA-256 baseline at intake. Use the file tree or file views to inspect metadata, hex, text, and allocated or deleted content. **Extract file** recovers a selected readable file to a new destination.
3. Choose **Run Analysis** (Ctrl+R). Parsers cover Windows event logs, SYSTEM and SOFTWARE hives, registry exports, USB setup logs, Chromium and Firefox history, and structured JSON, JSONL, or CSV events. Module warnings appear in **Chain of Custody**. Structured imports accept an array, an object with an `events` array, or event records with `type`, `event_type`, or a Windows event ID. The per-file structured import limit is 64 MiB.
4. Use **Analysis** in the left tree to explore the results.

| View | What you can do |
| --- | --- |
| Timeline | Combine file timestamps and parsed events. Search summaries, event types or paths, filter by source or month, inspect undated artifacts, and export all matching rows to CSV. |
| MITRE ATT&CK | Review technique, severity, counts, and time range. Double-click a technique to inspect supporting artifacts. |
| Event graph | Find an entity or event and follow its relationships. Page through connections, double-click a neighbor to pivot, or inspect its source event. The selector shows up to 500 matches per search. |
| Activity predictions | Inspect rule-triggered hypotheses and candidate follow-up records in the next hour. Each candidate cites its trigger and later record. |
| Predictive branches | Review a ranked investigation question, inspect supporting records, save notes, and mark a lead open, confirmed, dismissed, or inconclusive. Changed supporting evidence reopens the lead for review. |
| Triage & reports | Inspect the heuristic risk score and its calculation. Export HTML or PDF reports, full analysis JSON, findings CSV, a hash manifest, or the custody ledger. |

**Data Source → Acquire Windows evidence** collects the selected category into a fresh folder under the open case. Available categories cover event logs, login activity, SYSTEM/SOFTWARE hives, USB history, Chromium browser history, and file metadata. File metadata covers up to 5,000 files in Desktop, Documents, and Downloads. Each acquisition has a manifest recording copies, hashes and unavailable sources. Access depends on the account running the application.

**Data Source → Verify evidence hashes** rereads evidence with recorded baselines. **Record custody entry** adds an examiner note. **Chain of Custody → Verify chain** checks the linked ledger entries.

The explanation works offline. The optional remote explanation button requires `ARTIFACTIQ_AI_BASE_URL`, `ARTIFACTIQ_AI_API_KEY`, and `ARTIFACTIQ_AI_MODEL`. Using it prompts before sending the case name, derived findings and suggested checks to the configured provider.

## Verification

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py" -v
```

The unit tests use temporary cases. The optional smoke tests below require local disk fixtures in `tests/images/`. Supply `disk_mbr.img` and `ntfs.img` for the UI test and `evidence_win.img` for the analysis test. These images are excluded from Git.

```powershell
.\.venv\Scripts\python.exe tests\smoke_ui.py "$env:TEMP\ArtifactIQ-ui"
.\.venv\Scripts\python.exe tests\smoke_m2.py "$env:TEMP\ArtifactIQ-analysis"
```

### Live system snapshots and physical RAM

Open **Data Source → Acquire Windows evidence**. Choose running processes, RAM usage (total and free physical memory in KiB), services, or TCP connections with owning process IDs. **Run Analysis** adds the snapshot observations to the timeline under **Live snapshots**. Their timestamps indicate when collection began. The combined collection option includes snapshots and artifact sources.

For a full image, choose **Physical RAM image (WinPmem Mini)** and select your compatible Windows WinPmem Mini executable. This runs the external collector under the current account and needs sufficient privileges, compatible driver support, and enough space on the case volume. **Import existing RAM image** preserves an image captured elsewhere. Both workflows store a case-local copy and SHA-256 baseline; the manifest records the collector or input path and acquisition times. Raw image storage and verification are available in this release. Offline reconstruction of processes from image bytes is a separate analysis capability.
