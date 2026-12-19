# ArtifactIQ Desktop

ArtifactIQ is a native PySide6 forensic workbench. Each case keeps its index, analyst decisions, and hash-linked custody ledger in a local SQLite database. The ledger alone checks internal consistency. Keep an independent checkpoint to detect rewritten or truncated history. Existing desktop case folders open directly.

## Install on Windows

1. Open [ArtifactIQ Releases](https://github.com/Ujjwal-4/ArtifactIQ/releases) and check the release notes for the features you need.
2. Download `ArtifactIQ-Setup.exe` from the release assets. Close any running copy of ArtifactIQ before installing.
3. Run the installer for your Windows account and open **ArtifactIQ Desktop** from Start.

The installer includes the Python runtime. WinPmem Mini, Volatility 3 and Sysmon are optional external tools. Existing case evidence stays on your computer. Review the summary before sending anything to an AI provider.

## Try a synthetic investigation

Create a new case, choose **Add Data Source → Evidence file**, select a sample, and choose **Run Analysis**.

| Sample | What to look for |
| --- | --- |
| [Execution checks](examples/execution_checks.json) | In **Activity predictions**, open the Office-launched PowerShell record. Inspect the five linked actions. The routine installer stays out of predictions. |
| [Remote sessions](examples/remote_sessions.json) | Search for `lab-7` in **Activity predictions**. Compare the SSH session with earlier sessions and review the separate RDP example. |

Open **Predictive branches** to compare observations and inspect original records. The **Investigation dashboard** shows which follow-up checks have supporting telemetry.

## Validate a reference image

Choose **Help → Validate reference image**. No open case is required. ArtifactIQ builds an 8 MiB FAT16 image in temporary storage from the two versioned JSON examples, runs normal indexing and analysis, and removes the temporary case. Use **Show Details** for the image digest, differences and individual checks. For a machine-readable result run `python -m artifactiq.validation` from the project directory. A failed check returns a nonzero exit code.

The fixed examples contain **35 records** (8 execution and 27 remote-session records). Reference SHA-256 after normalizing the two input files to LF line endings is `c559a4c7e15f2e4b064016805ec7b873e7aa5352cb1e2d981db49679752cd03c` for the generated image. The check compares filename, UTC second, host, input type, event ID and session ID with multiplicity. It separately checks the image hash, internal custody links and selected execution, SSH and RDP follow-ups. This measures recovery of structured records from one synthetic image. It does not measure general detection accuracy, constitute NIST CFTT certification or establish court acceptance.

## Import external timelines and alerts

Use **Add Data Source → Evidence file** or **Logical folder**, then **Run Analysis**. Try the [three synthetic exports](examples/imports) together. The structured importer recognizes UTF-8 CSV, JSON arrays and JSONL up to 64 MiB per file. Original field values and a one-based export record number remain in artifact details. Case custody records the export digest. The raw evidence stays at its source.

| Interchange format | Supported fields and limits |
| --- | --- |
| [Plaso psort](https://plaso.readthedocs.io/en/latest/sources/user/Using-psort.html) | Dynamic CSV with datetime, timestamp_desc, parser and message. JSON lines with timestamp in Unix microseconds, timestamp_desc and data_type. Use explicit timezone offsets in formatted times. Native .plaso storage is outside this importer. |
| [Zimmerman EvtxECmd](https://github.com/EricZimmerman/evtx) | EventId, TimeCreated, Computer, Channel, Provider and EventRecordId or RecordNumber. Use UTC exports. Zone-less EvtxECmd times are assumed UTC. Payload columns are preserved as exported. Other Zimmerman formats require separate adapters. |
| [Hayabusa](https://github.com/Yamato-Security/hayabusa/blob/main/website/docs/output/index.md) | Profiles with RuleTitle, Timestamp, Computer, EventID and Channel. Include RecordID and a UTC offset for correlation. Zone-less alert times stay unknown. |

**Triage & reports** shows matches for Hayabusa alerts. Candidate records must agree on host, channel, event ID and record ID with less than a second between timestamps. Multiple candidates stay ambiguous. The alert is a secondary observation and cannot by itself count as a second Windows execution. Plaso entries share the timeline and graph when identifiers are available. The demo produces one linked alert. Supported schemas were tested with synthetic examples.

## Local Sigma and YARA scans

1. Add [execution_checks.json](examples/execution_checks.json) and run analysis. Open **Analysis → Sigma & YARA** and choose that source.
2. Choose **Sigma** and load [office.yml](examples/rules/office.yml). Inspect the Office-to-PowerShell event and T1059.001 tag. The ordinary installer is a negative control.
3. Choose **YARA files** and load [demo.yar](examples/rules/demo.yar). The rule deliberately finds a training marker in the JSON file. It provides no malware verdict.
4. For **YARA memory**, import a local RAM image with its SHA-256 baseline and choose the image source. Only .raw, .mem, .vmem and .dmp files are eligible. Select a trusted YARA rule file. Select a hit to see the evidence and assessment.

### Memory attribution and optional monitoring

For a flat Windows x64 .raw or .mem capture, select the matching local symbol folder in **RAM dumps & Volatility**. Use **Run all offline** first to save process and network context. The mapping worker uses the Python Volatility 3 library offline independently of the external CLI. Existing scans need a rescan to populate attribution.

ArtifactIQ retests the rule on 4 KiB pages containing matching string starts. A page match can differ from the original whole-file condition, especially for rules using offsets, file size or negative conditions. The mapper checks present lower-half process page tables and verifies virtual translations with Volatility. Shared pages, missing symbols, paged-out data, terminated processes and unsupported formats can limit attribution. Container dumps show file offsets only. The check samples up to 4,096 pages per image, 2,048 per rule and 120 seconds of page retesting. Details show up to 12 example locations and eight mappings each. Raw matched bytes are omitted.

NetScan requires saved results for the same image, matching owner, PID and unambiguous lifetime. Endpoints are process context and do not prove the matched bytes made a connection. Signature verification needs a hashed indexed executable at the observed path. It describes that file only. Defender mappings can reflect inspected content or signatures. No mapping proves execution.

**Watch new RAM dumps…** checks for newly indexed hashed RAM sources every one or two hours while this case is open. Choose a trusted rule file when starting the watch. Existing hashes are excluded. Each idle check handles the oldest pending source, scanning eligible files in that source. A changed rule file stops the next scan. Busy checks defer until the next interval. Closing the case stops the timer. This option does not acquire live RAM, monitor a filesystem folder or run as a background service.

The [Sigma](https://sigmahq.io/docs/basics/modifiers.html) evaluator implements a subset of single-event Windows rules. Use one trusted YAML file with one or more documents. Services include security, system, application, sysmon and powershell. Categories include process_creation, process_termination, network_connection, dns_query, file_event, registry_set and ps_script. Named field maps support case-insensitive matching, * and ? wildcards, contains, startswith, endswith, all, boolean conditions, parentheses and 1/all of named groups. ATT&CK IDs come from rule tags. Unsupported conditions, regular expressions, YAML aliases and correlation rules are rejected. Coverage depends on parsed fields. Verify source field mappings before using community rules.

[YARA](https://yara.readthedocs.io/en/stable/yarapython.html) runs locally with includes disabled. Only load reviewed rules. Scans use native code in the application process. Rule files are limited to 2 MiB. File mode scans indexed, non-deleted files up to 64 MiB, including files read from disk images, excluding RAM extensions. Timeouts are 15 seconds per file and one minute per GiB per dump, bounded to 3–30 minutes. Cancellation waits for an active match to return.

Review scan coverage, skips and errors before interpreting zero hits. Historical scans save totals, the first 5,000 hits, and up to 20 error messages. Rules and results are hashed into custody. Keep your original rules and an independent custody checkpoint. HTML, full PDF and full analysis JSON include scan results. The assessment PDF summarizes the latest ten runs locally. Matches leave the triage score unchanged. No rules are automatically downloaded.

### Collaboration roadmap

Shared cases need individual examiner identities, authenticated handoffs, conflict handling and independently verifiable checkpoints. Until then use one writer per case and protect checkpoints separately.

## Run from source on Windows

From the project folder in PowerShell, create the environment once and launch the app.

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py
```

For later launches, run just the last command. Store cases, captures and reports outside the repository. Local evidence and installers are excluded from the public source tree.

## Building the Windows installer

Use the clean 64-bit virtual environment above. The builder checks that the ReportLab code and metadata agree and requires a stable version from 4.4 up to, but excluding, 5. The commands below require a Windows code-signing certificate with a private key already available to the build account.

~~~powershell
.\.venv\Scripts\python.exe -m pip install "lief>=0.16,<2"
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe packaging\build_windows.py --certificate YOUR_CERTIFICATE_THUMBPRINT
~~~

The builder signs the launcher before packaging, then signs the installer. It checks the selected signer and verifies both embedded signatures and file digests. The default destination is `dist/ArtifactIQ-Setup.exe`. Use `--output-dir` to keep builds separate. For public distribution use a publicly trusted code-signing certificate and verify on a clean Windows machine. This build path does not timestamp signatures.

For local testing only, add `--test-certificate` to use a self-signed certificate. Windows may still show an unknown publisher warning. Leave the Windows trust stores unchanged. Omitting the certificate creates an unsigned development build.

## Appearance

Toggle **View → Dark mode** at any time. ArtifactIQ remembers the choice for this Windows account. HTML and PDF exports retain their print colors.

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
| Activity predictions | Search grouped hypotheses by category, outcome and subject. Inspect each trigger and candidate later record. |
| Predictive branches | Filter by subject and host, compare dated observations, inspect the original records, save notes, and mark a lead open, confirmed, dismissed, or inconclusive. Changed supporting evidence reopens the lead for review. |
| Triage & reports | A zero score means no elevated activity rule matched. Review ATT&CK findings and Activity predictions separately, including Office launches of PowerShell. Inspect the heuristic risk score and its calculation. Export HTML or PDF reports, full analysis JSON, findings CSV, a hash manifest, or the custody ledger. |

**Data Source → Acquire Windows evidence** collects the selected category into a fresh folder under the open case. Available categories cover Windows event logs, Sysmon logs, login activity, selected registry keys, USB history, Chromium browser history, and file metadata. File metadata covers up to 5,000 files in Desktop, Documents, and Downloads. Each acquisition has a manifest recording copies, hashes and unavailable sources. Access depends on the account running the application.

**Data Source → Verify evidence hashes** rereads evidence with recorded baselines. **Record custody entry** adds an examiner note. **Chain of Custody → Check internal links** checks the current sequence and hashes. A database writer can recompute the chain or remove its last rows and still pass this check.

### Protect and verify custody history

1. After acquisition, review and each handoff, use **Chain of Custody → Export checkpoint**. Save a fresh file outside the case on independently controlled storage. Keep a dated, read-only history so you know which checkpoint is newest.
2. For authentication, enable **Require HMAC passphrase** before exporting. Use a strong unique passphrase of at least 14 characters and store it separately. ArtifactIQ uses HMAC-SHA-256 with a random 16-byte salt and PBKDF2-HMAC-SHA-256 (600,000 iterations). The app does not save the passphrase. Anyone holding it can create checkpoints. This provides no public signature or trusted timestamp.
3. Before relying on the case, choose **Compare checkpoint** and select the latest trusted JSON. Keep **Require HMAC passphrase** enabled for protected files so an unsigned replacement fails. ArtifactIQ checks internal links and compares the saved entry count, head hash and SHA-256 of the ordered, field-delimited ledger records at that position. A shorter or changed prefix fails. A match shows how many newer entries remain unprotected, including any case-open entry.

A checkpoint establishes a baseline only from the time you trust it. It cannot expose earlier forgery, changes confined to newer entries, or rollback to an older valid checkpoint if you accept that older file. A writer who can replace both the database and an unsigned checkpoint can forge both. Verify evidence and report files separately.

**Export timing.** Reports and evidence manifests include the checkpoint at preparation. Findings CSV carries it per finding and custody JSON on the last row. Acquisition manifests include it per record before indexing. The companion file ending in `.custody.json` captures the ledger after the export entry or successful acquisition indexing. Use this small JSON for comparison, including for PDFs, large exports, empty findings and raw timeline or memory results. Automatic companions are unsigned. Copy them to independent storage promptly, or export a separate HMAC-protected checkpoint. A copy kept only inside the case provides no independent protection.

The explanation works offline. The optional remote explanation button requires `ARTIFACTIQ_AI_BASE_URL`, `ARTIFACTIQ_AI_API_KEY`, and `ARTIFACTIQ_AI_MODEL`. Each request asks for approval and defaults to No. Only event, finding and prediction counts, the triage score and up to 12 ATT&CK IDs with counts are shared. Case names, notes, hostnames, paths and evidence text stay local. Configure an HTTPS endpoint. HTTP is supported only on loopback for local providers. Redirects are blocked.

### Professional assessment PDF

Open **Triage & reports → AI report PDF…** after analysis. This workflow is independent of the remote explanation settings. It supports three options.

- **Send to Gemini** is the default cloud option. Review the aggregate preview, select a compatible model (default `gemini-3.1-flash-lite`) and enter your [Google AI Studio key](https://aistudio.google.com/apikey) in the masked field. The key is sent in the `x-goog-api-key` header to Google's HTTPS `streamGenerateContent` endpoint. Switching providers clears the field. The request uses a structured JSON schema, an 8,192-token output limit and a 20-second connection timeout and a 180-second inactivity timeout. Progress shows incoming text fragments. Interrupted responses are discarded and you can open an editable local draft without another request. The same aggregate fields and exclusions described below apply to Gemini. Review [Google's terms](https://ai.google.dev/gemini-api/terms) and confirm authorization before sharing any evidence summary. Charges may apply. Use Local draft for restricted cases.

- **Test Gemini key** checks access to Google's model list without sending the case summary. Choose a text model supporting structured JSON from the returned list. Model discovery does not guarantee generation quota. Only connection setup is retried automatically. Submitted requests are never replayed.
- **Local draft** uses an editable template without an API call.
- **Send to OpenAI** uses the [Responses API](https://developers.openai.com/api/docs/quickstart) and [Structured Outputs](https://developers.openai.com/api/docs/guides/structured-outputs). Review the exact aggregate input, enter an [OpenAI project key](https://platform.openai.com/api-keys) in the masked field and explicitly approve the request. The default model is `gpt-4.1-mini`. Use a model available to your project with structured output support. API charges may apply.

The OpenAI request contains counts, rule labels, technique IDs and review states, memory assessment totals where available, and the custody verification result. It excludes raw files, RAM contents, event messages, user and host names, paths, case names and examiner notes. The app does not persist the API key. Each request targets `https://api.openai.com/v1/responses` with `store=false`, a 2,200-token output limit and a 20-second connection timeout and a 180-second response timeout. Review [OpenAI data controls](https://developers.openai.com/api/docs/guides/your-data) and your evidence handling policy before authorizing disclosure. Cancelling cannot retract a submitted request.

Review and edit the assessment, conditional impacts, validation steps, precautions, containment, recovery, prevention and limitations. **Save PDF** combines the narrative with local facts, selected evidence references, source names, review status, memory coverage, methodology and a review signature line. Protect the resulting document. The case ledger records the export SHA-256. Use the existing full PDF, manifest and custody exports for supporting detail.

## Live registry acquisition

Choose **Data Source → Acquire Windows evidence → Registry**, then **Run Analysis → Analysis → Registry activity**. The collector uses read-only Windows Registry queries under the current account. The JSON snapshot covers the machine Windows build, Run and RunOnce entries, registered uninstall entries in both software views, and USBSTOR history. It excludes per-user settings. The USB history option queries USBSTOR alongside SetupAPI. A combined capture reads USBSTOR once.

Times represent key last writes. They cannot establish the installation time of a program or the last connection of a device. The manifest records collection times, missing keys and access errors. The SHA-256 digest covers the saved JSON. For complete offline SYSTEM or SOFTWARE hive analysis, import the hive file through **Add Data Source**.

## Live event monitor and RAM recommendations

Open a case and select **Analysis → Live event monitor** or **Data Source → Live event monitor**. Choose a preset, configure any optional rule files, then click **Start monitoring**. ArtifactIQ checks the computer running the app, even if the case contains evidence from another host. The first check covers one interval of recent events. Later checks read forward by record ID. **Check events now** polls immediately. Changing the event interval resets the wait. Monitoring starts only on request and stops when the case closes.

| Event polling preset | Interval |
|---|---:|
| Project demonstration | 1 minute |
| Regular monitoring (default) | 5 minutes |
| Low-resource monitoring | 15 minutes |
| Periodic investigation | 60 minutes |

Presets change only built-in event polling. Each task supports 1–120 minutes. Stop monitoring before changing the other schedules. Intervals are remembered across sessions. Busy jobs can delay a check.

| Task | Default | Operation |
|---|---:|---|
| Processes | 15 minutes | Takes a temporary baseline at start, then compares PID and creation time, name, handle count and working set. Missing start times remain uncertain. |
| Sigma | 15 minutes | Select a trusted YAML file to enable. Checks relevant live channels with separate record positions. High and critical matches recommend RAM review. |
| YARA files | 60 minutes | Select trusted YARA rules to enable. The first check occurs after one interval. Scans eligible files in sources newly indexed during monitoring. Existing sources and RAM images are excluded. |

**Activity log…** displays the most recent 50 checks in the open case session, including process changes and up to 100 Sigma matches per check. Process snapshots are temporary. Use manual acquisition for preserved copies. Sigma match summaries are recorded in custody. YARA results are saved in **Sigma & YARA**. Recheck errors there and manually retry incomplete scans. The monitor does not watch arbitrary filesystem changes. Rule files are pinned by SHA-256 until reselected.

**RAM scan settings…** opens the separate YARA memory watch. Enable it to scan newly indexed dumps on its own schedule. Attribution runs automatically on YARA memory hits. Stopping the live event monitor leaves that independent watch unchanged. Closing the case stops both.

| Local channel | Events considered for a RAM recommendation |
|---|---|
| Security | Suspicious process creation (4688), audit log cleared (1102) |
| System | Service installation referencing selected writable paths (7045) |
| PowerShell Operational | Encoded commands or combined retrieval and evaluation indicators (4104) |
| Sysmon Operational | Suspicious launches (1), remote threads into selected sensitive processes (8), process tampering (25) |
| Windows Defender Operational | Detection recorded (1116), including potentially remediated threats |

The monitor uses built-in checks. It reports channel access errors separately, processes batches of up to 2,000 relevant records per channel and retries when the case is busy. Missing Sysmon, restricted Security access, disabled auditing, missing command lines, cleared logs or rollover can limit coverage. Polling can miss short-lived activity.

Click **Test alert → Simulate RAM capture** to preview a synthetic Sysmon event 25 without changing evidence, writing a custody entry, or starting WinPmem. The preview works without Sysmon and does not test live channel access.

New recommendations open a popup with **Acquire RAM…**, **Review events** and **Later**. The status button opens the latest 500 recommendations with the host, UTC time, event and record IDs, reason and subject. The custody ledger saves a summary with the rendered XML SHA-256. Acquire the original event logs separately to preserve the records. **Acquire RAM…** is also available manually with an empty list. It opens the confirmation and WinPmem selection flow. The monitor itself never starts physical memory acquisition. A recommendation is an investigative lead and may reflect legitimate activity.

## Windows event logs, Sysmon and login activity

**Acquire Windows evidence → Sysmon logs** exports only Microsoft-Windows-Sysmon/Operational to a separately named case source. The combined **All snapshots and artifact sources** option includes Sysmon once alongside the standard channels. If the channel is unavailable, the manifest records the reason. An existing Sysmon EVTX can be imported through **Add Data Source**.

**Acquire Windows evidence → Windows event logs** exports Application, System, Security and PowerShell Operational through the [Windows Event Log API](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtexportlog). Each export is a logical EVTX snapshot with a SHA-256 digest of the exported bytes. The session manifest records the channel, query, record count or failure reason. If a channel is unavailable the other successful exports are still indexed.

**Login activity** exports Security events 4624, 4625, 4634, 4647 and 4648. Windows enforces the current account's permissions. When access is denied, use an authorized account or add a previously exported Security.evtx through Add Data Source. Choose **Run Analysis** after adding evidence. Open **Analysis → Login activity** to review parsed events from the current case without making a new capture. This view includes matching event IDs in structured imports. Verify the source and channel when interpreting imported records.

## Analysis progress and repeat runs

Run Analysis shows the current source, step and file. For Windows event logs, the percentage, processed and remaining event counts, and estimated time refer to the **current file**. The estimate uses elapsed time and the observed processing rate. Counting records, verifying hashes, other parsers and final correlation show activity without a time estimate.

ArtifactIQ uses the Windows Event Log API on local copies of EVTX files and falls back to python-evtx if needed. The first analysis after upgrading builds a per-case cache. Repeat runs recheck SHA-256 before reusing successful parses and keep their artifact IDs. Files with parser warnings are retried. A baseline mismatch stops analysis. Add changed evidence as a new source to preserve the original record. Correlation runs again across the case.

## Predictive branches

Choose a lead, then a subject and observation. The newest dated observations appear first. The panel compares recorded fields against the previous observation for that subject and shows the next recorded observation, when available. Adjacent observations do not imply causation. Linked prediction matches have their own time windows. Select any linked artifact to inspect its original record.

Repeated acquisitions of a Windows event are grouped for display when host, channel, provider, record ID, time and event content agree. The underlying evidence and branch review history remain intact. Branch priority uses the highest activity tier across all supporting records (0, 20, 60 or 90). Each observation also shows its own score. A review applies to the whole branch.

## Activity predictions

Each trigger proposes a possible next activity. ArtifactIQ checks the existing timeline for the first qualifying **strictly later** event within the rule window. A candidate is a retrospective correlation. It cannot establish cause, intent or the probability of a future event.

| Category | Trigger and follow-up | Window | Matching fields |
| --- | --- | --- | --- |
| Authentication | Failed login then successful login | 15 min | Account, domain, source IP and logon type. Missing optional fields must agree on both sides and are disclosed. |
| Downloads | EXE, COM or SCR with an explicit suspicious or malicious verdict, then process creation | 60 min | Absolute Windows path with no conflicting SHA-256 when available. |
| Suspicious execution | Flagged program or script followed by child process, DNS query, network connection, file creation or persistence change | 15 min | Same named host and process GUID, or the constrained PID fallback below. Stop at process exit. |
| Removable media | USB activity then file activity | 30 min | Common volume identifier. An installation log alone cannot show that files were copied. |

The windows are local review defaults. Rules use the same recorded host, or the same indexed source for hostless observations. A hostless download can link to a named process in its own source only if that source contains one known host. Source-only matches are marked as host unverified. No match means **Unverified**. Missing trigger time, scope or required identity means **Insufficient data**. Neither outcome proves the activity did not happen.

Groups combine repeated subjects for display. Use the observation selector to review individual artifact IDs and times, including repeated acquisitions. Group status shows the strongest available outcome. Filtering by outcome reveals mixed results. The original timeline and case evidence are retained.

### Suspicious execution

Ordinary downloads and interpreter launches stay in the timeline. Neither file extension, path nor an ordinary launch after download qualifies on its own. **Suspicious execution** appears first for a corroborated alert and execution in triage, an imported process or script verdict (`verdict` equal to `suspicious` or `malicious`), encoded PowerShell arguments, PowerShell retrieval and evaluation indicators together, or Word, Excel or PowerPoint launching a monitored script host. Verify the original provider and approved automation. These rules can miss threats and do not scan file contents.

Each group shows why it appeared and the first later record per check. [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) events 1, 22, 3, 11 and 13 supply child, DNS, connection, file and Run/RunOnce value evidence when logged. A script block without process identity can show checks but cannot establish a process link. These checks are unranked. A missing result does not rule out the action.

**Demo:** Import [execution_checks.json](examples/execution_checks.json) as an evidence file and run analysis. The synthetic installer stays out of predictions. The Office-launched PowerShell record has five clickable follow-ups. No program is executed.

### Evidence coverage and process identity

1. Select **Data Source → Acquire Windows evidence → Sysmon logs**, then **Run Analysis**. This separate option requests only the existing Microsoft-Windows-Sysmon/Operational channel. It does not install Sysmon or change audit policies. Missing, empty or restricted channels are recorded in the acquisition manifest. An exported EVTX can also be imported. Earlier acquisitions cannot recover events never recorded.
2. Open **Case → Investigation dashboard → Evidence coverage**. For each follow-up, compare records present, records with host, timestamp and actor fields, and links to flagged executions. A process creation is a potential child record. A usable record still needs a matching trigger. Counts include repeated acquisitions. Zero links cannot establish safety.
3. In **Activity predictions**, inspect the method beside each linked record. GUIDs are preferred. When a GUID is missing, the weaker fallback requires the same host, numeric PID, full Windows image path and a recorded process creation time. Windows [4688](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4688) supplies a new process ID distinct from the creator PID. Snapshots need StartTimeUtc and an accessible path. New snapshots request Path from Windows. A follow-up must occur after the observation, within 15 minutes and before an observed termination or PID reuse. Conflicting identifiers, ambiguous starts and basename-only fallback matches are excluded. Missing lifecycle logs can still lead to errors.
4. PowerShell literal export arrays such as CmdletsToExport are excluded from the retrieval and evaluation check. Other expressions remain eligible for review. Script text alone cannot establish that a command ran.

### Windows executable signatures

Select an indexed EXE, DLL, SYS, OCX, SCR or MSI file up to 512 MiB and use **Metadata → Verify signature**. ArtifactIQ checks a temporary copy against available SHA-256 baselines, calls Windows [Get-AuthenticodeSignature](https://learn.microsoft.com/powershell/module/microsoft.powershell.security/get-authenticodesignature) without running the sample, rechecks the copy and logs the result in chain of custody. Publisher, issuer, certificate thumbprint, signature type and status reflect the examiner computer’s trust settings and catalogs. Windows may contact certificate services. A valid signature does not establish safety. Unsigned files are not automatically malicious. A path in a log alone is insufficient for verification.

### Remote access and the next observed activity

**Try the demo.** Add [remote_sessions.json](examples/remote_sessions.json) as an evidence file in a new case and run analysis. Open **Activity predictions → SSH**, select the **attempt** for Sam and follow **Review what followed this SSH login**. The last session (`lab-7`) links to session opening, command execution and an SFTP transfer. Click each artifact to inspect it. A privilege event after logout is deliberately excluded. The **RDP** example links to privilege assignment, process creation and task creation.

| Trigger | What to check | Required evidence |
| --- | --- | --- |
| SSH failure | Successful authentication within 15 minutes | Same named host, case-sensitive account and valid source IP. A retry could be legitimate. |
| SSH success | Session opening, execution, file transfer, privilege use, account or key changes, outbound connections | Same host, account and case-sensitive session ID. Source addresses must agree when both are available. |
| Windows 4624 type 10 (remote interactive, commonly RDP) or 3 (network) | Process creation (4688), share access (5140), privilege assignment (4672), new account (4720), service (4697) or task (4698) | Same named host, account, matching domain fields and nonzero logon ID. Compare the login target to the later actor. Type 3 alone does not identify a specific protocol. |

A session check retains the first strictly later match **per activity** within 30 minutes. Logout (including Windows 4634 or 4647) or reuse of the session identifier ends the link. A login does not establish an interactive shell, a share event does not establish a transfer, and privilege assignment does not establish escalation. These checks do not raise the triage score.

**Input.** Use Windows Security events or structured JSON, JSONL or CSV records like the demo. For SSH supply `timestamp` with UTC offset, `host`, `user`, `source_ip`, `session_id` and `type`. Example types include `SSH login failed`, `SSH login success`, `SSH session opened`, `SSH command executed`, `SSH file transfer`, `SSH sudo session opened`, `SSH authorized keys changed`, `SSH outbound connection` and `SSH session closed`. An explicit SSH protocol or sshd/OpenSSH provider also supports authentication messages beginning with Accepted or Failed in the standard user/from/port format. Plain auth.log files need conversion to timestamped structured records. Authentication logs alone often lack session identifiers and transfer details. Obtain session and file audit records before drawing conclusions. ArtifactIQ does not infer identity from a port, a PID or time proximity alone.

**How the ranking works.** Each successful login gets a snapshot of earlier identifiable sessions on the same host of the same login type, across accounts. Only 30-minute windows ending strictly before that login qualify. Exact duplicate session starts contribute once. Each session votes for its earliest recorded activity category. Ties between categories and sessions with no match remain in the denominator without voting. Starting at five prior sessions, checks are ordered by these counts. With less history the checklist stays unranked. In the synthetic demo, execution came first in 3/5 and transfer in 2/5. The sixth session opens a shell first, illustrating how the observed outcome can differ. These are local historical frequencies, sensitive to missing logs and collection changes. Five sessions is a display threshold, not a statistically validated minimum.

**Research behind the checks**

- Munteanu et al., [Attacks Come to Those Who Wait: Long-Term Observations in an SSH Honeynet](https://pure.mpg.de/pubman/item/item_3670329_1/component/file_3670330/paper.pdf). Three years of observations show changing behavior and exploratory activity. This motivates separate checks and a local history rather than a fixed attack sequence.
- [Catch-22: Uncovering Compromised Hosts using SSH Public Keys](https://www.usenix.org/publications/loginonline/catch-22-detecting-compromised-ssh-servers-ssh-public-keys) (USENIX Security 2025, authors’ overview) motivates reviewing key changes and highlights the limits of honeypot observations. ArtifactIQ uses only imported evidence.
- [MITRE ATT&CK SSH](https://attack.mitre.org/techniques/T1021/004/) describes post-login execution checks. [Microsoft event 4624](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4624) documents login types and same-host logon ID correlation. None of these sources validates ArtifactIQ’s windows, ordering or accuracy on a particular network.

Run `python -m unittest discover -s tests -p "*prediction*.py" -v` for the remote-session, import, UI and original prediction controls. For forecast evaluation, compare the highest-ranked check to the first independently labeled action on later held-out sessions. Report ranking coverage, ties and missing audit data separately.


### Method and validation

The design follows [Sigma ordered correlation](https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html) and Microsoft's documentation of [failed logons](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625), [successful logons](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624), [new process paths](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688) and [Sysmon process GUIDs](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon). These sources describe fields and correlation methods. The time windows and review rules are project choices.

Run `python -m unittest discover -s tests -p test_prediction.py -v` for synthetic positive and negative controls. To estimate real-world accuracy, label independent cases, separate overlapping acquisitions before splitting by host and time, freeze the rules, and compare the proposed links with examiner-confirmed links on held-out cases. Report precision, recall and missing telemetry per category. The included tests do not measure real-world forecast accuracy.

## Context-aware triage

In **Triage & reports**, select a category and use Previous and Next. Choose an artifact in the record selector and select **Inspect record** to review the primary observation or supporting evidence.

| Category | Example | Base points |
| --- | --- | --- |
| Normal | No elevated rule matched | 0 |
| Unusual | Service change or five distinct failed login times for one host, account and IP within five minutes | 20 |
| Suspicious | Successful login after that burst within the window, log clearing or an endpoint malware alert | 60 |
| Corroborated malicious | A malicious verdict and Sysmon process execution with matching host and SHA-256 within five minutes | 90 |

The strongest tier sets the base. Up to two additional distinct rules in that elevated tier add five points each. Repeated records remain visible and add no points. These are review priorities. No personal baseline is learned and an unflagged record does not establish safety.

For the highest tier, import a structured event with type `malware_alert`, verdict `malicious`, a named non-Sysmon provider, host, `sha256` and an offset-aware timestamp. Supply a separate Sysmon event 1 file with provider, host, image, timestamp and SHA-256. Verify provenance independently. ArtifactIQ trusts supplied fields and cannot authenticate the provider.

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

For a full image, choose **Physical RAM image (WinPmem Mini)** and select your compatible Windows WinPmem Mini executable. This runs the external collector under the current account and needs sufficient privileges, compatible driver support, and enough space on the case volume. **Import existing RAM image** preserves an image captured elsewhere. Both workflows store a case-local copy and SHA-256 baseline; the manifest records the collector or input path and acquisition times. Open **Analysis → RAM dumps & Volatility** for capture, import and offline analysis. The saved dump is in the acquisition folder under `evidence/physical-memory.raw`. Imported files are preserved byte-for-byte even if their original format differs. Protect the case folder because RAM may contain private data.

### Volatility 3

**Run all offline** verifies the selected dump once on Windows and runs all five supported plugins sequentially. Choose individual results in **Saved runs**. Failed plugins are listed separately. Cancelling before the batch is saved discards its pending results and preserves previous runs.

1. Select a trusted [WinPmem Mini](https://github.com/Velocidex/WinPmem) executable for physical capture, or choose **Import dump** if you have an existing image. The dump path is selectable in the workspace. The collector and Volatility are separate tools and are not bundled with the installer.
2. Install [Volatility 3](https://github.com/volatilityfoundation/volatility3) in a Python environment, for example with `python -m pip install volatility3`. Use **Choose vol.exe** to select its Scripts/vol.exe launcher. ArtifactIQ remembers that path. Only select trusted executables.
3. Start with **Windows information**. Analysis runs with [offline mode](https://volatility3.readthedocs.io/en/latest/vol-cli.html). Supply a local symbol folder containing the appropriate Windows symbols when needed. Incomplete images, unsupported formats or absent symbols may prevent analysis.
4. On Windows, ArtifactIQ verifies the dump against its SHA-256 baseline once per **Analyze offline** click or once for the entire **Run all offline** batch. It holds a read-only handle that denies writes and deletion through analysis, then checks file identity, size and modification time. Close any open writer before starting. Other platforms retain both hash checks.
5. Review processes, process trees, process scans or network endpoints. Each saved run is linked to the image hash in the case database. Use **Export JSON** for a separate result file. Outputs are independent of the regular Run Analysis workflow.

#### Add a Volatility plugin

1. Open **RAM dumps & Volatility** and choose a trusted Volatility 3 launcher.
2. Click **Add plugin…**. Choose **Choose installed Windows plugin…** to search the launcher's Windows plugins, or **Choose trusted Python file…** to select a standalone `.py` file. For a local example try [process_summary.py](examples/process_summary.py), which counts process list entries by exit status and requires Volatility's PsList API version 3.
3. Search for the class, select it and click **Add plugin**. Select a dump and click **Analyze offline**. Review **Saved runs** or use **Export JSON**. The five built-in plugins remain the only inputs to **Run all offline** and discrepancy analysis.
4. To forget an added plugin, select it and choose **Add plugin… → Remove selected plugin**. Its file and previous results are preserved. To update a changed file, remove the previous entry and review the new version before adding it.

**Trust and compatibility.** Discovery runs the selected launcher with `--offline --help` and a temporary cache, with a 120-second timeout. Importing a plugin executes code with your account's permissions. Offline mode does not sandbox plugins or block their own network access. Review the code before approving a local plugin. The per-user settings store the class identifier, original path and SHA-256 for local files. Keep that file available. ArtifactIQ checks the approved hash and stages only the selected source under a digest-based module name in a temporary `-p` directory. The custody entry records the local plugin digest. Installed plugins are resolved by the selected launcher.

Use standalone plugins up to 8 MiB that work with default arguments and the Volatility JSON renderer. Additional CLI arguments, sibling modules and retaining files written into the temporary working directory are unsupported. Discovery confirms that Volatility lists the class. A plugin can still require specific symbols or dependencies at runtime.

#### Memory Discrepancy Analysis

Open **RAM dumps & Volatility** and select a dump. After **Run all offline** succeeds, the comparison opens automatically. Existing cases reuse the latest checksum-verified result per plugin for the same file ID and image SHA-256. These can come from different runs. The summary shows the run IDs. Reopening the comparison does not read or rehash the raw image. If a result is missing or damaged, rerun that plugin.

Filter by assessment or search for a PID, path or `PsScan only`. Select a row for its explanation. Use **Saved runs** to inspect the original plugin output and **Memory Discrepancy Analysis** to return. **Export JSON** in comparison view saves the full comparison, including input run IDs and digests, regardless of filters.

| Assessment | Interpretation |
| --- | --- |
| Suspicious | An identifiable scan-only record reports threads without an exit time, or a selected Windows system image has an unexpected absolute path. Check capture coverage, executable identity and event logs before drawing conclusions. |
| Review | Missing or inconsistent process observations, uncertain timestamps, ambiguous state, or an unexpected identified service host parent need manual review. |
| Terminated | Zero threads and a valid exit time by the captured system time, including records retained in the active list. |
| Consistent | The process views agree and these checks found no discrepancy. This does not establish that the program is safe. |

PsList, nested PsTree and PsScan records are compared by PID, name, creation time and virtual offset. Windows information supplies the time boundary and Windows root. A parent PID is resolved only when one candidate fits the child's start time. NetScan rows require a matching PID, owner name and creation time within one process lifetime. Unlinked rows remain available in NetScan. Missing endpoints alone cannot rule out network activity.

On the benchmark image below the comparison found 314 consistent records, 38 terminated, one for review and zero suspicious. Two terminated records appeared only in PsScan. Of 410 endpoint rows, 392 matched a process and 18 were left unlinked.

#### Run all offline parameters

Select the dump, Volatility launcher and local symbols root in **Analysis → RAM dumps & Volatility**. The batch ignores the single-plugin dropdown and runs the five supported Windows plugins in the order below. ArtifactIQ launches one process per plugin. It supplies no plugin-specific filters.

```text
vol.exe --cache-path "<temporary directory>" --offline -q -r json -s "<symbols root>" -f "<dump>" <plugin>
```

| Parameter | Value and behavior |
| --- | --- |
| `-f` | Absolute path to the selected, previously hashed image. All five processes read the same file. |
| `-s` | One local symbols root containing the `windows` subdirectory. Select the root above `windows`. |
| `--cache-path` | Fresh writable directory shared across the batch and removed afterward. When the symbols field is blank, ArtifactIQ omits both `-s` and `--cache-path` and uses Volatility's defaults. |
| `--offline` | Use local symbols. Prepare matching symbols before starting. |
| `-q` | Suppress Volatility's own progress output. ArtifactIQ displays hash percentage, then plugin number and name. |
| `-r json` | Parse JSON, validate nested rows and save one result per successful plugin. |
| Execution | Sequential, 1,800 seconds maximum per plugin. The launcher runs in a temporary working directory with `PYTHONIOENCODING=utf-8`, `PYTHONNOUSERSITE=1` and `PYTHONPATH` removed. |
| Integrity | Read the image in 4 MiB chunks for SHA-256. Hash the launcher separately once. Bind each result to the image digest and verify the result JSON's own SHA-256 on reload. |

If an individual plugin fails, open the error details and retry that plugin with **Analyze offline**. A mismatched image baseline stops the batch before any plugin starts. A detected file change during analysis discards pending results.

#### Windows RAM benchmark · 17 December 2026

**All five plugins passed in 11 min 21.84 s** on one real WinPmem Mini raw image. The test used Windows 10 x64 (build 19045), Python 3.13.2 and the virtual environment's Volatility 3 CLI (framework 2.28.2). The image was 18,010,341,376 bytes (16.77 GiB). The local symbols root contained the matching converted `ntkrnlmp.pdb` symbols (GUID `91D0DC35E73ACA63040BE3D2B7C9940A`, age 1).

| Stage | Plugin or check | Verified output | Elapsed (seconds) |
| --- | --- | --- | ---: |
| Dump verification | SHA-256 | One pass, acquisition baseline matched | 111.398 |
| Launcher verification | SHA-256 | One launcher digest recorded | 0.008 |
| Windows information | `windows.info.Info` | 20 fields | 9.453 |
| Running processes | `windows.pslist.PsList` | 351 rows | 4.093 |
| Process tree | `windows.pstree.PsTree` | 351 rows including descendants, 10 roots | 5.893 |
| Process scan | `windows.psscan.PsScan` | 353 rows | 175.893 |
| Network endpoints | `windows.netscan.NetScan` | 410 rows | 375.018 |
| Other batch work | Setup, checks, saving and initial display | 5 saved results, 0 failures | 0.085 |
| **Total** | **Run all offline** | **5/5 passed** | **681.841** |

The test clicked **Run all offline** in an offscreen ArtifactIQ window with a synchronous worker and an isolated in-memory SQLite case. A monotonic timer measured the click through completion, including the initial result display. Plugin times include CLI startup and JSON validation. Acquisition, symbol preparation and subsequent checks are excluded. This is one measurement. Storage, system load, symbol availability and dump contents can change timings.

After timing, all five saved results reopened, passed their SHA-256 checks and displayed the expected number of rows. The test case passed the internal custody link check. All 351 PID and image-name pairs in the running process list also appeared in the tree and scan. A later comparison found exit timestamps and zero threads on both scan-only records, consistent with terminated processes. These checks establish workflow consistency and do not establish the completeness of the capture or the accuracy of every recovered record.
