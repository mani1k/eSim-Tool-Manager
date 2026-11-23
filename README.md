# eSim Tool Manager

## Overview and problem statement

A dependency manager for the [eSim](https://esim.fossee.in/) EDA toolchain, written as a
screening submission for the **FOSSEE Winter Internship 2026 · Task 5**.

eSim uses Ngspice, KiCad, Python 3, GHDL and Verilator at runtime (GHDL and Verilator for its NGHDL and
NgVeri mixed-signal flows). Git is only needed to clone or update eSim's own source, so this manager
treats it as optional. Installing the toolchain by hand differs per operating system, per package manager
and per version, and a half-configured machine fails in ways that are hard to explain. This project replaces ad-hoc install scripts with a modular manager that
**detects**, **plans**, **simulates**, **executes** and **verifies** every operation — and never reports
success it has not proved.

> This is an independent implementation. It is not published, endorsed or maintained by FOSSEE or IIT
> Bombay; those names identify the task context only.

![tests](https://img.shields.io/badge/tests-395%20passing-brightgreen)
![python](https://img.shields.io/badge/python-3.9%2B-blue)
![flask](https://img.shields.io/badge/Flask-3.x-teal)

---

## 1. Features

**Cross-platform detection (real, not assumed)**
- OS family, name, version, build, kernel and normalised CPU architecture, including Apple Silicon vs
  Rosetta 2 and WSL.
- Package-manager discovery for **Homebrew, APT, DNF, winget and Chocolatey** through one adapter
  interface. A manager is `available` only when its binary resolves on `PATH`, and `functional` only
  when its version probe succeeds — a present-but-broken manager is reported as unusable instead of
  silently failing later.
- Per-tool inspection: `shutil.which`, platform executable variants (`python3.exe`), explicit
  `path_override`, symlink resolution, broken-symlink detection, real version probe with timeout,
  configurable regex and detection of competing installations.

**Accurate status model**
`HEALTHY` · `UPDATE_AVAILABLE` · `INCOMPATIBLE` · `NOT_INSTALLED` · `OPTIONAL_MISSING` ·
`VERSION_UNKNOWN` · `DETECTION_ERROR`.

**Installation state and execution history are separate.** A card's badge is always the detected
installation state. Only a queued/running job overlays `INSTALLING`/`UPDATING`; a finished dry-run or a
failed attempt is shown as *Last operation* with its mode and job id. A simulated installation can never
make a missing tool look installed.

- Below `min_version` → `INCOMPATIBLE`.
- Meets the minimum but below `recommended_version` → `UPDATE_AVAILABLE` (not "broken").
- Meets the configured `version_policy` (`recommended` or `minimum`) → `HEALTHY`.
- Missing optional tool → `OPTIONAL_MISSING`, never `NOT_INSTALLED`.
- Numeric comparison is component-wise, so `4.200` is newer than `4.100` and older than `5.0`;
  `3.9.6` is older than the recommended `3.11.0` because each component is compared numerically.
- The UI renders the same states in words: *Up to date*, *Update recommended*, *Incompatible*,
  *Not installed*, *Version unknown*, *Detection error*. Optional tools keep a separate **Optional**
  chip, so "Not installed" never hides that the tool is not mandatory.
- **Required set:** KiCad, Ngspice, Python 3. **Optional:** GHDL and Verilator (eSim's NGHDL/NgVeri
  mixed-signal flows) and Git (source management only — eSim's runtime and packaged installers never invoke
  it, and the FOSSEE manual lists the runtime toolchain without Git).

**Operations**
- Install/update through the detected manager, with platform-specific commands declared as data in
  configuration and validated against the adapter's executable allow-list.
- **Dry-run is the default.** The executor provably spawns nothing, every step is labelled `SIMULATED`,
  and the job outcome is `simulated` — never `succeeded`.
- **Live mode requires explicit confirmation** (UI modal with the exact argv, `{"confirm": true}` in the
  API) and the config gate `allow_live_execution`.
- Live results are verified with a **fresh scan**; a manager that exits 0 but leaves the tool
  undetectable is a failure with a diagnosis.
- Administrators are never invoked automatically. Privileged managers (apt, dnf, Chocolatey) end in
  `NEEDS_ELEVATION` with a copy-pasteable command. `privilege_policy` is `manual` or `forbid`; there is
  deliberately no "automatic" value.

**Health Doctor with a transparent score**
Nine read-only check groups covering ten diagnostic categories (tool presence, broken symlinks, PATH conflicts, multiple versions,
environment variables, package-manager health, permissions, architecture mismatch, library duplication,
end-of-life advisory) grouped into one finding per problem, with cause, OS-relevant remediation and
evidence. A normal macOS `/usr/bin` Command Line Tools shim is reported as informational and does not
reduce the score; only a real PATH conflict does. The score is the weighted sum of five components, each returned with its ratio and detail:

| Component | Weight |
| --- | --- |
| Required tool availability | 35% |
| Version compatibility | 25% |
| Dependency integrity | 20% |
| Executable accessibility | 10% |
| Configuration validity | 10% |

Points are rounded to one decimal and the score is `round(Σ points)`. On this host the live response is
`11.7 + 15.0 + 20.0 + 10.0 + 10.0 = 66.7 → 67/100` — 1 of 3 required tools installed (KiCad and Ngspice
missing), 0.6 version credit for Python 3.9.6, clean integrity/access/configuration — with verdict
**Setup needed**. The score never hides a missing required dependency.

Optional tools are reported but never counted as required dependencies.

**Overall verdict.** Because a high score can coexist with a broken setup, the doctor also returns a
verdict that drives the colours:

| Verdict | Meaning |
| --- | --- |
| `healthy` | all required tools present and within policy |
| `setup_needed` | required tools are missing (amber, shows how many) |
| `attention_required` | compatibility/update/environment findings need review |
| `critical` | serious execution or configuration failure |

Missing optional tools are counted separately and never turn the verdict amber on their own.

**Dashboard and audit**
- Existing dark engineering dashboard: system header, KPIs, tool cards, live console, Health Doctor,
  configuration editor, audit log.
- Humanized statuses, expandable per-card *Technical details*, one "last scan" readout, a persistent LIVE
  warning banner, and log filters for severity, tool and UTC date.
- **UTC everywhere**: console, audit log, job timeline, backups and the system header show
  `YYYY-MM-DD HH:MM:SS UTC`; the browser's local time is available only as a hover tooltip.
- Health findings show **Cause** and **Fix** separately, with `Copy` and a `Preview fix` action that prints
  the dry-run command — it never executes anything.
- Structured JSONL audit log (`logs/manager.log`, 5 MB × 3 rotation) with timestamp, level, event, job id,
  tool, mode, command, exit code and recommendation; streamed over SSE and downloadable.
- Background jobs with per-tool locking and a global mutation lock (`409` on conflict).
- CLI on the same service layer: `info`, `scan`, `install`, `update`, `doctor`, `logs`, `config`.

---

## 2. Technology stack

| Layer | Choice | Why |
| --- | --- | --- |
| Language | Python **3.9+** | No 3.10+ syntax; the workflow is configured for 3.9 and 3.12. The verification host only has system 3.9.6, so only 3.9.6 was actually executed here |
| Web | Flask 3.x | Small, dependency-light, right for a loopback tool |
| Frontend | HTML5, CSS3, vanilla JavaScript | No build step, no CDN, works offline, readable |
| Execution | `subprocess` with argv lists, `shell=False` | One audited execution point |
| Tests | pytest 8 (+ CI on 3 operating systems) | Subprocess always mocked in unit tests |

One runtime dependency (Flask); everything else is the standard library.

---

## 3. Architecture

```
Browser (vanilla JS, SSE)                 CLI (argparse)
        │  JSON + X-CSRF-Token                   │
        ▼                                        ▼
app.py ── guard (Host/Origin/CSRF) ── routes ── services ── CLI
        │
        ▼
core/job_manager.py ── threads, per-tool lock, events, streaming
core/tool_manager.py ── plan → execute → fresh-scan verify → diagnose
        │
        ├── core/package_managers.py    one adapter per package manager
        ├── core/os_detector.py         OS / arch / manager detection
        ├── core/dependency_checker.py  discovery + version + status
        ├── core/version_manager.py     parsing, comparison, policy
        ├── core/executor.py            the only subprocess call site
        ├── core/health_doctor.py       weighted diagnostics
        ├── core/error_diagnostician.py deterministic failure analysis
        ├── core/security.py            local request protection
        ├── core/config_manager.py      validation, backup, atomic write
        └── core/logger.py              JSONL audit log + ring buffer
        │
        ├── config/tools_config.json
        └── logs/manager.log
```

`DESIGN_DOC.md` holds the full diagrams, workflows and rationale.

### Project structure

```
esim-tool-manager/
├── app.py                      app factory, API routes, CLI
├── pytest.ini                  unit/integration separation
├── requirements.txt
├── core/
│   ├── models.py               enums + dataclasses
│   ├── package_managers.py     adapter layer (manager rules)
│   ├── os_detector.py
│   ├── dependency_checker.py
│   ├── version_manager.py
│   ├── tool_manager.py
│   ├── executor.py
│   ├── job_manager.py
│   ├── health_doctor.py
│   ├── error_diagnostician.py
│   ├── security.py
│   ├── config_manager.py
│   └── logger.py
├── config/tools_config.json
├── templates/index.html
├── static/{style.css,script.js}
├── tests/                      unit suite + conftest
│   └── integration/            opt-in read-only host tests
└── .github/workflows/ci.yml    Ubuntu · Windows · macOS
```

---

## 4. Prerequisites

- Python **3.9 or newer**.
- A package manager for install operations (Homebrew, APT, DNF, winget, Chocolatey). Detection, dry-run,
  diagnostics and the dashboard work without one.
- No administrator rights to run the manager. Only the package-manager command itself may need them.

---

## 5. Quick start (three commands)

```bash
cd esim-tool-manager
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python app.py serve --port 5050
```

Open <http://127.0.0.1:5050>. (Windows: `.venv\Scripts\pip` and `.venv\Scripts\python`.)
The server binds to loopback only; `--allow-remote` is required otherwise and is refused by default
because the API can change the host.

macOS note: if port 5000 is taken (AirPlay/ControlCenter), use `--port 5050`.

---

## 6. CLI usage

```bash
.venv/bin/python app.py info                   # OS, arch, managers, functional check
.venv/bin/python app.py scan                   # table + JSON summary
.venv/bin/python app.py scan --json            # machine-readable report (same core modules)
.venv/bin/python app.py install ngspice        # dry-run (default)
.venv/bin/python app.py install ngspice --json # print the plan and exit
.venv/bin/python app.py install ngspice --live --yes   # real execution
.venv/bin/python app.py doctor                 # score breakdown + findings
.venv/bin/python app.py logs --tail 20
.venv/bin/python app.py config validate
```

Exit codes: `0` success/simulation, `1` blocked/failed, `2` invalid usage or configuration.
`--live` without `--yes` is refused before a plan is built.

---

## 7. Dashboard usage

1. **Header** — one compact system line (`macOS 26.7.1 · arm64 · Homebrew 7.0.12`), the health verdict and
   the Dry-run/Live segmented control (Live is disabled until `allow_live_execution` is enabled).
2. **KPI row** — tracked tools, up to date, missing, needs attention, environment health.
3. **Toolchain** — one card per tool: name, status badge, installed/minimum/recommended version, the
   reason, the actions that apply to that status, and an expandable *Technical details* block with the
   executable path, resolved path, manager, probe command and policy.
   - **Install** / **Update** are the primary actions where they apply; **Check** re-scans one tool and
     **Diagnose** returns its findings. Install/Update build a plan server-side.
   - **Diagnose** returns the report, its findings and the suggested command.
4. **Live console** — plan, commands, stdout/stderr, diagnosis and recommendations, with Cancel/Clear.
5. **Health doctor** — verdict (Healthy / Setup needed / Attention required / Critical), missing
   required vs optional counts, score, the five weighted factors in a collapsible breakdown, and grouped
   findings with Cause/Fix and copy/preview actions.
6. **Configuration** — raw JSON with *Format*, *Validate* (schema + adapter allow-list) and *Save*
   (backup + atomic replace), plus the backup list.
7. **Audit log** — streamed records with severity, tool and date filters, Pause and a secondary
   *Download logs* action.

Every control calls a real endpoint; nothing is faked in the browser.

### Screenshots (captured from the running dashboard)

| Dashboard | Health Doctor |
| --- | --- |
| ![Dashboard](docs/screenshots/dashboard.png) | ![Health Doctor](docs/screenshots/health-doctor.png) |

| Live console | Audit log |
| --- | --- |
| ![Console](docs/screenshots/console.png) | ![Audit log](docs/screenshots/audit-log.png) |

These are real captures of the app on macOS 26.7.1 / Apple Silicon (Homebrew 7.0.12): six cards with the
corrected optional badges, `2 required missing · 1 update recommended`, the single Health Doctor counts
line at 67/100 **Setup needed**, and a dry-run (`job-0001-fd096c`) whose audit rows are violet *SIMULATED*
while KiCad still reads *Not installed*.

---

## 8. Dry-run demonstration (safe, 30 seconds)

```bash
.venv/bin/python app.py scan
.venv/bin/python app.py install kicad
.venv/bin/python app.py install kicad --live        # refused: --yes missing
```

Expected (macOS, Homebrew):

```
Mode: DRY_RUN
[INFO] Plan ready: install KiCad via Homebrew (1 step, mode=dry_run)
[INFO] Step 1 — brew install --cask kicad
[SIMULATED] SIMULATED: would execute `brew install --cask kicad`
[SIMULATED] Dry-run complete: 1 step(s) simulated, nothing was executed and no system state was changed.

Outcome: SIMULATED
Detail : Simulated only — this is not an installation.
```

---

## 9. Live execution instructions

1. Switch the segmented control to **Live**; a persistent warning banner appears.
2. Press **Install** or **Update**. The modal shows the exact argv, the timeout and the warnings.
3. Confirm. The job streams into the console and ends as:
   - `succeeded` — the command exited 0 **and** a fresh scan detects the tool;
   - `needs_elevation` — the manager needs administrator rights; nothing ran, the command is shown;
   - `failed` / `timeout` — with a diagnosis and numbered remediation.
4. Verify the audit log row (UTC timestamp, mode, command, exit code, outcome).

**Live installation verification status.** A successful real package installation has not yet been
demonstrated on the development host. A GHDL installation was attempted through Homebrew but was blocked
because the GHDL cask is disabled by its macOS Gatekeeper check. An official GHDL binary was also downloaded
and checksum-verified, but macOS Gatekeeper rejected it; the binary was not executed.

The live execution workflow is covered by mocked subprocess tests. Do not bypass Gatekeeper or disable
macOS security protections to perform this verification.

Nothing in the manager requests administrator rights; if it reports `NEEDS_ELEVATION`, run the printed
command yourself. If the manager is **already** running elevated (root on Unix, an Administrator token on
Windows), the approved command runs as-is: the process only *reads* its current privilege level
(`os.geteuid()` / `IsUserAnAdmin`) and never asks for, hints at or obtains more.

**Live execution is opt-in.** The shipped configuration sets `allow_live_execution: false`, so the Live
button is disabled with an explanation until you change that setting in the Configuration editor and save.
Once enabled, a live request also needs `confirm: true` (UI modal, API body, or CLI `--live --yes`).
There is no path in which the manager asks for or obtains administrator privileges itself: it never
invokes `sudo`, `pkexec`, a UAC prompt or any other elevation mechanism, and an elevated process is only
detected, never created.

---

## 10. Configuration reference

`config/tools_config.json` is the single source of truth; unknown keys are rejected.

```jsonc
{
  "schema_version": 1,
  "settings": {
    "operation_timeout_seconds": 900,      // 10..7200
    "version_probe_timeout_seconds": 10,   // 1..120
    "max_concurrent_jobs": 3,              // 1..8
    "log_buffer_size": 2000,               // 100..50000
    "allow_live_execution": false,         // opt-in; false => live requests return 423
    "privilege_policy": "manual"           // "manual" | "forbid" (never automatic)
  },
  "environment": {
    "PATH_PREPEND": [],
    "expected_env": { "NGSPICE_INPUT_DIR": { "required": false } }
  },
  "tools": [
    {
      "id": "ngspice",
      "name": "Ngspice",
      "category": "simulation",
      "required": true,
      "executables": ["ngspice"],
      "path_override": null,
      "version_command": ["{exe}", "--version"],
      "version_regex": "ngspice-(\\d+(?:\\.\\d+)*)",
      "min_version": "36.0.0",
      "recommended_version": "42.0.0",
      "version_policy": "recommended",     // "recommended" (update recommended) | "minimum"
      "packages": {
        "homebrew": { "install": ["brew", "install", "ngspice"],
                      "update":  ["brew", "upgrade", "ngspice"],
                      "privileged": false },
        "apt":      { "install": ["apt-get", "install", "-y", "ngspice"],
                      "update":  ["apt-get", "install", "-y", "--only-upgrade", "ngspice"],
                      "privileged": true }
      }
    }
  ]
}
```

Validation enforces: schema version, tool-id pattern and uniqueness, bare executable names, compilable
regexes, parseable and ordered versions, valid policies, known managers only, and command arrays whose
first element is allowed **for that manager** with no shell metacharacters or privilege wrappers.
`privileged: false` on a manager that always requires administrator rights is a configuration error, so
the old inconsistency cannot recur. A missing package entry simply means that manager cannot install that
tool (`PACKAGE_UNAVAILABLE`).

**Backup policy (verified end to end).** **If no configuration file exists yet, no backup is created.** A
save validates first, then compares the serialised document with the file on disk:

| Situation | Behaviour |
| --- | --- |
| First save, no file yet | Written atomically; **no backup** (nothing to preserve) |
| Changed document | Previous file copied to `tools_config.json.bak.<UTC>` (collision-safe suffix), then `tmp → fsync → os.replace`; the backup list refreshes immediately |
| Identical document | Nothing written, **no backup**, response `changed: false` |
| Invalid document | Rejected before any write or backup |
| Write failure | The previous valid file is untouched; `*.tmp` is removed |

The audit log records `config_saved` with `backup_created` plus a change summary that names only the
sections/tool ids touched (e.g. `settings: operation_timeout_seconds`), or `config_save_skipped` for an
identical document. Configuration values are never written to the log.

---

## 11. API reference

Envelope: `{"ok": true, "data": …}` or `{"ok": false, "error": {"code", "message", "details"?}}`.

**Security:** every state-changing request must send `X-CSRF-Token` matching the token from
`GET /api/session` with the session cookie, must be same-origin, must use `Content-Type:
application/json`, and must arrive with a loopback `Host`. Violations return `403` (`HOST_REJECTED`,
`ORIGIN_REJECTED`, `CSRF_TOKEN_INVALID`) or `415` (`CONTENT_TYPE_REJECTED`).

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/` | Dashboard |
| GET | `/api/session` | CSRF token, origin, security controls |
| GET | `/api/system` | OS, architecture, managers, adapters, settings, server info |
| GET | `/api/tools` | Scan all tools → reports + summary + `last_scan` |
| POST | `/api/tools/scan` | `{"tool_id"?: str}` |
| POST | `/api/tools/plan/<tool_id>` | `{"action": "install"\|"update"}` — preview commands |
| POST | `/api/tools/install/<tool_id>` | `{"mode", "confirm"?}` → `202 {job_id}` |
| POST | `/api/tools/update/<tool_id>` | same contract |
| POST | `/api/tools/diagnose/<tool_id>` | Report + findings + suggested plan |
| GET | `/api/health` | Verdict, missing required/optional counts, score, components, findings |
| GET | `/api/jobs`, `/api/jobs/<id>`, `/api/jobs/<id>/stream` | Job registry, document, SSE |
| POST | `/api/jobs/<id>/cancel` | Cooperative cancellation |
| GET | `/api/logs` | `?since_id=&limit=&level=&tool_id=&date=&event=` |
| GET | `/api/logs/stream` | SSE audit stream |
| GET | `/api/logs/download` | `text/plain` attachment |
| GET | `/api/config`, `POST /api/config/validate`, `PUT /api/config` | Read, validate, save |

Status codes: `200`, `202` accepted, `400` invalid input/confirmation/validation, `403` rejected request,
`404` unknown tool/job, `409` conflict, `415` wrong content type, `423` live disabled, `500` invalid stored
configuration or unexpected error.

```bash
TOKEN=$(curl -s -c /tmp/c.txt http://127.0.0.1:5050/api/session \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["csrf_token"])')

# dry-run
curl -s -b /tmp/c.txt -X POST http://127.0.0.1:5050/api/tools/install/ngspice \
     -H 'Content-Type: application/json' -H "X-CSRF-Token: $TOKEN" \
     -d '{"mode":"dry_run"}'

# live (needs both confirm and allow_live_execution)
curl -s -b /tmp/c.txt -X POST http://127.0.0.1:5050/api/tools/install/ngspice \
     -H 'Content-Type: application/json' -H "X-CSRF-Token: $TOKEN" \
     -d '{"mode":"live","confirm":true}'
```

---

## 12. Testing

```bash
.venv/bin/python -m pytest -q                                   # 395 passed, 5 deselected
ESIM_RUN_INTEGRATION=1 .venv/bin/python -m pytest tests/integration -m integration   # 5 passed
```

| File | Covers |
| --- | --- |
| `test_os_detector.py` | arch normalisation, OS facts, manager discovery, native ordering, capabilities, os-release, Rosetta |
| `test_package_managers.py` | adapter registry, allow-lists, privilege rules, elevation display, detection, functional state |
| `test_privileges.py` | Unix root and Windows Administrator detection, fail-closed probes |
| `test_command_policy.py` | destructive verbs, option overrides, URLs/paths, shells and executable substitution |
| `test_dependency_checker.py` | all seven statuses, optional tools, policy, overrides, multi-install, summary |
| `test_version_manager.py` | parsing, numeric comparison (`4.200` vs `5.0`), policies, classification, explanation |
| `test_tool_manager.py` | plan generation per manager, privilege policy, blocked plans, dry-run isolation, live verification, timeout/diagnosis, job conflicts |
| `test_config_manager.py` | schema, injection attempts, privileged consistency, policies, atomic save, backups |
| `test_error_diagnostician.py` | every rule, priority ordering, timeout short-circuit |
| `test_executor.py` | dry-run spawns nothing, argv + `shell=False`, timeout, missing binary, cancel |
| `test_health_doctor.py` | finding families, grouping, severity ordering, weighted score, optional exclusion |
| `test_security.py` | Host/Origin/fetch-metadata/CSRF/content-type rules, integration through the API |
| `test_api.py` | every route, envelope, confirmation gates, filters, config round-trip, log download, headers |
| `test_refinements.py` | installation state vs job history, health verdict, Python 3.9 advisory, macOS shim handling, optional-tool roles, live opt-in, audit-trigger collapsing |

`tests/integration/` contains read-only host tests (real detection, real scan, real health score, real
config validation). They are opt-in and never install anything.

**Observed results (macOS 26.7.1 / M4, 2026-11-16):** `pytest -q` → `368 passed, 5 deselected`;
`ESIM_RUN_INTEGRATION=1 pytest tests/integration -m integration` → `5 passed`.
Python 3.9.6 is the only interpreter installed on the verification host; Python 3.12 was not run locally.
That run is kept as a historical record; the suite has since grown (see below).

**Latest verification (macOS 26.7.1 / M4, 2026-11-23):** `pytest -q` → `395 passed, 5 deselected`;
`ESIM_RUN_INTEGRATION=1 pytest tests/integration -q -m integration` → `5 passed`;
`python -m compileall -q core app.py tests` and `git diff --check` both clean. The 27 additional cases
cover package-identifier requirements for `install`, accepted install commands, and identifier-free
`upgrade`.

**CI.** `.github/workflows/ci.yml` runs the unit suite on Ubuntu, Windows and macOS with Python 3.9 and
3.12 (six unit jobs), host integration checks on all three operating systems (three jobs), and a
compile/syntax check (one job). That is ten configured jobs; their current status must be read from the
Actions tab — this document does not report a passing run as evidence. CI verifies the tested code paths
across the configured environments; it does not prove that a real package installation succeeded on every
operating system.

Then open **Actions → CI** on GitHub to inspect the six unit jobs, three host integration jobs and one
syntax-check job. Use **Run workflow** (`workflow_dispatch`) to rerun the workflow without a push.


---

## 13. Supported OS and package managers

| Platform | Manager | Detection | Plan/dry-run | Live install |
| --- | --- | --- | --- | --- |
| macOS 26.7.1 arm64 (M4) | Homebrew 7.0.12 | **Verified on the development host** | **Verified** | Automated-test verified with mocked subprocess; **not executed** on the host |
| macOS x86_64 | Homebrew | Implemented; x86_64 branch unexercised | Implemented | Not executed |
| Ubuntu/Debian | APT | Implemented; CI runs host detection on Ubuntu | Implemented | Not executed here |
| Fedora/RHEL | DNF | Implemented | Implemented | Not executed |
| Windows | winget | Implemented; CI runs host detection on Windows | Implemented | Not executed |
| Windows | Chocolatey | Implemented | Implemented | Not executed |
| WSL | APT | Implemented, reported as WSL | Implemented | Not executed |

### Version requirements: documented reference vs configured policy

**Minimum vs recommended.** *Minimum* is the floor a tool must reach to be usable; *recommended* is the
newer target the manager suggests but does not enforce, and it drives the `UPDATE_AVAILABLE` status.
Both values are configuration (`config/tools_config.json`), never code.

- **GHDL minimum 3.0.0 is project-defined policy, not a verified official FOSSEE minimum.** No FOSSEE
  source pins a GHDL version for current eSim: the legacy NGHDL document cites GHDL 0.37 (LLVM) and the
  eSim 2.6 installer installs the distribution `ghdl-llvm` package without a version constraint. The
  recommended 4.0.0 is advisory only.
- **Ngspice minimum 36.0.0 is project-defined policy, not a verified official FOSSEE minimum.** NGHDL
  documents *Ngspice v35+* and eSim 2.6 bundles/updates Ngspice 45.2; 36.0.0 is a conservative floor chosen
  for this project. The recommended 42.0.0 is advisory only.

| Tool | Documented reference | Configured minimum | Configured recommended | Why they differ |
| --- | --- | --- | --- | --- |
| KiCad | eSim 2.6 installer: *"this eSim needs … KiCad >= 7"* (per-Ubuntu targets 7/8/9); eSim 2.5 manual names KiCad 6.0 | 7.0.0 | 8.0.0 | Matches the current installer's floor. The 2.5 manual's 6.0 predates the KiCad-9 netlister and is not used as the floor. |
| Ngspice | eSim 2.6 bundles/updates Ngspice 45.2 via NGHDL; NGHDL documents *Ngspice v35+* | 36.0.0 | 42.0.0 | **Project-defined policy, not a verified official FOSSEE minimum.** Stricter than NGHDL's 35+ and below the bundled 45.2. |
| Verilator | eSim 2.6 installer: *"needs Verilator 5"*; legacy NGHDL document says 4.210 | 5.0.0 | 5.0.0 | **Corrected** from 4.200 to the documented eSim 2.6 requirement. |
| GHDL | eSim 2.6 installs the distribution `ghdl-llvm` package; legacy NGHDL document says GHDL 0.37 (LLVM) | 3.0.0 | 4.0.0 | **Project-defined policy, not a verified official FOSSEE minimum.** 0.37 is the pre-1.0 numbering from older NGHDL builds; no 2.6 package pin exists. |
| Python | eSim requires Python 3 (`python3-full` in the installer) | 3.8.0 | 3.11.0 | Project policy: the macOS system interpreter 3.9.6 is supported; 3.11 is the recommended target. |
| Git | eSim installer installs `git` for fetching/updating source | 2.30.0 | 2.40.0 | Optional at runtime; the floor is policy. |

Sources: `FOSSEE/eSim` `INSTALL` and `Ubuntu/install-eSim.sh` (v2.6), `FOSSEE/nghdl` README, eSim 2.5 manual,
eSim 2.6 release notes. Values that are not stated by FOSSEE are marked as policy above rather than
presented as official requirements, and no version-comparison logic changed.

Status legend: *Verified on host* = executed here; *Automated-test verified* = exercised through mocked
subprocesses; *Not executed* = implemented and unit-tested but no real installation performed. Current
classification: **macOS** = implemented + automated tests + real-host detection/plan/dry-run verified;
**Linux (APT/DNF) and Windows (winget/Chocolatey)** = implemented + automated tests, real installation
**unverified**; no platform is claimed as real-install verified. Package
identifiers are configuration, not code. A manager that is absent or unusable is reported as such; the
manager never invents a command.

---

## 14. Security model

- `shell=False`, argv lists only. Configured commands must start with an executable allowed for that
  manager and may not contain `;`, `|`, `&`, backticks, redirects, `$(`, newlines, `sudo`, `doas`,
  `pkexec` or a shell binary.
- The probe allow-list is separate from the install allow-list.
- Host validation (loopback only, blocks DNS rebinding), Origin validation, `Sec-Fetch-Site` check,
  per-session CSRF token in a signed HttpOnly SameSite=Strict cookie, JSON content type for mutations.
- No endpoint can execute an arbitrary command: tool ids resolve against configuration and nothing
  interpolates request data into argv.
- Live mutation requires `mode: live`, `confirm: true` and `allow_live_execution`; the CLI requires
  `--live --yes`.
- Privilege escalation is never automatic and cannot be enabled by configuration.
- Hard timeouts, closed stdin, non-interactive environment, truncated output, exit-code checks.
- CSP, `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `no-store`.
- Configuration writes are validated, backed up and atomic.

---

## 15. Known limitations

- **No successful live installation was completed on the verification host.** A live GHDL installation
  was attempted through Homebrew but was blocked because the GHDL cask is disabled by its Gatekeeper
  check. The downloaded official binary also failed macOS Gatekeeper assessment and was not executed.
  The live execution path is covered by mocked tests.
- Ubuntu/Fedora/Windows command paths are implemented and unit-tested, and CI detects the OS and package
  managers there, but a real install was not performed on those systems.
- Live verification proves the tool is *detectable* after the operation; it does not diff the whole
  package database.
- Cancellation is cooperative between steps; a running package-manager process is allowed to finish.
- Single-process Flask server with in-memory job state — do not run it behind multiple workers.
- The security model is single-user loopback protection, not multi-user authentication.
- Library-conflict detection only inspects `DYLD_LIBRARY_PATH` / `LD_LIBRARY_PATH`.
- Version comparison is numeric with pre-release awareness, not a full range resolver.
- Optional-tool status is advisory: it never lowers the health score. GHDL, Verilator and Git are optional;
  Git is source management only (see the classification note in §1).
- The Python 3.9 end-of-life advisory is informational: the manager never upgrades or replaces the
  Apple-managed system interpreter.
- Live execution is disabled until `allow_live_execution` is set to `true`; that is intentional.
- Python 3.12 compatibility was exercised by CI, but not locally because only Python 3.9.6 is installed
  on the verification host. Python 3.11 is not part of the CI matrix.

---

## 16. Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| `ModuleNotFoundError: flask` | Use `.venv/bin/python app.py` |
| `403 CSRF_TOKEN_INVALID` | Reload the dashboard (it fetches a fresh token), or use `/api/session` in scripts |
| `403 HOST_REJECTED` | Use `127.0.0.1`/`localhost`; a different hostname means DNS rebinding protection |
| `403 ORIGIN_REJECTED` | A cross-site or different-port page tried to call the API |
| `CONFIG_INVALID` | The JSON is broken or fails validation; paths are listed in the editor |
| `NO_PACKAGE_MANAGER` | No supported manager on `PATH` |
| `PACKAGE_UNAVAILABLE` | That manager has no entry for the tool (e.g. ngspice has no winget package) |
| `NEEDS_ELEVATION` | Run the shown command yourself; escalation is intentionally not automated |
| Live disabled | `settings.allow_live_execution` is `false` |
| `VERSION_UNKNOWN` | The banner did not match `version_regex`; check the probe command on the card |
| `409 OPERATION_CONFLICT` | Another operation is running; wait or cancel it |
| Port 5000 busy | `--port 5050` |

macOS note: `/usr/bin/git` and Homebrew's `git` are different installations. The doctor reports the
duplicate (H4) instead of silently picking one; `PATH` order decides which runs.

---

## 17. Walkthrough & Capabilities

This section describes the end-to-end capabilities of the dashboard and what each one proves.

**1. Host and toolchain detection.** On load, the header reports the normalised OS version, CPU
architecture and package manager (for example `macOS 26.7.1 · arm64 · Homebrew 7.0.12`). The Toolchain
section renders one card per configured tool with its detected executable, installed version, minimum and
recommended bounds, the derived status and — separately — the last operation, so installation state is
never confused with execution history.

**2. Planning and dry-run execution.** *Install* / *Update* are the primary actions for a tool that needs
attention; *Check* and *Diagnose* are secondary. A plan is built server-side from the detected package
manager, the exact argv is shown, and dry-run mode simulates every step (`SIMULATED`, job id, “no system
state was changed”). A simulated run never alters the installation badge.

**3. Diagnostic verdict.** The Health Doctor combines ten read-only checks into a verdict — *Healthy*,
*Setup needed*, *Attention required* or *Critical* — plus one counts line (`2 required dependencies missing
· 2 optional dependencies missing`) and the weighted 0–100 score in a collapsible breakdown. Findings show
Cause and Fix separately; optional tools explain their role (GHDL → VHDL, Verilator →
Verilog/SystemVerilog); *Preview fix* prints the planned command without executing it.

**4. Configuration validation and backups.** The editor exposes the relative path
`config/tools_config.json`, flags unsaved changes, and enables Save only when the document is dirty.
*Validate* reports errors per JSON path and blocks saving. A save that genuinely changes the document
first copies the previous file to `tools_config.json.bak.<UTC>`, then replaces it atomically; an identical
document is skipped without a backup, and a first save has no previous file to preserve. The backup list
refreshes after each save and shows filenames with sizes.

**5. Live execution (opt-in, platform-dependent).** With `allow_live_execution` enabled and the amber
LIVE banner visible, a live operation requires explicit confirmation of the exact argv. Privileged package
managers return `NEEDS_ELEVATION` with a copy-pasteable command instead of escalating. A GHDL live
installation was attempted on the development host but blocked by macOS Gatekeeper; no successful
installation was completed (see §15).

**6. Verification and audit.** After a live run the manager performs a fresh scan; the badge changes only
when the new version is actually detected. Every step is recorded in `logs/manager.log` with a UTC
timestamp, job id, mode, command, exit code and outcome, filterable by severity, tool and date, and
downloadable as a text file.

## 18. Submission checklist

- [x] Launches on macOS 26.7.1 / Apple Silicon (Python 3.9.6, Flask 3.1.3)
- [x] Detects real OS, build, architecture and package managers (Homebrew 7.0.12, functional)
- [x] Detects installed tools and versions (Python 3.9.6 `UPDATE_AVAILABLE` under the `recommended`
      policy with the verified 2025-10-31 end-of-life advisory; Git 2.50.1 `HEALTHY` as optional)
- [x] Required/optional split matches the documented runtime contract (Git optional: source management
      only)
- [x] Distinguishes missing required (KiCad, Ngspice) from missing optional (GHDL, Verilator)
- [x] Generates valid platform-specific commands and previews them
- [x] Dry-run executes nothing and reports `SIMULATED` (asserted in tests)
- [x] Live mode requires explicit confirmation in UI, API and CLI
- [x] Privileged operations never escalate; the exact command is shown
- [x] Health Doctor explains its score from five weighted components and a Setup needed verdict
- [x] Audit log persists, filters and downloads
- [x] Local API protected by Host, Origin, CSRF and content-type checks
- [x] `pytest`: unit suite passing, plus the opt-in read-only integration tests on this host
- [x] CI configured for Ubuntu, Windows and macOS (ten jobs); pass/fail belongs to the Actions run, not this checklist
- [x] README and DESIGN_DOC describe the shipped implementation

> **No successful live installation was completed on the development host.** The GHDL Homebrew
> attempt was blocked because its cask is disabled by the macOS Gatekeeper check. The downloaded official
> binary was also rejected by Gatekeeper and was not executed. The live execution workflow is covered by
> mocked subprocess tests.

---

### FOSSEE requirements coverage

| Requirement | Status |
| --- | --- |
| Detect OS, architecture and package managers | **Fulfilled**, verified on macOS; CI detects Ubuntu/Windows |
| Detect tools, versions and required/optional split | **Fulfilled**, verified on host |
| Generate platform-specific install/update commands | **Fulfilled**, unit-tested for Homebrew/APT/DNF/winget/Chocolatey |
| Dry-run must not touch the system | **Fulfilled**, asserted by tests and verified on the host |
| Live execution authorization | **Fulfilled**; disabled by default, confirmation + backend gate |
| Health Doctor scoring and findings | **Fulfilled**, 67/100 `Setup needed` reproduced from the formula |
| Audit logging, filters, UTC, downloads | **Fulfilled**, verified on host |
| Real installation on the development host | **Not successfully completed** — GHDL attempt blocked by macOS Gatekeeper |
| Real installation on Windows/Linux | **Unverified** — implemented and mocked-test only |

## 19. Repository, contribution & submission

The submission is the source tree only: `app.py`, `core/`, `config/tools_config.json`, `static/`,
`templates/`, `tests/`, `docs/screenshots/`, `.github/workflows/ci.yml`, `README.md`, `DESIGN_DOC.md`,
`requirements.txt`, `pytest.ini`, `.gitignore` and `logs/.gitkeep`. Runtime state (`.venv/`, `logs/*.log`, `.pytest_cache/`,
`__pycache__/`, `config/*.bak.*`, `.freebuff/`, `.env*`) is ignored by `.gitignore`.

```bash
git init
git add -A
git status                      # confirm no virtualenv, logs or secrets are staged
git commit -m "eSim Tool Manager: FOSSEE Task 5 submission"
```

Contribution rules for this project: keep `subprocess` usage inside `core/executor.py`, add new package
managers as `ManagerSpec` entries plus configuration, and extend `tests/` with mocked subprocesses rather
than real installs. This is an independent implementation; the repository does not claim endorsement by
FOSSEE or IIT Bombay.

## 20. License / attribution

Independent screening submission for the FOSSEE Winter Internship 2026 task. eSim, Ngspice, KiCad, GHDL,
Verilator, Homebrew, APT, DNF, winget and Chocolatey belong to their respective projects. No endorsement
by FOSSEE or IIT Bombay is implied.
