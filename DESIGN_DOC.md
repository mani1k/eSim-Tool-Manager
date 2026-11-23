# eSim Tool Manager — Design Document

Version 2.0 · implementation description for the FOSSEE Winter Internship 2026 screening task

This document describes the code that exists in this repository. Anything that could not be verified on
the development machine is marked as unverified, and §20 lists the limitations explicitly.

---

## 1. Problem statement

eSim is an open-source EDA environment for circuit design, simulation and PCB layout. It relies on
external software: **Ngspice** (analogue simulation), **KiCad** (schematic/PCB), **Python 3**, **GHDL**
(VHDL via NGHDL) and **Verilator** (Verilog/SystemVerilog via NgVeri). **Git** is used only to clone or
update eSim's source, so it is tracked as optional rather than a runtime dependency.

On a fresh machine the user faces:

1. **Discovery.** Is a tool installed, where, and which version? Several copies may exist
   (`/usr/bin/git` and `/opt/homebrew/bin/git` are different builds on one Mac).
2. **Correctness.** "Installed but too old", "installed but incompatible", and "not installed" are
   different problems needing different guidance.
3. **Platform divergence.** Homebrew casks, `apt-get`, `dnf`, `winget` and Chocolatey differ in package
   identifiers, privilege requirements and output formats.
4. **Irreversibility.** Install scripts mutate the machine immediately, so a wrong guess is expensive.
5. **Opaque failures.** Package-manager errors are long and platform-specific.
6. **No audit trail.** Nothing records what was attempted, in which mode, with what result.

## 2. Objectives

- One manager that detects, plans, simulates, executes, verifies and diagnoses.
- **Safety first:** dry-run by default; explicit confirmation for anything that changes the host; no
  automatic privilege escalation; no arbitrary command execution through the API.
- **Honesty:** never report success that a fresh scan has not confirmed.
- Modular architecture with one responsibility per module and unit-testable boundaries.
- Cross-platform through adapters and configuration data, not platform-specific Python branches.
- A dashboard that is pleasant to use and a CLI that is scriptable, both on the same service layer.
- Documentation that matches the code, including the limitations.

## 3. Solution overview

A local Flask application plus a CLI over one Python service layer:

* Detection is read-only and cached briefly.
* Every mutation is a reviewed **plan** (a list of `PlannedCommand` argv arrays).
* Plans are executed by **one** executor that refuses to spawn anything in dry-run.
* Live results are **verified** by a fresh scan; failed verification is a failed operation.
* Failures are classified by a deterministic rule table.
* Every attempt is written to a structured audit log and streamed to the dashboard.
* The HTTP surface is guarded: loopback Host, same Origin, per-session CSRF token, JSON bodies.

## 4. Architecture

```mermaid
flowchart TB
    subgraph presentation["Presentation"]
        UI["Dashboard<br/>HTML5 · CSS3 · vanilla JS"]
        CLI["CLI<br/>argparse"]
    end

    subgraph api["API layer — app.py"]
        guard["request guard<br/>Host · Origin · CSRF · content type"]
        routes["Flask routes<br/>validation · envelopes · status codes"]
        sse["SSE streaming<br/>/api/logs/stream · /api/jobs/&lt;id&gt;/stream"]
    end

    subgraph orchestration["Orchestration"]
        jobs["job_manager<br/>threads · locks · job events"]
        tools["tool_manager<br/>plan → execute → verify → diagnose"]
    end

    subgraph services["Services"]
        pm["package_managers<br/>adapter per manager"]
        osd["os_detector"]
        dep["dependency_checker"]
        ver["version_manager"]
        exe["executor<br/>(only subprocess call site)"]
        doc["health_doctor"]
        diag["error_diagnostician"]
        cfg["config_manager"]
        sec["security"]
        log["logger"]
    end

    subgraph data["State"]
        jsoncfg[("config/tools_config.json")]
        jsonl[("logs/manager.log")]
    end

    UI -->|"JSON + CSRF token"| guard
    guard --> routes
    CLI --> services
    CLI --> tools
    routes --> jobs
    routes --> tools
    routes --> sse
    jobs --> tools
    tools --> pm
    tools --> dep
    tools --> exe
    tools --> diag
    jobs --> log
    dep --> pm
    dep --> osd
    dep --> ver
    dep --> exe
    doc --> dep
    doc --> pm
    doc --> exe
    cfg --> pm
    cfg --> jsoncfg
    log --> jsonl
    guard -.-> sec
```

Dependency direction is strictly downward. No service imports Flask; `tool_manager` is the only operation
orchestrator; `job_manager` knows concurrency but nothing about tools; adapters never import
`os_detector`, which avoids a cycle.

## 5. Module breakdown

| Module | Responsibility | Key API | Deliberately excluded |
| --- | --- | --- | --- |
| `models.py` | Enums, dataclasses, JSON-safe serialisation | `ToolStatus`, `RuntimeStatus`, `PrivilegePolicy`, `VersionPolicy`, `ToolReport`, `OperationPlan`, `HealthComponent`, `to_jsonable` | Logic, I/O |
| `package_managers.py` | One adapter per manager: detection, functional check, native ordering, executable allow-lists, privilege rules, elevation display | `SPECS`, `ADAPTERS`, `get_adapter`, `detect_all`, `native_order`, `preferred_manager`, `describe_matrix` | Config parsing, tool state |
| `os_detector.py` | OS family/version/build/kernel, architecture, Rosetta/WSL, manager matrix, executable name variants | `detect_system`, `detect_package_managers`, `executable_names`, `which_any`, `capabilities` | Tool inspection |
| `version_manager.py` | Parse, compare, extract, classify against a policy, explain | `parse_version`, `compare`, `classify`, `extract_version`, `explain` | Running commands |
| `dependency_checker.py` | Candidate discovery, realpath, broken links, probes, multi-install annotation, status + policy | `check_tool`, `check_all`, `scan_candidates`, `installs_for`, `summarize` | Installing, raising on missing tools |
| `executor.py` | The only subprocess call site: argv, `shell=False`, timeout, closed stdin, non-interactive env, dry-run short-circuit | `probe_argv`, `run_plan`, `build_env`, `is_available` | Policy |
| `error_diagnostician.py` | Ordered rule table → category, cause, numbered remediation | `diagnose`, `diagnose_result` | Retrying |
| `health_doctor.py` | Ten read-only checks, grouped findings, verdict + weighted score | `diagnose`, `finding_for_tool` | Editing PATH or packages |
| `config_manager.py` | Strict validation (adapters included), lookup, backup, atomic save | `ConfigManager`, `validate_config` | Business logic |
| `security.py` | Pure request-guard rules and CSRF token lifecycle | `evaluate_request`, `issue_csrf_token`, `host_is_allowed` | Flask specifics |
| `logger.py` | JSONL audit log, rotation, ring buffer, SSE fan-out, download | `log/info/warning/error`, `get_events`, `subscribe`, `download_text` | Blocking consumers |
| `tool_manager.py` | Plan construction, privilege policy, execution, verification, diagnosis emission | `build_plan`, `execute`, `diagnose_tool` | Threading, HTTP |
| `job_manager.py` | Job registry, bounded pool, locks, events, cancellation, status overlay | `submit`, `get`, `list_jobs`, `cancel`, `status_overlay`, `last_job_for` | Knowing what a tool is |
| `app.py` | App factory, guard, 20 routes, envelopes, filters, CLI | `create_app`, `filter_events`, `cli_main` | Business logic |

## 6. Data flow

### 6.1 Scan

```mermaid
sequenceDiagram
    participant UI as Dashboard
    participant API as app.py
    participant Cfg as config_manager
    participant Dep as dependency_checker
    participant PM as package_managers
    participant Ex as executor

    UI->>API: GET /api/tools
    API->>Cfg: load() + validate()
    API->>Dep: check_all(tools)
    loop per tool
        Dep->>PM: adapter for preferred manager
        Dep->>Dep: scan_candidates() — which, override, prefixes
        Dep->>Ex: probe_argv([exe, --version], timeout)
        Dep->>Dep: extract → parse → classify(policy)
        Dep->>Ex: probe other installations (bounded)
    end
    Dep-->>API: ToolReport[]
    API->>API: overlay job status (INSTALLING / SIMULATED / FAILED)
    API-->>UI: {tools, summary, last_scan}
```

`ToolReport.to_dict()` adds `display_status`: the detected status, replaced by a transient runtime status
only while a job for that tool is in flight or just simulated/failed.

## 7. Package-manager adapter architecture

```mermaid
classDiagram
    class ManagerSpec {
        +str id
        +str display_name
        +str executable
        +tuple families
        +bool requires_admin
        +tuple version_argv
        +tuple allowed_executables
        +str elevation_prefix
    }
    class PackageManagerAdapter {
        +detect(family) PackageManagerInfo
        +package_command(package, action) list|None
        +effective_privilege(package) bool
        +validate_command(argv, path) errors
        +elevation_display(argv) str
    }
    ManagerSpec <-- PackageManagerAdapter
    PackageManagerAdapter <-- ADAPTERS : homebrew/apt/dnf/winget/chocolatey
```

Design rules:

1. **Rules in code, data in configuration.** The adapter knows which executables may appear in a command
   targeting it and whether it needs root; the JSON knows the package identifier and switches. A user can
   fix a wrong package name without touching Python, and cannot validate a `sudo apt-get` command for
   Homebrew.
2. **Discovery is real.** `detect()` uses `shutil.which` and a version probe; `available` and `functional`
   are separate so "installed but broken" is visible.
3. **Missing package is normal.** `package_command` returns `None`; the plan becomes `PACKAGE_UNAVAILABLE`
   with the managers that *are* configured.
4. **Privilege cannot be downgraded.** `effective_privilege` returns true if the adapter requires admin,
   regardless of `privileged: false`. Validation rejects that contradiction up front.
5. **No automatic elevation.** Adapters only *format* the elevated command for the user.

Adding a manager means one `ManagerSpec` entry plus configuration keys — no changes to `tool_manager`,
`dependency_checker`, `app.py` or the UI.

### Platform support matrix

| Platform | Manager | Identifier strategy | Verification status |
| --- | --- | --- | --- |
| macOS arm64 (M4) | Homebrew | per-formula, `--cask` where required | Detection, planning and dry-run verified on the development host; live GHDL installation attempted but blocked because the Homebrew cask is disabled by its Gatekeeper check; no successful installation completed |
| macOS x86_64 | Homebrew | same formulae, `/usr/local` prefix | Implemented; x86_64 prefix branch unexercised |
| Ubuntu/Debian, WSL | APT | per-package, `apt-get install -y` | Implemented and unit-tested; host detection exercised only in CI |
| Fedora/RHEL | DNF | per-package, `dnf install -y` | Implemented and unit-tested; not exercised on a real Fedora host |
| Windows | winget | package ids such as `KiCad.KiCad` | Implemented and unit-tested; live install not performed |
| Windows | Chocolatey | per-package | Implemented and unit-tested; live install not performed |

Commands, identifiers and privilege flags live in `config/tools_config.json`, never in Python branches.
A manager that is absent, not functional, or has no entry for a tool produces `PACKAGE_MANAGER_UNUSABLE`,
`MANUAL_INSTALL_REQUIRED` or `PACKAGE_UNAVAILABLE` instead of a guessed command. Detection, planning and
dry-run are platform-independent because the adapter layer normalises them; **only macOS/Homebrew has been
run against a real host in this environment**, and that distinction is preserved in every compatibility
claim.

## 8. Status model (deterministic precedence)

| Order | Status | Condition | Reason shown |
| --- | --- | --- | --- |
| 1 | `DETECTION_ERROR` | probe timed out, could not launch, or raised | error preserved verbatim |
| 2 | `NOT_INSTALLED` / `OPTIONAL_MISSING` | no candidate exists (PATH, override, prefixes) | required vs optional from config; broken links mentioned |
| 3 | `VERSION_UNKNOWN` | executable present but no/unparseable version | says whether command or output is at fault |
| 4 | `INCOMPATIBLE` | parsed version < `min_version` | names the minimum |
| 5 | `UPDATE_AVAILABLE` | `min_version` ≤ v < recommended, policy `recommended` | names both bounds, never calls it broken |
| 6 | `HEALTHY` | meets the configured policy | states the target |

Transient states come from the job engine and never overwrite detection in storage: `INSTALLING`,
`UPDATING`, `SIMULATED`, `FAILED`.

**Two separate fields, deliberately.** `display_status` is always the detected installation state; only a
queued/running job changes it to `INSTALLING`/`UPDATING`. Everything a job produced after it finished is
reported as `last_operation {job_id, label, state, mode, created_at, ended_at}`, so a simulated install is
visible as history while the badge still says `NOT_INSTALLED`. A tool whose manager has no package for
the host is additionally reported as `package_available: false` and plans return `PACKAGE_UNAVAILABLE`
with *Manual installation required*.

## 9. Installation workflow

```mermaid
sequenceDiagram
    participant UI as Dashboard
    participant API as app.py
    participant TM as tool_manager
    participant PM as package_managers
    participant JM as job_manager
    participant Ex as executor
    participant Dep as dependency_checker

    UI->>API: POST /api/tools/install/ngspice {mode, confirm} + CSRF
    API->>API: guard → mode → live? confirm + allow_live_execution
    API->>Dep: check_tool() (before snapshot)
    API->>TM: build_plan(tool, action, settings, before)
    TM->>PM: adapter.package_command + validate + effective_privilege
    Note over TM: blocked / needs_elevation / commands[]
    API->>JM: submit(exclusive=True, per-tool lock)
    alt conflict
        API-->>UI: 409 {busy_job_id}
    else accepted
        API-->>UI: 202 {job_id, plan}
        JM->>TM: execute(plan, mode)
        alt dry-run
            TM->>Ex: run_plan (spawns nothing)
            TM-->>JM: SIMULATED
        else live
            TM->>Ex: run_plan (argv, shell=False, timeout)
            TM->>Dep: fresh check_tool() — verification
            TM-->>JM: SUCCEEDED / FAILED / TIMEOUT
        end
        JM-->>UI: SSE events
    end
```

**Verification rule.** Live is `SUCCEEDED` only if, after exit code 0, a fresh scan finds the tool.
Otherwise the job is `FAILED` with a `PACKAGE_UNAVAILABLE`-style diagnosis (wrong prefix, GUI-only
package, or partial install).

**Privilege policy.** `privilege_policy: "manual"` (default) marks the plan `needs_elevation`, emits the
display command (with `sudo` only where the adapter defines it) and returns `NEEDS_ELEVATION`; nothing
runs. `"forbid"` blocks the plan with `PRIVILEGE_FORBIDDEN`. The manager never constructs or runs `sudo`.

**Already-elevated processes.** `core/privileges.py` performs a read-only, fail-closed check: effective
uid 0 on Unix, `IsUserAnAdmin()` on Windows, and `False` on any error. When the process is already
elevated, an approved privileged plan is executed as-is (`needs_elevation = False`, no display command)
while `"forbid"` still blocks it and live execution still requires the configuration flag plus explicit
confirmation. Elevation is detected, never requested or granted by the manager.

## 10. Dry-run workflow

```mermaid
flowchart LR
    A["Plan<br/>PlannedCommand[]"] --> B{mode?}
    B -->|DRY_RUN| C["emit SIMULATED<br/>'would execute …'"]
    C --> D["ExecutionResult<br/>simulated=True, executed=False"]
    D --> E["job state = simulated"]
    B -->|LIVE| F["subprocess.run(argv)<br/>shell=False · timeout · stdin=DEVNULL"]
    F --> G["exit code validation"]
    G --> H["fresh scan verification"]
```

Guarantees, each covered by a test:

1. No `subprocess.run` call in dry-run.
2. `ExecutionResult.ok` is false for a simulated step.
3. Job outcome is `simulated`; the API returns `verification: null`.
4. Steps are audited with `level: SIMULATED`.
5. The UI shows the commands without executing them.
6. The installation status is untouched: the card still shows the detected state and records the run as
   `last_operation` with `mode: dry_run`.

## 11. Version checking workflow

```mermaid
flowchart TB
    exe["candidate executable"] --> probe["{exe} --version<br/>timeout · argv"]
    probe --> extract["extract_version(output, regex)"]
    extract --> parse["parse_version<br/>numeric parts + prerelease"]
    parse --> policy{"version_policy"}
    policy -->|minimum| min{">= min?"}
    policy -->|recommended| rec{"< min?"}
    rec -->|yes| inc["INCOMPATIBLE"]
    rec -->|no| rec2{"< recommended?"}
    rec2 -->|yes| upd["UPDATE_AVAILABLE"]
    rec2 -->|no| ok["HEALTHY"]
    min -->|no| inc
    min -->|yes| ok
    parse -->|None| unknown["VERSION_UNKNOWN"]
```

Comparison pads missing components (`1.2 == 1.2.0`) and compares numerically component-wise, so `4.200`
is newer than `4.100` and older than `5.0`, and `3.9.6` is older than `3.11.0`; a pre-release sorts before
its release.

**Requirement provenance.** Floors are configuration policy, separated from documented references. The
configured *minimum* is the usable floor; the *recommended* value only produces `UPDATE_AVAILABLE` and is
never enforced:

- **GHDL minimum 3.0.0 — project-defined policy, not a verified official FOSSEE minimum.** The legacy NGHDL
document cites GHDL 0.37 (LLVM); eSim 2.6 installs the distribution `ghdl-llvm` package with no version pin.
- **Ngspice minimum 36.0.0 — project-defined policy, not a verified official FOSSEE minimum.** NGHDL
documents *Ngspice v35+*; eSim 2.6 bundles/updates 45.2. 42.0.0 is the advisory recommended value.

| Tool | Reference | Configured min/rec | Note |
| --- | --- | --- | --- |
| KiCad | eSim 2.6 installer requires major >= 7; 2.5 manual names 6.0 | 7.0.0 / 8.0.0 | Matches the current installer; 6.0 is superseded |
| Ngspice | eSim 2.6 bundles 45.2; NGHDL documents 35+ | 36.0.0 / 42.0.0 | **Policy, not verified FOSSEE minimum**; stricter than 35+, below the bundle |
| Verilator | eSim 2.6 installer requires Verilator 5; legacy NGHDL 4.210 | 5.0.0 / 5.0.0 | **Corrected** from 4.200 |
| GHDL | eSim 2.6 uses distro `ghdl-llvm`; legacy NGHDL 0.37 | 3.0.0 / 4.0.0 | **Policy, not verified FOSSEE minimum**; unverified against a 2.6 pin |
| Python | eSim needs Python 3 | 3.8.0 / 3.11.0 | macOS system 3.9.6 supported |
| Git | Installed by eSim for source management | 2.30.0 / 2.40.0 | Optional at runtime |

Sources: `FOSSEE/eSim` `INSTALL`, `Ubuntu/install-eSim.sh` (v2.6), `FOSSEE/nghdl` README, eSim 2.5 manual,
eSim 2.6 release notes. Comparison logic is unchanged; a floor is a configuration edit, never code.

## 12. Health Doctor workflow

```mermaid
flowchart TB
    start["diagnose(config, reports)"] --> checks
    subgraph checks["ten read-only checks"]
        h1["H1 required / optional missing · incompatible · detection error"]
        h2["H2 broken symlink"]
        h3["H3 PATH conflict / duplicate installation"]
        h4["H4 multiple versions"]
        h5["H5 environment (PATH_PREPEND, env vars, library paths)"]
        h6["H6 package-manager availability / functional state"]
        h7["H7 permissions"]
        h8["H8 architecture mismatch"]
        h9["H9 library duplication"]
        h10["H10 end-of-life advisory"]
    end
    checks --> group["group identical findings<br/>merge evidence + tool ids"]
    group --> rank["sort by severity"]
    rank --> score["weighted score"]
    score --> verdict["verdict: critical / setup_needed / attention_required / healthy"]
    verdict --> out["HealthReport{verdict, score, components, counts, findings}"]
```

Score:

```
required availability  = installed required tools / required tools            × 35
version compatibility  = mean credit(installed required tools)                × 25
                        (HEALTHY 1.0 · UPDATE_AVAILABLE 0.6 · UNKNOWN 0.5 · INCOMPATIBLE 0)
dependency integrity   = 1 − Σ penalties (broken link .25 · conflict .10 · duplicate .10) × 20
executable access      = runnable installed executables / installed executables × 10
configuration validity = 1 − environment penalties                             × 10
```

Optional tools are counted separately and clearly labelled as excluded. Each component is returned with
its weight, ratio, points and a human-readable detail line, so the dashboard and CLI can show exactly how
the number was produced. Points are rounded to one decimal for display and the score is
`round(Σ unrounded points)`; the live host (1 of 3 required installed, 0.6 version credit, clean
integrity/access/config) therefore shows `11.7 + 15.0 + 20.0 + 10.0 + 10.0 = 66.7 → 67/100`, which matches
the API response exactly. Every check is wrapped: one unexpected host condition becomes an informational
note rather than a failed request.

**Verdict, because the score alone is not a status.** Precedence: any `CRITICAL` finding that is not the
missing-required family → `critical`; otherwise missing required tools → `setup_needed`; otherwise a
required tool that is `UPDATE_AVAILABLE`, `INCOMPATIBLE`, `VERSION_UNKNOWN`, `DETECTION_ERROR`, or any
`ERROR`/`WARNING` finding → `attention_required`; otherwise `healthy`. `verdict_reason` is deliberately
qualitative ("Required dependencies are missing on this machine."); the numeric counts are rendered once by
the dashboard, so the same figure never appears three times in one panel. The dashboard colours the verdict
and the health KPI from the same value, so a 67/100 with two missing tools can never look green.
`missing_required` and `missing_optional` are separate counts, and the line under the score names both.

**Severity matters for penalties.** `dependency_integrity` only subtracts for `WARNING`/`ERROR` findings,
so the normal macOS `/usr/bin/git` Command Line Tools shim is reportable as `INFO` (`H4`) without lowering
the score. A duplicate in two user-managed prefixes still costs the full penalty. Optional tools carry the
per-tool `notes` text as evidence (GHDL: VHDL simulation; Verilator: Verilog/SystemVerilog) instead of a
generic sentence, and optional findings are informational by construction.

**Lifecycle advisory.** `PYTHON_EOL` in `version_manager` maps Python minor versions to their documented
last-supported date (3.9 → 2025-10-31, per python.org/PEP 596). A report for an end-of-life interpreter
gets `advisory`, which `H10` promotes to a `WARNING` with the EOL date and a recommendation to use a
virtual environment rather than replacing the Apple-managed interpreter. The advisory is informational; it
is not an instruction the tool will carry out.

## 13. Audit log and error diagnosis

Every record carries `id`, `ts` (UTC ISO-8601), `level`, `event`, `message`, `tool_id`, `mode`, `scope`,
`job_id`, `command`, `exit_code`, `status`, `recommendation` and any structured extras.

**Timestamps are stored and shown in UTC only** — console, audit table, job timeline, backups and the
header all render `YYYY-MM-DD HH:MM:SS UTC`; a local-time string is available only as a `title` tooltip.
Date filters are UTC calendar days, so what the filter selects is what the log shows.

**Trigger separation.** Scans and health checks carry `trigger: manual|auto`. An automatic refresh is
recorded only when the result (statuses, versions, verdict, finding ids) differs from the previous one, so
the dashboard's periodic reload does not inflate the log; a manual scan or *Run doctor* always writes an
entry. Installation jobs are separate `job_*` events with their own job id, so scan noise never hides real
operations. Configuration rejections are logged as `config_rejected` with the per-path reasons; the API
supports `level`, `tool_id`, `date` and `event` filters. The same records feed the live console, so the UI cannot display something the log does not have.

Error diagnosis is unchanged in spirit: an ordered regex table maps real output onto
`COMMAND_NOT_FOUND`, `PERMISSION_DENIED`, `PACKAGE_UNAVAILABLE`, `NETWORK_FAILURE`,
`DEPENDENCY_CONFLICT`, `VERSION_MISMATCH`, `REPOSITORY_ERROR`, `TIMEOUT`, `ARCHITECTURE_INCOMPATIBLE`,
`DISK_SPACE` and `UNKNOWN`, each with a cause and numbered remediation. Timeouts short-circuit the table.

## 14. Security model

```mermaid
sequenceDiagram
    participant B as Browser
    participant G as request guard
    participant R as route
    B->>G: GET /api/session
    G-->>B: csrf_token + session cookie (HttpOnly, SameSite=Strict)
    B->>G: POST /api/tools/install/x + X-CSRF-Token + Origin
    G->>G: Host loopback? Origin matches? Sec-Fetch-Site? JSON? token valid?
    alt any check fails
        G-->>B: 403/415 {code, message} + audit entry
    else allowed
        G->>R: dispatch
        R-->>B: 202 {job_id}
    end
```

| Threat | Control |
| --- | --- |
| DNS rebinding | `Host` must be a loopback name (`127.0.0.1`, `localhost`, `::1`) |
| Cross-site request forgery | per-session token in `X-CSRF-Token`, compared with `hmac.compare_digest` |
| Cross-site scripting / embedding | CSP `default-src 'self'`, `X-Frame-Options: DENY`, `nosniff` |
| Simple form posts | mutations require `application/json` and the token header |
| Command injection via configuration | argv arrays, `shell=False`, per-manager executable allow-list, metacharacter and privilege-wrapper rejection |
| Command injection via HTTP | request data never reaches argv; tool ids resolve against configuration |
| Privilege escalation | never automated; `NEEDS_ELEVATION` + copy-pasteable command; `privilege_policy` cannot be "automatic" |
| Accidental change | dry-run default, live **disabled by default** (`allow_live_execution: false`), explicit confirmation, CLI `--live --yes` |
| Interactive prompt hangs | `stdin=DEVNULL`, `HOMEBREW_NO_AUTO_UPDATE`, `DEBIAN_FRONTEND=noninteractive`, `GIT_TERMINAL_PROMPT=0`, timeouts |
| Secrets leakage | nothing reads credentials; environment is reported only as present/absent |

The model protects a **single-user local tool**. It is not multi-user authentication, and deploying it
beyond loopback would require real identity and authorisation.

## 15. Testing strategy

**Unit suite (default): 395 tests.** Subprocess is always mocked; no test installs, removes or upgrades a
package, binds a port, or writes outside `tmp_path`.

* Version parsing/comparison table, including `4.200` vs `4.100`, `4.200` vs `5.0`,
  `3.9.6` vs `3.11.0` and pre-releases.
* Every status, the `minimum` vs `recommended` policy, optional-tool handling.
* Adapter registry, allow-lists, privilege rules, elevation display, functional detection.
* Config validation: unknown keys, injection attempts, privileged contradictions, policies, atomic save,
  first-save/no-backup, unchanged-save skip, change-summary redaction, failed-replace preservation,
  backup listing through the API.
* Dry-run isolation, argv shape, timeout, exit-code propagation, verification-after-live.
* Health findings, grouping, severity ordering and the weighted score arithmetic.
* Security rules as pure functions plus integration through the API (Host, Origin, CSRF, content type).
* API routes: envelopes, confirmation gates, `404`/`409`/`423`, filters, config round-trip, download.
* Final-refinement regressions (`test_refinements.py`): dry-run never becomes the badge, the `INSTALLING`
  overlay clears when the job ends, verdict precedence (setup needed / attention / healthy), Python 3.9 →
  `UPDATE_AVAILABLE` + EOL advisory, macOS shim is `INFO` and penalty-free, optional notes become
  evidence, live disabled by default, automatic-refresh de-duplication, relative config path.

**Integration suite (opt-in, read-only): 5 tests.** `tests/integration/` uses the real host: OS and manager
detection against `shutil.which`, validation of the shipped configuration, a real scan and health score.
Run with `ESIM_RUN_INTEGRATION=1 pytest tests/integration -m integration`.

**CI.** `.github/workflows/ci.yml` runs the unit suite on Ubuntu, Windows and macOS with Python 3.9 and
3.12 (six jobs), host integration checks on all three operating systems (three jobs), and a compile/syntax
check (one job). These are ten configured jobs; the pass/fail result belongs to the Actions run and is
not asserted here. CI verifies the tested code paths across the configured environments; it does **not**
prove that a real package installation succeeded on every operating system.

## 16. Concurrency and job model

- `ThreadPoolExecutor(max_workers = settings.max_concurrent_jobs)` bounds concurrent processes.
- `_busy_tools: {tool_id → job_id}` — one operation per tool, `409` otherwise.
- A single global mutation slot, because package managers are not concurrency-safe.
- Each job keeps a bounded event history, replayed before live events, ending with an `end` frame.
- Cancellation sets a `threading.Event` checked between steps; a running process finishes.
- `status_overlay()` exposes the latest job's transient state to the tool cards without mutating the
  detection result.

## 17. API design

All JSON, enveloped, and guarded as in §14. `GET /api/health` returns `verdict`, `verdict_label`,
`verdict_reason`, `missing_required`, `missing_optional`, `score`, `components` and `findings`;
`GET /api/config` returns both the absolute `path` and the display `relative_path`.

| Group | Endpoints |
| --- | --- |
| Session | `GET /api/session` |
| Presentation | `GET /` |
| System | `GET /api/system` |
| Tools | `GET /api/tools`, `POST /api/tools/scan`, `POST /api/tools/plan/<id>`, `POST /api/tools/install/<id>`, `POST /api/tools/update/<id>`, `POST /api/tools/diagnose/<id>` |
| Health | `GET /api/health` |
| Jobs | `GET /api/jobs`, `GET /api/jobs/<id>`, `GET /api/jobs/<id>/stream`, `POST /api/jobs/<id>/cancel` |
| Logs | `GET /api/logs`, `GET /api/logs/stream`, `GET /api/logs/download` |
| Config | `GET /api/config`, `POST /api/config/validate`, `PUT /api/config` |

Codes: `INVALID_INPUT`, `CONFIRMATION_REQUIRED`, `LIVE_DISABLED`, `UNKNOWN_TOOL`, `NOT_FOUND`,
`OPERATION_CONFLICT`, `VALIDATION_FAILED`, `CONFIG_INVALID`, `HOST_REJECTED`, `ORIGIN_REJECTED`,
`CSRF_TOKEN_INVALID`, `CONTENT_TYPE_REJECTED`, `METHOD_REJECTED`, `INTERNAL_ERROR`.

## 18. Configuration management

`config/tools_config.json` is the single source of truth: schema version, settings, environment
requirements and one object per tool (identity, executables, probe, version bounds/policy, per-manager
packages, notes). `ConfigManager` owns the whole lifecycle:

1. **Load** — parse JSON, migrate legacy keys (`allow_privileged_execution` → `privilege_policy`), validate,
   and surface `CONFIG_INVALID` with per-path errors instead of failing the server.
2. **Validate** — `validate_config` rejects unknown keys, malformed ids, non-compiling regexes, impossible
   version bounds, unsupported managers, and any command array whose executable is not allowed for that
   manager or that contains shell metacharacters/privilege wrappers.
3. **Save** — validate first; refuse invalid documents; compare the serialised payload with the file on
   disk and return `changed: false` without writing or backing up when identical (if no configuration file
   exists yet, no backup is created); otherwise diff the old
   and new documents into a value-free change summary (`settings: …`, `tools added/changed/removed`, …),
   copy the previous file to `tools_config.json.bak.<UTC>` (collision-safe suffix), write `*.tmp`,
   `fsync`, then `os.replace`. On `OSError` the temporary file is removed and the previous valid file stays
   in place. A first save has no previous file, so it writes without a backup; the response reports
   `backup: null` and `summary: ["initial configuration"]`. The service re-reads the file after writing, so
   disk remains the source of truth.
4. **Audit** — `config_saved` carries `backup_created`, the backup filename and the change summary;
   `config_save_skipped` records an identical save. Only key/tool names are logged, never values.
5. **Reload/backup history** — `GET /api/config` returns raw text, the absolute `path`, the display
   `relative_path`, validation state and the backup list (name + size); the dashboard refreshes that list
   after every save and `app.py config backups` prints the same list.

Only keys present in the schema survive validation, so request data can never widen the command allow-list
and a save cannot bypass backend security checks.

## 19. Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| Python 3.9 host | `from __future__ import annotations`, no `match`, no runtime `X | Y`; suite runs on 3.9.6 |
| Package-manager output drift | per-tool regex, tolerant fallback, `VERSION_UNKNOWN` instead of guessing |
| Present-but-broken manager | `functional` flag blocks plans with `PACKAGE_MANAGER_UNUSABLE` |
| Large downloads unsuitable for a demo | dry-run is first-class and fully demonstrable |
| Non-interactive installs hanging | forced env, closed stdin, hard timeouts |
| Duplicate/conflicting installs | doctor reports them instead of silently choosing |
| CSRF token missing after restart | the dashboard refetches `/api/session` on failure |
| In-memory job state | documented single-process limitation |

## 20. Limitations

1. **No successful live installation was completed on the verification host.** A live GHDL installation was attempted through Homebrew but was blocked because the GHDL cask is disabled by its Gatekeeper check. The downloaded official binary also failed macOS Gatekeeper assessment and was not executed. The live execution path is covered by mocked tests.
2. Ubuntu/Fedora/Windows command paths are implemented and unit-tested; CI detects the OS and managers
   there, but no real install was performed on those systems.
3. Cancellation is cooperative between steps.
4. Single-process Flask server; no shared job store.
5. Security is loopback single-user protection, not multi-user authentication.
6. `H9` library-conflict detection is limited to directories in `DYLD_LIBRARY_PATH`/`LD_LIBRARY_PATH`.
7. Version comparison is numeric with pre-release awareness, not a full semver range resolver.
8. Homebrew `--cask` installs may require a GUI confirmation outside the tool's control.
9. Python's end-of-life advisory is informational; the manager never replaces the system interpreter.
10. Live execution stays disabled until the operator opts in (`allow_live_execution`).

## 21. Future enhancements

- Resumable installs with progress parsing (`brew` download progress, apt percentages).
- macOS `osascript`/Windows UAC approval flow that the user explicitly confirms, instead of copy-paste.
- Platform recipes (analogue flow, digital flow) that install and verify a named subset.
- Signed configuration with migrations across `schema_version`.
- A headless `--report` mode plus launchd/systemd unit for lab-machine fleets.
- Shared job store so the API can run behind multiple workers.

## 22. Verified environment

| Item | Value |
| --- | --- |
| OS | macOS 26.7.1, Darwin 25.6.0 |
| CPU | Apple M4, `arm64`, native (no Rosetta) |
| Package manager | Homebrew 7.0.12 at `/opt/homebrew/bin/brew`, functional |
| Python | 3.9.6 (`/usr/bin/python3`) inside `.venv` |
| Flask / pytest | 3.1.3 / 8.4.2 |
| Unit tests | **395 passed**, 5 deselected |
| Integration tests | **5 passed** (read-only host) |
| Observed scan | Python 3.9.6 `UPDATE_AVAILABLE` under the `recommended` policy (3.11) with the 2025-10-31 EOL advisory; Git 2.50.1 `HEALTHY` (optional, source management); KiCad, Ngspice `NOT_INSTALLED`; GHDL, Verilator, Git-optional `OPTIONAL_MISSING`/present |
| Observed health | **67/100 · verdict `setup_needed`** — availability 11.7/35 (1 of 3 required installed), versions 15/25 (0.6 credit for one installed required tool), integrity 20/20, access 10/10, config 10/10; findings: H1 missing KiCad/Ngspice (`CRITICAL`), H10 Python 3.9 EOL (`WARNING`), H1 optional GHDL/Verilator (`INFO`), H4 Git CLT shim (`INFO`, no penalty) |
| Git classification | **Optional** — the FOSSEE eSim 2.5 manual lists the runtime toolchain (Python 3, KiCad, Ngspice, GHDL, Verilator) without Git; packaged installers ship the tools, and Git is used only to clone/update eSim's own source. Reclassifying Git changes required availability from 2/4 to 1/3 and the score from 78 to 67; that is the formula reacting to a corrected required set, not a tuning change. |
| API security | verified with curl: no token → `403 CSRF_TOKEN_INVALID`; foreign Origin → `403 ORIGIN_REJECTED`; foreign Host → `403 HOST_REJECTED`; valid token → `200` |
