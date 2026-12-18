# Lab Desktop Integrity Checker · Remote workstation handoff

**18 December 2026 · Collector V0.6.5-dev · USB pilot revisions 6 and 7 · Windows 7 SP1 zh-CN pilot passed**

Revision 5 failed while constructing EventLogQuery after the Security export. Revisions 6 and 7 use the direct file reader. Both passed their samples on the Windows 7 SP1 zh-CN spare and each read 380 Security records using installed PowerShell 2.0. The earlier R6-Offline-Review folder contains the separate Windows 11 replay of the revision 5 export.

**Independent review.** The [Windows 7 comparison](docs/VALIDATION.md) confirmed identical ordered event XML, all 304 shared review candidates and the one extra 1101 notice in revision 7. Its warning means Windows reported lost audit events. Collection and verification succeeded. Prefer revision 7 for future pilots. It also distinguishes empty sources and separates actor, target and group-member comparisons.

## Resume in a new session

> Continue Lab Desktop Integrity Checker with V0.6.5-dev, USB pilot revision 7. Read AGENTS.md, SESSION_HANDOFF.md, PROJECT_HANDOFF.md, docs/QUICK_PILOT.md and docs/VALIDATION.md. The Chinese Windows 7 spare passed the Security-only comparison. Review remaining validation gates before widening scope. Keep evidence and account maps off synced storage and outside Git. Preserve every case unchanged.

## 1. Continue from GitHub

The [private repository](https://github.com/NicColen/lab-desktop-integrity-checker) has a separate review branch for revisions 6 and 7. While the pull request is open, use `codex/usb-pilot-r6-r7` for the tested kits and updated host verifier. After merge, use `main` instead. Preserve any uncommitted work.

~~~powershell
$work = Join-Path $env:LOCALAPPDATA 'LDIC-Dev-1218'
if (Test-Path -LiteralPath $work) { throw 'Choose a new clone location.' }
git clone --branch codex/usb-pilot-r6-r7 https://github.com/NicColen/lab-desktop-integrity-checker.git $work
if ($LASTEXITCODE) { throw 'Clone failed.' }
Set-Location -LiteralPath $work
git status --short --branch
~~~

For an existing clean checkout, fetch the desired branch and switch to it before updating with `git pull --ff-only`. Preserve any local changes before switching. Continue with section 3 from the project root.

The [revision 7 ZIP](dist/LDIC-USB-Pilot-0.6.5-dev-r7.zip) and [digest](dist/LDIC-USB-Pilot-0.6.5-dev-r7.zip.sha256) are separate from the [revision 6 ZIP](dist/LDIC-USB-Pilot-0.6.4-dev-r6.zip) and [digest](dist/LDIC-USB-Pilot-0.6.4-dev-r6.zip.sha256). The [pilot builder](tools/New-QuickPilot.ps1) checks 10 files against `3e77dac` and eight against pinned blob IDs. The December 17 handoff ZIP and its patch retain revision 2.

## 2. Offline transfer option

The [handoff ZIP](dist/LDIC-Remote-2026-12-17.zip) and [SHA-256 companion](dist/LDIC-Remote-2026-12-17.zip.sha256) preserve the earlier 17 December snapshot. Keep the original digest separately. Its embedded notes and patch describe restoring the 23 changes onto the old `3e77dac` baseline before publication. Current `main` already includes those changes. The snapshot contains only blank site templates and pending worksheets. Original [historical chat exports](docs/HANDOFF_INVENTORY.md) remain on the originating machine.

On the recipient's trusted Windows development workstation, use installed Windows PowerShell 5.1 from the directory containing the two transfer files. Use a fresh, short, local folder outside cloud sync. The example uses your local application-data folder. If a policy blocks a command, stop and arrange an approved environment.

~~~powershell
$ErrorActionPreference = 'Stop'
$zip = (Resolve-Path -LiteralPath '.\LDIC-Remote-2026-12-17.zip').Path
$expected = (Read-Host 'Paste the ZIP SHA-256 retained separately').Trim()
$sidecar = ((Get-Content -LiteralPath ($zip + '.sha256') -Raw).Trim() -split '\s+')[0]
$actual = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
if ($actual -ne $expected -or $actual -ne $sidecar) { throw 'Stop. ZIP hash mismatch.' }
$master = Join-Path $env:LOCALAPPDATA 'LDIC-Master-1217'
if (Test-Path -LiteralPath $master) { throw 'Choose an unused master folder.' }
Expand-Archive -LiteralPath $zip -DestinationPath $master
& (Join-Path $master 'tools\Verify-LabTransfer.ps1')
~~~

Expect **79 verified transfer files**. The manifest excludes itself. Keep the verified master unchanged. Avoid writing tests, account maps, Git metadata or case files into the master. The outer ZIP hash is the independent check on the bundled verification script.

**Offline working copy.** For inspection and testing, copy the verified directory to a fresh location. No Git or network connection is needed. Leave the patch unapplied because this snapshot already contains its changes.

~~~powershell
$work = Join-Path $env:LOCALAPPDATA 'LDIC-Work-1217'
if (Test-Path -LiteralPath $work) { throw 'Choose an unused working folder.' }
Copy-Item -LiteralPath $master -Destination $work -Recurse -Force
Set-Location -LiteralPath $work
~~~

## 3. Establish a local baseline

On the writable copy, use installed Windows PowerShell 5.1 with site permission. The host tools and pilot regression suite require 5.1. Keep the collector compatible with stock Windows 7 SP1. These checks use fictional data.

~~~powershell
foreach ($suite in 'Run-Tests','CaseVerification.Tests','Matrix.Tests','QuickPilot.Tests') {
    powershell.exe -NoLogo -NoProfile -File (".\tests\" + $suite + '.ps1')
    if ($LASTEXITCODE) { throw ("Failed suite " + $suite) }
}
.\tools\Test-ValidationMatrix.ps1 -ResultsPath .\docs\VM_RESULTS_TEMPLATE.csv
~~~

| Suite | Source workstation result | What it checks |
|---|---:|---|
| Core | 736 | Parsing, acquisition failures, attribution and review |
| Case verification | 29 | Saved inventory, hashes, source warnings and report consistency |
| Matrix | 31 | Guest ledger completeness and validation rules |
| Quick pilot | 63 | Reader availability, sample failures, local account mocks, consent and reports |

These counts apply to revision 7. The [validation record](docs/VALIDATION.md) distinguishes the native Windows 7 pilot from the Windows 11 replay and samples. Use the OS and PowerShell fields in each report to identify the run.

## 4. Next operator decision and open gates

1. **Use revision 7 for further approved pilots.** Keep revision 6 available for comparison. The [short pilot guide](docs/QUICK_PILOT.md) explains how to review coverage before interpreting the results.
2. **Run TEST-ONLY.cmd first.** Both launchers have approval for a temporary PowerShell process policy and use a local module path for compatibility. They leave saved policies alone. Company controls may block launch. This approval is limited to the pilot workflow. The manual collector and VM runbook retain their own instructions.
3. **Run START-PILOT.cmd only with authorization for the entire selected logs.** Enter a bare local IT name, never a password. For the smallest test press Enter for Security only. Independently confirm the designated account, full SID, computer, log scope and destination. Type COLLECT after approval. The helper rechecks the account and writes a per-run map. Review PILOT-RESULT.html and the Case folder. Save the manifest digest separately, eject safely, verify with [Test-LabCase](tools/Test-LabCase.ps1) on a trusted host and compare a known candidate against its XML. Record missing sources or attribution as gaps.
4. **Complete the independent offline and media checks.** The saved Windows 7 Security export passed the [offline replay](docs/VALIDATION.md) on Windows 11. The [offline procedure](docs/DISPOSABLE_VM_VALIDATION.md#start-with-a-known-saved-file) and [physical USB acceptance rows](docs/USB_RESULTS_TEMPLATE.csv) still require their own recorded outcomes. Keep filled worksheets and all case data outside this project.
5. **Finish V1.0 validation.** Use the [six-guest runbook](docs/DISPOSABLE_VM_VALIDATION.md) and a protected working copy of the [VM worksheet](docs/VM_RESULTS_TEMPLATE.csv). Record each OS, language and scenario separately. A successful replay on the development host does not validate every native runtime.

## Decisions to preserve

- **Scope.** Windows-retained records on the testing desktop. Use synthetic or explicitly authorized lab-only inputs. Never access production employee records. No network or external modules at runtime. Launch manually from approved storage. The full preserved logs can contain activity outside the reporting filters.
- **Identity.** Each desktop has a separately created local company IT administrator. Use the exact computer recorded in each event and its verified full account SID. Never substitute a matching username, role, group, default Administrator, manager, target account or service identity. An IT match still needs approval review. Flag other, unknown, ambiguous and unconfigured actors. Keep all candidates visible and avoid misconduct scores.
- **Evidence.** Preserve full EVTX before parsing. Record provenance, SHA-256, integrity and coverage per source. Attempt disabled channels. Keep no matches, missing input, exclusions, denial, unsupported schemas, partial reads and failed integrity distinct. No matches cannot prove nothing changed. Use structured provider, ID, version and field checks across languages.
- **Compatibility.** Target Windows 7 SP1, 10 and 11 in English and Chinese. Keep runtime syntax compatible with stock Windows 7 PowerShell 2.0. Never enable it on modern Windows. Do not change auditing, channels, clocks, zones, system policy or source evidence. Deliberate clock tests require disposable VMs. Hyper-V is deferred and unnecessary for normal operation.

## What works in development

| Area | Current behavior |
|---|---|
| Acquisition | Guided input selection, read-only preview, full channel exports or archive copies, SHA-256, checkpoints and manifests. |
| Time and log integrity | Clock and time-zone candidates, log clears, logging disruptions and audit policy. Security 1102 uses Microsoft-Windows-Eventlog and namespaced UserData. Time-zone rules still require build checks. |
| People and access | Accounts, local groups, privileges, logons, remote and local sessions, and per-computer SID comparisons. |
| Files and devices | Approved folder audits, cautious links for unnamed deletions and external-device recognition. A device event cannot establish a transfer. Windows 7 is outside the documented 6416 range. |
| Software and reliability | Software, updates, services, tasks, registry scope, firewall, Defender, interruptions, crashes and selected storage and driver events. Process creation and PowerShell script metadata are optional. Raw activity and 4657 payloads stay in the preserved source. |
| V0.6 review | Source-local logon and path context, grouped presentations of duplicate records, a reduced management page and independent XML notes for individual events and coverage gaps. |

For the manual guided workflow, IT prepares CompanyITAdmins.csv from the blank template. The live pilot creates its own map beside each case. FileReviewPaths.csv is optional and controls file reporting. No site identities or approved folders have been supplied. Keep both local and protected. Do not request employee records in a chat.

## Where to work

| File | Role |
|---|---|
| [README](README.md) and [project handoff](PROJECT_HANDOFF.md) | Setup, agreed behavior, unresolved points and prior decisions. |
| [Collector](src/LabIntegrity.psm1) and [review logic](src/Review.ps1) | Acquisition, dispatch, provenance, account classification, reports and per-source coverage. Event-specific helpers are beside them. |
| [File and device review](docs/FILE_DEVICE_REVIEW.md) and [activity review](docs/ACTIVITY_REVIEW.md) | Selection rules, source limitations and interpretation. |
| [Reviewer guide](docs/REVIEW_WORKFLOW.md) | How to trace group members, interpret possible links, share a restricted summary and use `Add-LabReviewNote`. |
| [Test suite](tests/Run-Tests.ps1), [validation record](docs/VALIDATION.md) and [research](docs/RESEARCH.md) | Reproducible synthetic checks, observed behavior and documented inputs. |
| [Milestones](docs/INTEGRITY_CHECK_PLAN.md#milestones) and [six-guest matrix](docs/VM_RESULTS_TEMPLATE.csv) | Remaining scope and native testing. |

Open report.html and review.csv for the main review. Check coverage.csv before interpreting results. events.csv, clock.csv, timezone.csv, file-device.csv and activity.csv retain supporting references. Inspect run.clixml, evidence and manifest-sha256.csv for provenance. Protect the whole case.

The 5,000-event mock process run used about 327 MiB at peak. The collector still accumulates event objects in memory. Measure actual volumes on approved inputs before setting any production limit.

## V0.6 decisions to validate on target machines

The four goals are implemented in the development tree. The following checks remain important with authorized lab-only inputs.

1. Check the conservative 30-minute and 4,096-position limits against authorized records. Verify rollback, restart, logoff and conflicting identifier boundaries without inferring a human actor.
2. Compare `observations.csv` with real overlapping exports. Confirm every copy remains traceable and that `correlations.csv` uses each original's own source history.
3. Verify the case reference, review questions, IT status and coverage gaps in `management-summary.html`. Confirm with the site which disclosure and storage controls apply.
4. Retain `ManifestSHA256` independently. Verify note creation beside a protected copy under the actual permission and media policy. Check that older notes and all case bytes stay unchanged.

Rerun the synthetic suite after code changes. Record actual results and still-open native checks in docs/VALIDATION.md. Keep new requirements and user decisions distinct from these initial suggestions.
