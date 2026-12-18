# Lab Desktop Integrity Checker · Remote workstation handoff

**18 December 2026 · Collector V0.6.1-dev · USB pilot revision 3 · Windows 7 retest pending**

The Windows 7 sample stopped during collection with a missing PSObject property. The next check is a fictional sample on that spare using revision 3. Leave the failed attempt untouched. The revision 3 sample passed locally on Windows 11. No native Windows 7 fix has been confirmed. The checker reviews Windows records offline for human assessment.

## Resume in a new session

> Continue Lab Desktop Integrity Checker from the 18 December 2026 update. Read AGENTS.md, SESSION_HANDOFF.md, PROJECT_HANDOFF.md, README.md, docs/QUICK_PILOT.md and docs/VALIDATION.md. Check for V0.6.1-dev and the revision 3 package. Help me retest TEST-ONLY.cmd on the Windows 7 spare before live collection. Preserve incomplete attempts. Use synthetic data during development, never employee records. Do not change system settings. Keep per-desktop IT SID matching and track native results separately.

## 1. Continue from GitHub

Clone or update `main` from the [private repository](https://github.com/NicColen/lab-desktop-integrity-checker). Confirm the checkout contains the revision 3 ZIP and checksum linked below. Skip the offline patch and transfer-manifest steps for a current Git checkout. Commit `4ef89cf` and the December 17 snapshot contain the earlier revision 2.

~~~powershell
$work = Join-Path $env:LOCALAPPDATA 'LDIC-Dev-1218'
if (Test-Path -LiteralPath $work) { throw 'Choose a new clone location.' }
git clone --branch main https://github.com/NicColen/lab-desktop-integrity-checker.git $work
if ($LASTEXITCODE) { throw 'Clone failed.' }
Set-Location -LiteralPath $work
git status --short --branch
~~~

For an existing clean checkout on `main`, run `git pull --ff-only origin main`. Preserve any local changes before updating. Continue with section 3 from the project root.

Use the [revision 3 pilot ZIP](dist/LDIC-USB-Pilot-0.6.1-dev-r3.zip) and [digest](dist/LDIC-USB-Pilot-0.6.1-dev-r3.zip.sha256) for the spare desktop. The [pilot builder](tools/New-QuickPilot.ps1) checks 15 files against `3e77dac` and three against pinned V0.6.1-dev blob IDs. The December 17 handoff ZIP and its patch retain revision 2.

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
| Core | 690 | Parsing, acquisition failures, attribution and review |
| Case verification | 18 | Saved inventory, hashes and report consistency |
| Matrix | 31 | Guest ledger completeness and validation rules |
| Quick pilot | 43 | Local account mocks, consent, temporary launcher settings and reports |

These counts apply to the revision 3 checkout. The [validation record](docs/VALIDATION.md) includes separate revision 2 and revision 3 runs. The revision 3 sample passed both from a local folder and directly from the prepared USB on Windows 11. The independent verifier checked 22 files in each fictional case. Native Windows 7, live collection and the separate physical acceptance worksheet remain open.

## 4. Next operator decision and open gates

1. **Retest on the Windows 7 spare.** Use the prepared **USB-Pilot-R3** folder. For a fresh installation, verify the revision 3 ZIP against `3F0923035DD27B000C261E891E134D08F1A499D633D69514DD9B6B8E147E39AB` and extract to an unused location on approved, protected media. Preserve any previous results. Follow [the short pilot guide](docs/QUICK_PILOT.md).
2. **Run TEST-ONLY.cmd first.** Both launchers have approval for a temporary PowerShell process policy and use a local module path for compatibility. They leave saved policies alone. Company controls may block launch. This approval is limited to the pilot workflow. The manual collector and VM runbook retain their own instructions.
3. **Run START-PILOT.cmd only with authorization for the entire selected logs.** Enter a bare local IT name, never a password. For the smallest test press Enter for Security only. Independently confirm the designated account, full SID, computer, log scope and destination. Type COLLECT after approval. The helper rechecks the account and writes a per-run map. Review PILOT-RESULT.html and the Case folder. Save the manifest digest separately, eject safely, verify with [Test-LabCase](tools/Test-LabCase.ps1) on a trusted host and compare a known candidate against its XML. Record missing sources or attribution as gaps.
4. **Complete the independent offline and media checks.** The manual [Start-Integrity-Check.cmd](Start-Integrity-Check.cmd) uses an approved map for historical evidence. Obtain a known populated lab-only saved EVTX and matching computer assignment. Follow the [offline procedure](docs/DISPOSABLE_VM_VALIDATION.md#start-with-a-known-saved-file). All eight [physical USB acceptance rows](docs/USB_RESULTS_TEMPLATE.csv) still need their own recorded outcomes. Keep filled worksheets and any case data outside this project.
5. **Finish V1.0 validation.** Use the [six-guest runbook](docs/DISPOSABLE_VM_VALIDATION.md) and a protected working copy of the [VM worksheet](docs/VM_RESULTS_TEMPLATE.csv). All 45 scenarios per guest are pending across Windows 7 SP1, 10 and 11 in English and Chinese. Record both the Windows observation and collector verdict for each of the 270 rows. The ledger checker checks claims only. Native account lookup, real export and parsing, locale and build-specific schemas, policy, interruptions, volume and transfer remain open.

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
