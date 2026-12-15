# Lab Desktop Integrity Checker

**15 December 2026 · V0.6.0-dev · Development handoff**

The tool reviews Windows records for issues that might affect a laboratory test. It runs offline using installed Windows PowerShell and produces a review list for a person to assess. V0.6 adds the [review workflow](docs/REVIEW_WORKFLOW.md). The next planned milestone is V1.0 validation. Deployment remains open.

## Resume in another session

Copy this request into a new chat when you want to continue.

> Continue Lab Desktop Integrity Checker from the V0.6.0-dev workspace. Read SESSION_HANDOFF.md, AGENTS.md, PROJECT_HANDOFF.md, README.md, docs/REVIEW_WORKFLOW.md, docs/INTEGRITY_CHECK_PLAN.md and docs/VALIDATION.md. Verify the source version and available tools. Preserve prior handoffs, evidence and individual IT SID matching per desktop. Use only synthetic data unless lab-only inputs are explicitly authorized. Review the remaining V1.0 gates and prepare the controlled validation work. Do not access employee records or change system settings. Claim only checks actually performed.

On mobile, this summary is enough for planning. For development use the source folder containing `src/Associations.ps1`, `src/ManagementSummary.ps1` and `src/ReviewNotes.ps1`. Confirm the collector version in `src/LabIntegrity.psm1`. The V0.5 handoff ZIP and the V0.1.2 Hyper-V lab transfer predate these changes.

## Verify the desktop copy

For V0.6, run `powershell.exe -NoProfile -File .\tests\Run-Tests.ps1` from the current project root when script policy permits. Compare the results with [validation](docs/VALIDATION.md). The previous ZIP verifier applies to the archived package only.

### Historical V0.5 ZIP

1. On a trusted Windows PowerShell 5.1 development machine, compare the ZIP hash with the value in the private handoff or originating chat. Extract to a fresh, short folder. Never extract over an existing project or case.
2. From the extracted root, verify the internal manifest **before** generating any outputs. The included transfer verifier requires Windows PowerShell 5.1 and checks the complete file set, including hidden files. It is separate from the collector's Windows 7 compatibility target.
3. Run the synthetic suite using the installed Windows PowerShell when local policy permits. A successful run writes a new folder under test-results. Use a clean extraction if checking the original package manifest again.

~~~powershell
# In the directory containing the ZIP
Get-FileHash -Algorithm SHA256 -LiteralPath .\LDIC-0.5.0-dev-session-handoff.zip

# In the freshly extracted root
powershell.exe -NoProfile -File .\tools\Verify-LabTransfer.ps1
# Check the verifier succeeded before running the tests
powershell.exe -NoProfile -File .\tests\Run-Tests.ps1
~~~

The source package includes both launchers, all source and tests, empty CSV templates, development documentation, the VM runbook and results template. It omits generated cases, raw mobile conversations, live site settings, Git metadata and prior ZIP files. The original handoffs stay in the original workspace.

The [private repository](https://github.com/NicColen/lab-desktop-integrity-checker/tree/main) was initialized with V0.5.0-dev. Check the version of your working copy before continuing. The ZIP in `dist/` predates the first commit. Its manifest applies only to a fresh extraction of that ZIP.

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

IT prepares CompanyITAdmins.csv from the blank template. FileReviewPaths.csv is optional and controls file reporting. No site identities or approved folders have been supplied. Keep both local and protected. Do not request employee records in a chat.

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

## Validation boundary

The V0.6 run passed **687 synthetic assertions** on Windows PowerShell 5.1.26100.10248. Independent checks verified 814 files in 29 synthetic cases, including the load fixture. A 5,000-event mock process run took 26.443 seconds and peaked at 327.3 MiB. Event objects still accumulate in memory. This does not establish a safe production volume.

Positive acquisition of a populated native EVTX, physical USB behavior, script policy, representative volume and interruptions, site configuration, and all six native OS and language combinations remain open. Local default script policy was Restricted. A disposable test process allowed the synthetic checks. No employee records were used. Check actual builds and available auditing before making claims.

## V0.6 decisions to validate on target machines

The four goals are implemented in the development tree. The following checks remain important with authorized lab-only inputs.

1. Check the conservative 30-minute and 4,096-position limits against authorized records. Verify rollback, restart, logoff and conflicting identifier boundaries without inferring a human actor.
2. Compare `observations.csv` with real overlapping exports. Confirm every copy remains traceable and that `correlations.csv` uses each original's own source history.
3. Verify the case reference, review questions, IT status and coverage gaps in `management-summary.html`. Confirm with the site which disclosure and storage controls apply.
4. Retain `ManifestSHA256` independently. Verify note creation beside a protected copy under the actual permission and media policy. Check that older notes and all case bytes stay unchanged.

Rerun the synthetic suite after code changes. Record actual results and still-open native checks in docs/VALIDATION.md. Keep new requirements and user decisions distinct from these initial suggestions.
