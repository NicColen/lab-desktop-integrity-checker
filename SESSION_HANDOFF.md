# Lab Desktop Integrity Checker

**14 December 2026 · V0.5.0-dev · Development handoff**

The tool reviews Windows records for issues that might affect a laboratory test. It runs offline using installed Windows PowerShell and produces a review list for a person to assess. V0.5 is implemented in the source tree. The next planned milestone is V0.6. Native validation and deployment remain open.

## Resume in another session

Copy this request into a new chat when you want to continue.

> Continue Lab Desktop Integrity Checker from the V0.5.0-dev handoff. Read SESSION_HANDOFF.md, AGENTS.md, PROJECT_HANDOFF.md, README.md, docs/INTEGRITY_CHECK_PLAN.md and docs/VALIDATION.md when available. Confirm which files and Windows tools you can actually access. Preserve prior handoffs, evidence and individual IT SID matching per desktop. Use synthetic tests only. Start with the V0.6 design for correlation, presentation-only grouping of duplicates, a restricted management summary and separate reviewer notes. If you only have this brief, work on the design and test cases. Do not claim code changes or Windows execution without access.

On mobile, this summary is enough for planning. On a development PC, use the current project folder or the verified **LDIC-0.5.0-dev-session-handoff.zip**. The development snapshot is separate from the archived V0.1.2 Hyper-V lab transfer. The older START-HERE-LAB.md applies only to that earlier release.

## Verify the desktop copy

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

The [private main branch](https://github.com/NicColen/lab-desktop-integrity-checker/tree/main) holds ongoing development. The V0.5.0-dev ZIP in `dist/` predates the first commit. Its manifest applies only to a fresh extraction of that ZIP. In a Git checkout, run the synthetic suite directly from the project root.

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

IT prepares CompanyITAdmins.csv from the blank template. FileReviewPaths.csv is optional and controls file reporting. No site identities or approved folders have been supplied. Keep both local and protected. Do not request employee records in a chat.

## Where to work

| File | Role |
|---|---|
| [README](README.md) and [project handoff](PROJECT_HANDOFF.md) | Setup, agreed behavior, unresolved points and prior decisions. |
| [Collector](src/LabIntegrity.psm1) and [review logic](src/Review.ps1) | Acquisition, dispatch, provenance, account classification, reports and per-source coverage. Event-specific helpers are beside them. |
| [File and device review](docs/FILE_DEVICE_REVIEW.md) and [activity review](docs/ACTIVITY_REVIEW.md) | Selection rules, source limitations and interpretation. |
| [Test suite](tests/Run-Tests.ps1), [validation record](docs/VALIDATION.md) and [research](docs/RESEARCH.md) | Reproducible synthetic checks, observed behavior and documented inputs. |
| [Milestones](docs/INTEGRITY_CHECK_PLAN.md#milestones) and [six-guest matrix](docs/VM_RESULTS_TEMPLATE.csv) | Remaining scope and native testing. |

Open report.html and review.csv for the main review. Check coverage.csv before interpreting results. events.csv, clock.csv, timezone.csv, file-device.csv and activity.csv retain supporting references. Inspect run.clixml, evidence and manifest-sha256.csv for provenance. Protect the whole case.

## Validation boundary

The recorded V0.5 run passed **596 synthetic assertions** on Windows PowerShell 5.1.26100.10248. Independent checks verified 313 files in 11 cases. A separate 5,000-event mock process run took 19.876 seconds and peaked at 242.5 MiB. Event objects still accumulate in memory. This does not establish a safe production volume.

Positive acquisition of a populated native EVTX, physical USB behavior, script policy, representative volume and interruptions, site configuration, and all six native OS and language combinations remain open. Local default script policy was Restricted. A disposable test process allowed the synthetic checks. No employee records were used. Check actual builds and available auditing before making claims.

## Suggested V0.6 acceptance checks

The four goals are in the milestone plan. The following implementation ideas are proposals for the next session.

1. **Correlation.** Keep associations explainable and source-aware. Test clock rollback, reboot boundaries, cross-desktop archives and reused identifiers. Leave conflicting evidence unresolved.
2. **Duplicate presentation.** Group demonstrably equivalent records across overlapping exports only in a derived view. Show counts and all original references. Same record ID on different computers, channels or after a reset must never suffice.
3. **Restricted summary.** Retain material observations, impact questions, evidence references, IT status and coverage limitations. Test that private identities, paths, settings and payloads stay out of management output.
4. **Independent notes.** Keep reviewer decisions outside the sealed case. Test that annotations leave original evidence, hashes and the manifest unchanged. Preserve prior notes and unresolved questions.

Rerun the synthetic suite after code changes. Record actual results and still-open native checks in docs/VALIDATION.md. Keep new requirements and user decisions distinct from these initial suggestions.
