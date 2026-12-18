# Updated project handoff — 2026-12-18

The [quick USB pilot](docs/QUICK_PILOT.md) uses a sample check before a confirmed live export. Revision 5 exported Security but could not construct its reader. Revisions 6 and 7 passed both steps on the Windows 7 SP1 zh-CN spare with installed PowerShell 2.0. Both read the same 380 Security records. Revision 7 correctly flagged the single 1101 notice about dropped audit events. See the [validation results](docs/VALIDATION.md).

Project: **Lab Desktop Integrity Checker**. The current user request supersedes the provisional mobile-chat name Windows Time Auditor.

For another session, start with the [workstation handoff](SESSION_HANDOFF.md). Prefer USB-Pilot-R7 for further approved tests. Preserve earlier cases and keep the full OS and language matrix open. The December 17 transfer is a historical revision 2 snapshot.

V1.0 validation has begun with the published V0.6.0-dev collector at `3e77dac`. Use the [validation kit guide](START-HERE-LAB.md) and [new host checks](docs/VALIDATION.md). Guest and physical-media results remain open.

**V0.6 review workflow.** The [reviewer guide](docs/REVIEW_WORKFLOW.md) covers source-local session associations, duplicate presentation, the reduced management report and independent notes. Retain the returned manifest hash separately. Keep every source, coverage exception and per-event account classification. The time and record limits are conservative implementation choices pending lab validation. [Tested behavior and open gates](docs/VALIDATION.md)

**Individual account mapping.** Each desktop has a separately created local IT administrator. The manual Start-Integrity-Check.cmd workflow requires an IT-approved CompanyITAdmins.csv with one exact computer name and unique full SID per desktop. The live pilot asks for the designated local account, checks eligibility and writes a separate map for each confirmed run. Resolve the mapping separately for each event. Unknown computers stay flagged. Keep real assignments out of the repository. [Map setup](README.md#set-up-the-local-it-account-map) · [Revised milestones](docs/INTEGRITY_CHECK_PLAN.md#milestones)

**V0.5 activity review.** Software and update records, service and task changes, scoped registry changes, protective controls and reliability candidates appear in activity.csv and the main reports. Process creation and PowerShell script metadata require separate selections. The guided launcher offers additional channels without changing legacy channel defaults. Treat service identities, target tokens, provider SIDs and reporting users separately from initiating subjects. Never infer misconduct from a match. Full activity and 4657 payloads stay in the restricted source. [Review guide](docs/ACTIVITY_REVIEW.md) · [Load and validation results](docs/VALIDATION.md)

FileReviewPaths.csv opts individual computers and folders into review of Security 4656, 4663, 4660 and 4670. Unresolved file activity is counted separately from matches. Security 6416 shows a registering account and device context. Device-to-file association needs independent corroboration. No approved site paths or actual device inventory have been supplied. [Configuration](README.md#choose-the-approved-folders) · [Interpretation and pilot checks](docs/FILE_DEVICE_REVIEW.md)

The account and session rules now cover local account changes, reset attempts, local groups, privilege assignment, successful and failed sign-ins, logoff, reconnect/disconnect and lock/unlock. All future checks must preserve the distinction between recorded subjects, affected accounts, group members and sessions. Every finding requires human review, including company IT matches.

**Packaged version V0.1.2.** The archived transfer kit includes hidden evidence and incomplete Security 4616/1102 handling. Its 96-assertion result belongs to that version. The current workspace has separate validation results. [Validation record](docs/VALIDATION.md)

## Reconciled V0.1

Portable offline PowerShell tool; target Windows 7, 10, 11, English and Chinese. Discover selected active channels, default/configured archive directories and explicit authorized archive roots. Preserve full EVTX before parsing. Hash copies with SHA-256 and capture source, acquisition parameters, runtime and errors. Parse structured XML, preserving payloads. Provide separate basic clock/time-zone CSVs plus combined HTML and coverage. Report no matches, unavailable sources, access failures, unvalidated schemas and partial traversals distinctly. Never modify evidence, enable channels, change audit policy, adjust clocks, install runtimes, or access production employee records during development.

## Conflicts resolved

* Mobile roadmap places hashing in V0.2 while evidence integrity appears in general scope. Current decision requires preservation, hashing and coverage in V0.1.
* Earlier advice narrowed investigation temporarily to clock changes. Current scope includes clock and time-zone candidates separately.
* Mobile event-ID tables imply general recognition for Kernel-General 1/22/24 and EventLog 6013. These are research leads. V0.1 preserves candidates with build-validation status, not claims of a manual time-zone change.
* PowerShell 2.0-compatible syntax is a Windows 7 portability target, not an instruction to install/enable that obsolete engine on modern Windows. Installed Windows PowerShell is used.
* Disabled is configuration, not proof that no retained history exists. Export is attempted regardless of enablement.
* Security 1102 belongs to Microsoft-Windows-Eventlog and uses a separate namespace inside UserData. It must not be filtered under Security-Auditing.
* 'Comprehensive' cannot imply exhaustive recovery: no VSS, historical registry, application, central collector or external backup enumeration in V0.1. Explicitly supplied EVTX extracted elsewhere can be included.

## Open information and release decisions

Original downloadable AGENTS.md/PROJECT_HANDOFF.md/README.md and ZIP are not present in this workspace and cannot be reconstructed verbatim from their chat descriptions. No later local development review was found. Recover those originals if available and append a reconciliation; do not replace preserved chat exports. Exact deployment builds, Windows 7 service pack/PowerShell/.NET versions, bitness, USB filesystem, expected log sizes and representative bilingual lab EVTX have not been provided. These affect release validation, not initial implementation.

Documented schemas are not proof of behavior on any target machine. Current synthetic tests verify parsing and handling of supplied XML; positive active/export and real EVTX behavior remain lab gates. No production evidence has been accessed. Test clock changes only in disposable VMs with snapshots and independent reference timing.

The revised milestones prioritize Windows records retained on the desktop. Defer Hyper-V for a controlled physical pilot with authorized lab-only evidence. Native compatibility remains open. Deliberate clock and zone tests require disposable VMs. The older snapshot/backup proposal is outside the current work.
