# Lab Desktop Integrity Checker

An offline **Windows PowerShell** tool for laboratory IT teams reviewing Windows event logs. It preserves full EVTX files, parses structured event XML and compares account identifiers with a verified per-desktop IT account map. Each report distinguishes events that warrant review from gaps in the available evidence.

**Pilot status** · [USB-Pilot-R7](docs/QUICK_PILOT.md) is the preferred build for authorized tests. Use synthetic or approved lab evidence only. [Validation record](docs/VALIDATION.md) · [Technical milestones](docs/INTEGRITY_CHECK_PLAN.md)

## How a case is built

| Stage | Method | Source |
| --- | --- | --- |
| Acquisition | Export selected channels or copy approved archives before parsing. Record source provenance, SHA-256 digests and acquisition failures. | [Collector](src/LabIntegrity.psm1) |
| Interpretation | Read EVTX with the .NET `EventLogReader` API. Resolve provider, event ID, version and named XML fields independently of localized message text. | [Parser](src/LabIntegrity.psm1) · [Schema tests](tests/AuditEvents.Tests.ps1) |
| Account comparison | Resolve the originating computer from each record and compare full security identifiers (SIDs). Preserve separate subject, target and group-member comparisons. | [Desktop policy](src/DesktopPolicy.ps1) · [Policy tests](tests/DesktopPolicy.Tests.ps1) |
| Session association | Link eligible events to a candidate logon within one contiguous Security log sequence. Require the same SID and nonzero logon ID, with limits of 30 minutes and 4,096 records. | [Association rules](src/Associations.ps1) · [Tests](tests/Associations.Tests.ps1) |

A record gap or a backward jump in event time breaks continuity. A possible session link helps a reviewer navigate the log. It cannot establish who was physically operating the computer. The [review workflow](docs/REVIEW_WORKFLOW.md) keeps notes separate from collected evidence and groups repeated records for display.

## What the pilot established

On one Windows 7 SP1 zh-CN spare running Windows PowerShell 2.0, revisions 6 and 7 both passed the sample check and read 380 Security records. Revision 7 flagged an event 1101 notice for dropped audit events that revision 6 omitted. The case shows why a successful parse can still leave incomplete coverage. An empty log, an unreadable log and a readable log with zero matches require different interpretations.

**USB pilot** · [Revision 7 ZIP](dist/LDIC-USB-Pilot-0.6.5-dev-r7.zip) · [SHA-256](dist/LDIC-USB-Pilot-0.6.5-dev-r7.zip.sha256) · [Revision 6 ZIP](dist/LDIC-USB-Pilot-0.6.4-dev-r6.zip) · [SHA-256](dist/LDIC-USB-Pilot-0.6.4-dev-r6.zip.sha256) · [Session handoff](SESSION_HANDOFF.md).

**V1.0 validation remains open.** [Start with the validation kit](START-HERE-LAB.md) · [Six-guest runbook](docs/DISPOSABLE_VM_VALIDATION.md) · [Local results and open gates](docs/VALIDATION.md)

The collector covers software, services, scheduled tasks, security controls, system failures, scoped file audits, devices, accounts, sessions, log integrity, clocks and time zones. Earlier transfer ZIPs do not include V0.6.

## Set up the local IT account map

1. Have IT verify the designated local account on each desktop. In a trusted session running as that account, `whoami.exe /user` shows the computer-qualified name and the full Windows security identifier (SID). Verify the current account first. Use the whole SID even when the username and last digits are identical across machines. [Microsoft account identifiers](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers) · [whoami](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/whoami)
2. Copy [CompanyITAdmins.template.csv](CompanyITAdmins.template.csv) to **CompanyITAdmins.csv** beside the launcher. Enter one verified row per desktop. Save as comma-separated UTF-8. The first column must match the exact computer name recorded in the event XML under `System/Computer`. A saved event can use a fully qualified name. [Windows event computer field](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-computer-systempropertiestype-element)
3. Retain the approved map and its SHA-256 separately. Check that digest against the preview. Protect the kit against edits where practical. When a PC is renamed or reimaged, or the local account is recreated, retain the previous map for historical cases. Verify the correct map for the period under investigation.

Example using fictional computers and SIDs

```csv
Computer,CompanyITAdminSid
LAB-A,S-1-5-21-11-22-33-1001
LAB-B.example.test,S-1-5-21-44-55-66-1001
```

The guided launcher requires the desktop map. Each event uses its own recorded computer, including mixed-machine archives. Names are compared exactly, ignoring case. Short names, DNS suffixes and historical aliases are never guessed. Missing, conflicting or unlisted computer names get a mapping flag. The collector never substitutes the analyst's PC. Both run checkpoints retain the policy mode, entry count and hash. The guide stops if the map changes between preview and collection.

The launcher automatically loads the kit map. With no map beside the launcher, pass `-CompanyITAdminMap <path>` to use a separate file. Direct module callers supply the path explicitly. Reject duplicate computers, repeated local SIDs, wildcards, empty rosters and conflicting configurations. Legacy scripted calls can still use a single `-CompanyITAdminSid` or a kit with only `CompanyITAdmin.sid`. Use the per-desktop map for this lab. A mapped run has no single-account fallback.

The comparator accepts a single conventional local/domain SID of the form `S-1-5-21-A-B-C-RID` with a final value of 1000 or higher. This excludes the built-in Administrator even if renamed (RID 500), well-known services and built-in groups. IT must verify the supplied SID belongs to the intended individual account. Offline syntax checks cannot distinguish a custom group SID from a user SID or confirm who authorized the selection.

| Review class | Meaning |
|---|---|
| CompanyIT | Recorded subject SID exactly matches company IT. Check approval for this activity. |
| OtherAccount | A different account, including a built-in administrator. Check authorization. |
| SystemOrService | Local System, Local Service or Network Service. Check what initiated the action. |
| Unknown | Actor missing, ambiguous or unsupported, or evidence failed verification. |
| NotConfigured | The recorded subject has no usable comparator. Check the event computer and the map. |

Every candidate stays visible. Read `SubjectRole` with `ActorClass`. The subject of a sign-in may be a requesting service, and event 4672 describes a privilege recipient. The affected user, attempted or successful session account, and group member are compared separately in `TargetSidComparison` and `MemberSidComparison`. They cannot supply the initiating subject. Shared credentials, automation and authorization require human review.

## Choose the approved folders

**File review is optional and off until configured.** For each desktop, agree on the specific local folders for readings, methods, calibration, exports or issued reports. Copy [FileReviewPaths.template.csv](FileReviewPaths.template.csv) to **FileReviewPaths.csv** beside the launcher. Use UTF-8 and the exact computer name recorded by Windows. Here are fictional entries.

~~~csv
Computer,Root
LAB-A,D:\Lab\Raw
LAB-A,"D:\Lab\Methods, Approved"
LAB-B.example.test,C:\Instrument\Results
~~~

Each row includes the folder itself and descendants on that desktop. The longest matching folder is recorded. Matching ignores letter case and respects folder boundaries. A drive root, relative path, wildcard, UNC name, alternate stream or path containing dot segments is rejected. Brackets are literal. The checker compares recorded names offline. It never opens a lab file, follows its path or reads its contents. Confirm any drive assignments separately.

**A folder selection limits file-event reporting only.** Full preserved logs can contain unrelated information. Use only authorized lab sources and protect every case. The checker leaves existing audit settings alone. Device events and other checks run even without a folder list. Retain the approved CSV separately with its SHA-256 and compare it with the preview. Both case checkpoints record the digest and row count.

If the kit has no folder list, the launcher also accepts `-FileReviewPaths <path>`. Direct module callers supply the CSV path explicitly. The guided launcher checks the previewed digest before collection. The manual example below passes both preview hashes. [File and device review guide](docs/FILE_DEVICE_REVIEW.md)

## Run

Use installed **Windows PowerShell**. Keep [Start-Integrity-Check.cmd](Start-Integrity-Check.cmd), the PowerShell launcher, the verified **CompanyITAdmins.csv** and the entire `src` directory together. The guide offers one approved EVTX or selected full channels, excludes automatic archives, previews the selection and waits for `COLLECT`. Choose a new destination outside the inputs. Local policy must permit the scripts. Use the company's approved deployment process on a blocked PC. Never enable PowerShell 2.0 on modern Windows.

Choose **Security** for service and task changes, firewall rules and audited registry values. **System** adds service installation, updates, restarts, storage and driver issues. **Application** adds Windows Installer and application failures. **Defender Operational** adds detection, action and configuration records. The launcher lists each separately. [Selection and interpretation guide](docs/ACTIVITY_REVIEW.md)

Process creation can produce large reports. Type `PROCESS` when prompted to include Security 4688. Type `SCRIPT` only when authorized to review existing PowerShell 4104 metadata. Enter skips each optional check. Declining script review after selecting PowerShell Operational cancels that collection before export. For manual commands use `-IncludeProcessCreation` or `-IncludeScriptMetadata` on both preview and collection. An explicit PowerShell Operational channel request requires the script switch. Full sources, including selected archives, can contain sensitive history regardless of the reporting choices.

```powershell
# Preview a single EVTX with the IT-prepared kit.
$preview = .\Invoke-LabDesktopIntegrityChecker.ps1 -OfflineOnly -ArchiveFile D:\LabEvtx\Security.evtx -OutputDirectory E:\Cases\Case001 -PreviewOnly
$preview.Sources | Format-List
$preview.Warnings
$preview.ITMapSHA256
$preview.FileScopeSHA256

# After reviewing the sources and both approved digests, collect.
.\Invoke-LabDesktopIntegrityChecker.ps1 -OfflineOnly -ArchiveFile D:\LabEvtx\Security.evtx -OutputDirectory E:\Cases\Case001 -ExpectedMapSHA256 $preview.ITMapSHA256 -ExpectedFileScopeSHA256 $preview.FileScopeSHA256

# Full channels on an authorized lab-only system
.\Invoke-LabDesktopIntegrityChecker.ps1 -Channels Security,System -SkipAutomaticArchives -OutputDirectory E:\Cases\Lab001

# Review only these approved saved sources with process creation enabled
.\Invoke-LabDesktopIntegrityChecker.ps1 -OfflineOnly -ArchiveFile @('D:\LabEvtx\Security.evtx','D:\LabEvtx\System.evtx','D:\LabEvtx\Application.evtx') -IncludeProcessCreation -OutputDirectory E:\Cases\Case002

# All EVTX under two authorized offline roots
.\Invoke-LabDesktopIntegrityChecker.ps1 -OfflineOnly -ArchiveRoot @('D:\LabA','D:\LabB') -OutputDirectory E:\Cases\Lab002
```

Direct calls without selections retain the legacy live defaults of Security, System and Microsoft-Windows-Time-Service/Operational. Every selected channel is attempted even if disabled. Automatic discovery can include **other channels' archives** in shared log directories. Use `-SkipAutomaticArchives` to omit this search. `-ArchiveFile` always suppresses automatic discovery and defaults to offline unless channels are explicitly supplied. `-ArchiveRoot` recursively includes every EVTX under each named directory. Use `-OfflineOnly` for archive-only runs. An empty bound file list is rejected.

Preview reads metadata without creating a case or reading event records. It reports known input sizes, destination space, effective script policy and elevation. Live export sizes, actual write access and source readability remain uncertain. A later call discovers directories again. Reserve space for full exports, copies and reports. Some channels require elevation. The collector operates offline without installing software, elevating automatically or changing clocks, logging or auditing.

## Outputs

Open **report.html** for account counts, review reasons, event details and coverage. **review.csv** includes one row per candidate and a separate row per coverage exception. Filter by `ItemType` to reconcile totals. Log clears, full logs, processing errors and audit-policy changes receive priority review even for company IT.

| V0.6 review output | How to use it |
|---|---|
| `observations.csv` | See one row per display group. Follow every `ReviewId` back to `review.csv`, including duplicate copies. |
| `correlations.csv` | Check possible links to a prior logon and earlier use of an identical path in that session. Consult the original event in its own source. |
| `management-summary.html` | Review coverage gaps, IT comparisons and test-impact questions without raw account names, paths or payloads. Match the random case reference before following up. Keep this file restricted. |
| Separate XML notes | Retain `ManifestSHA256` independently when collection finishes. Use [Add-LabReviewNote](docs/REVIEW_WORKFLOW.md#record-a-review-decision) on a protected copy. A new file beside the case records each decision or open question. |

**file-device.csv** brings the scoped file events and device observations together in reader order. Check `Computer`, `EvidenceFile`, `RecordId` and `SubjectRole` before comparing rows. A recognized device, a handle request and a right exercised are different observations. No automatic transfer or misconduct verdict is made.

**activity.csv** lists software, controls and reliability findings. Each row includes an object, supporting detail and recorded outcome where available. The full V0.5 activity and Security 4657 payloads stay in the complete preserved source. Their `PayloadHandling` is `PreservedSourceOnly` and their `PayloadXml` cells are blank. The matched XML files contain only records labeled `MatchedXml`. Always restrict access to the whole case, including reports, which may contain account names, paths, task names and other identifiers.

`evidence/` contains full EVTX copies/exports, matched event XML, and channel configuration where readable. Archive source hashes before/after copying must equal the copy hash. Active exports are point-in-time logical exports, not byte copies of live backing files; no hash equivalence with live EVTX is asserted. File timestamps and ACLs are not forensically cloned. The source can change during collection; hash disagreement is a failed acquisition.

`coverage.csv` and `coverage.clixml` record discovery and per-source outcomes. `events.csv`, `clock.csv`, and `timezone.csv` include provider, ID, version, recorded time, record ID, source, hash, schema and payload handling. `report.html` is self-contained. `run.clixml` records parameters, runtime, host OS version, culture and tool hashes. `manifest-sha256.csv` hashes every other output. Retain its digest separately. CSV presentation values beginning with formula characters are prefixed with an apostrophe. Refer to the preserved source for original values.

| Status | Meaning |
|---|---|
| NoSources | Selection or discovery yielded no inputs |
| Discovered | Directory was listed; count is discovery only |
| Matches | Complete traversal with recognized, documented-field candidates |
| NoMatches | Complete traversal found no candidates under current rules; may also be an empty readable source |
| Unavailable | Source/path not found |
| AccessFailure | Permission prevented acquisition or reading |
| ReadFailure | Other acquisition or read failure; inspect Error |
| UnsupportedSchema | Candidate retained with incomplete or unrecognized fields, or pending version/build validation |
| Partial | Traversal failed after records were read or an event could not be parsed |
| IntegrityFailure | Source/copy hash disagreement or acquired evidence changed/disappeared during reading; findings are unverified |
| SkippedReparsePoint | A redirecting directory was deliberately not traversed; coverage excludes its contents |

The collection manifest includes hidden EVTX copies, including retained files that the native reader could not open. Compare the manifest with a full file listing that includes hidden files.

For the Security audit payloads below, `DocumentedFields` means the supported version and required XML fields passed the implemented checks. A missing, ambiguous or unusable required field flags the candidate as `UnsupportedSchema`. See `PayloadIssue` on retained events. When the checker cannot establish an approved path, the file event stays in the full preserved log and the coverage counters explain the omission. An unsupported record can therefore increment `Unsupported` without incrementing `Matches`. Read `FileReviewStatus` and `FileReviewIssue` alongside the source status.

| Event | Fields checked in this workspace |
|---|---|
| Security-Auditing 4616, versions 0 and 1 | Named `EventData` fields for the previous and new timestamps, subject SID, user name, domain and logon ID. Version 1 also includes process ID and name. Both timestamps must be valid dates and times with a zone. Reports retain the original timestamp text, including fractional seconds. |
| Eventlog 1102, version 0 | The Eventlog namespace under `UserData/LogFileCleared` must contain `SubjectUserSid`, `SubjectUserName`, `SubjectDomainName` and `SubjectLogonId`. The check concerns field presence and structure. Account identity requires separate corroboration. |
| Security-Auditing 4719, version 0 | Subject, category, subcategory, GUID and raw audit-policy change codes. |
| Eventlog 1100, 1104, 1105 and 1108, version 0 | Namespaced shutdown, full-log, automatic backup and processing failure payloads. These are context records without supported human actor fields. |
| Security-Auditing 4720, 4722, 4724, 4725, 4726, 4732, 4733 and 4672, version 0 | Account changes, reset attempts, local group changes and assigned privileges. Check the separate subject, affected account or group, member, privilege list and available audit outcome. |
| Security-Auditing 4624 versions 0–2, and 4625, 4634, 4647, 4778, 4779, 4800 and 4801 version 0 | Successful or failed sign-ins, logoff, reconnect/disconnect and lock/unlock. Preserve session account and logon type where recorded. Reconnect and disconnect records have no documented account SID for an exact match. |
| Security-Auditing 4656 and 4663, versions 0 and 1 | Named file or directory, subject, session, process, handle, access mask and available audit outcome. Distinguish a request from rights used. |
| Security-Auditing 4660 and 4670, version 0 | Unnamed object deletion with a separate possible path from 4663, or a named permission change with old and new descriptors in the XML. |
| Security-Auditing 6416, versions 0 and 1 | Registering account, class GUID, vendor and compatible IDs, location. Version 1 adds the device instance ID, description and class name. Device recognition is a separate review item even for IT. |

Security 4657 version 0 can identify a subject for a time-zone registry candidate. Its time-zone interpretation still requires build validation. The [V0.5 rules and limits](docs/ACTIVITY_REVIEW.md#what-the-records-support) cover startup settings, approved folder references and the other activity checks.

Coverage includes `AcquisitionStatus`, `IntegrityStatus`, and the post-read evidence hash. Event rows also carry `EvidenceIntegrity`. An acquired file can still be unreadable. A failed export can leave a partial file that is hashed but remains `NotAcquired`/`NotVerified`. `Verified` means the recorded hash comparisons passed; it does not establish authenticity, completeness or atomicity of a live export. Hashing before and after copying cannot rule out every concurrent source modification.

`run-start.clixml` and per-source `*-start.clixml`/`*-end.clixml` checkpoints retain provenance if reporting later fails. A missing final manifest indicates an incomplete run. Write failures terminate collection; they do not return a successful result. Use a dedicated destination with no concurrent writers. Junction/symlink inputs and output ancestors are rejected, while nonredirecting cloud placeholders are allowed. These path checks are not a security boundary against hostile concurrent filesystem changes. PowerShell 2.0 path checks use a small in-process C# helper through built-in Add-Type and Windows APIs, with no external SDK or downloaded dependency; validate compilation on stock Windows 7.

Coverage timestamps are endpoints in reader order. Clock jumps make calendar ordering uncertain. Record IDs are source-local. Event totals count every original, including copies across exports. Display groups cannot establish the number of real actions. A lack of matches cannot prove there were no changes.

## Development

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests\Run-Tests.ps1
```

Tests create synthetic data and reports under ignored `test-results/`. They never read active records. See [project reconciliation](PROJECT_HANDOFF.md), [handoff inventory](docs/HANDOFF_INVENTORY.md), [research](docs/RESEARCH.md), and [validation gates](docs/VALIDATION.md).
