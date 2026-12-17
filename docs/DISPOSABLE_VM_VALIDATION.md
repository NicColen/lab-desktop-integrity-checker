# Disposable-VM validation for Lab Desktop Integrity Checker

**V1.0 validation plan · 15 December 2026 · Candidate V0.6.0-dev**

The [guest results template](VM_RESULTS_TEMPLATE.csv) has **45 scenarios per guest**. All 270 rows start pending. The first 29 scenarios retain their original keys. The other 16 cover the guided workflow, per-desktop attribution, newer event families and V0.6 review outputs. [Development results](VALIDATION.md) document local synthetic runs separately.

Use only clean disposable guests, fictional lab accounts and explicitly approved lab-only logs. A full channel export can include information outside the review filters. If authorization does not cover the complete file or channel, leave that test blocked. Never collect employee records. Never clear logs, change audit or channel settings, override script policy or alter source evidence. Deliberate clock and time-zone scenarios belong exclusively in separately authorized disposable guests.

A physical USB trial has its [own acceptance record](#physical-usb-pilot). Hyper-V is one option for running the guests. The collector runs inside Windows on the test desktop or on an approved offline review PC.

## Host inventory and execution site

These observations date to 9 December 2026. Recheck the proposed lab host before scheduling guest runs.

| Read-only check on the development PC | Observed result |
|---|---|
| OS and resources | Windows 11 Home Chinese Edition (`CoreCountrySpecific`), build 26300.9974, x64, i7-13650HX, 20 logical processors. About 15.7 GiB installed RAM, 2.7 GiB free RAM and 57.1 GiB free on C: at inspection. |
| Hyper-V management | No `Get-VM`, `Get-VMHost`, Hyper-V PowerShell module, `virtmgmt.msc`, or VM Management service found. CIM reported `HypervisorPresent=True`. Firmware virtualization, SLAT and VM monitor extension flags returned false in this running environment. Firmware settings and the identity of the active hypervisor remain unverified. |
| Windows virtualization components | WMI reported installation state 2 (disabled) for Virtual Machine Platform, Windows Hypervisor Platform and WSL. `wsl.exe` exists. Windows Sandbox executable and feature entry were not found. DISM online feature enumeration required an administrator token. [WMI feature state definitions](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-optionalfeature) |
| Other guest managers | No VirtualBox, VMware Workstation/Player or QEMU installation surfaced in command lookup, uninstall entries or the standard executable paths checked. Custom portable locations were outside the search. |

**Execution site.** The development PC had no detected guest manager at the original inspection. Use a separate authorized lab host with a working guest manager. No host setup or guest execution is implied by this plan. [Hyper-V host editions](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/get-started/install-hyper-v?pivots=windows) · [Windows guest support](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/supported-windows-guest-operating-systems-for-hyper-v-on-windows)

## Guest matrix

Use clean authorized installation media in the specified display language. For this plan, English means US English and Chinese means Simplified Chinese (mainland China). Match edition, build and patch level within each language pair. Add Traditional Chinese, x86 Windows 7/10, or other deployment builds when they are targets. Record the exact media SHA-256 and installed build for every result.

| Case | Guest | Display language | Suggested Hyper-V profile | Guest shell |
|---|---|---|---|---|
| W7-EN | Windows 7 SP1 Professional x64 | en-US | Gen 1 BIOS, IDE boot disk, 2 vCPU, 4 GiB RAM, 64 GiB disk | Stock Windows PowerShell 2.0 |
| W7-ZH | Same Windows 7 build | zh-CN | Same as W7-EN | Stock Windows PowerShell 2.0 |
| W10-EN | Windows 10 x64 deployment build | en-US | Gen 2 UEFI, 2 vCPU, 4 GiB RAM, 80 GiB disk | Installed Windows PowerShell |
| W10-ZH | Same Windows 10 build | zh-CN | Same as W10-EN | Installed Windows PowerShell |
| W11-EN | Windows 11 x64 deployment build | en-US | Gen 2 UEFI, Secure Boot, vTPM 2.0, 2 vCPU, 6 GiB RAM, 80 GiB disk | Installed Windows PowerShell |
| W11-ZH | Same Windows 11 build | zh-CN | Same as W11-EN | Installed Windows PowerShell |

The profiles are lab allocations. Pick a Windows 11 eligible host CPU and reserve additional host storage for checkpoints and full EVTX copies. Provision one guest at a time if capacity is limited. Record the installed CLR and PowerShell in each guest. Keep PowerShell 2.0 testing on stock Windows 7. [Windows 11 VM requirements](https://learn.microsoft.com/en-us/windows/whats-new/windows-11-requirements)

## Prepare a repeatable baseline

1. Use a clean authorized guest image with the target UI, networking disconnected and a separate results volume. Disable sharing by choosing an isolated guest profile with no host drives, shared folders or clipboard redirection. For Hyper-V, use the guest profiles above. Record the checkpoint ID and keep each scenario branch independent. Record independent host UTC before and after each scenario.
2. On a trusted Windows PowerShell 5.1 host compare the validation ZIP with the independently supplied digest. Extract to a fresh directory. From its root run `.\tools\Verify-LabTransfer.ps1` before generating outputs. Stop on any mismatch. Keep the complete verified master untouched. The old V0.1.2 lab transfer and V0.5 handoff do not contain this candidate.
3. Transfer the complete verified contents using read-only media. Include both launchers, `src`, `tests`, `tools`, templates and documentation. Compare the staged file set and hashes on transfer. Use a short writable guest copy such as `C:\LDIC` for the suite and a separate working copy for collection. The development test harness creates its own generated data. Use host-only verification tools on Windows PowerShell 5.1. Do not install or enable PowerShell 2.0 on a modern guest.
4. In each guest prepare a separate fictional designated company IT administrator and a distinct ordinary test user. Where the scenario requires it, use another lab administrator. From trusted lab provisioning records verify each desktop's exact recorded computer name and its designated full SID. Compare with `whoami.exe /user` in the designated account. Use a different SID on each desktop, even if usernames match. Prepare [the account map](../README.md#set-up-the-local-it-account-map) and [approved folder list](../README.md#choose-the-approved-folders) from the blank templates. Keep the approved maps and their SHA-256 digests outside the guest working tree and protected from changes. A cloned or renamed computer must have independently verified mappings before use.
5. Use an empty writable case parent, shown as `E:\Cases`, accessible to each test operator. Keep observer records and approved fixture copies elsewhere. Every run needs a new output path. Retain the initial media hash, actual edition, OS build and revision or service pack, bitness, privilege, installed UI, CLR, process bitness and display settings. From a console in the guest record these read-only observations and any errors.

~~~powershell
$PSVersionTable
[Environment]::Version
[IntPtr]::Size * 8
Get-UICulture
Get-Culture
Get-ExecutionPolicy
tzutil.exe /g
w32tm.exe /query /status
~~~

Take a clean checkpoint before starting the scenarios. Run the suite under the installed Windows PowerShell when existing policy allows it. Capture stdout, stderr and exit code **outside** the kit and cases. If blocked, retain the error and use the lab's approved deployment process.

~~~powershell
Set-Location C:\LDIC
powershell.exe -NoProfile -File .\tests\Run-Tests.ps1
$LASTEXITCODE
~~~

Confirm exit zero and a final assertion count matching the exact candidate under test. The original V0.6 development run passed 687 assertions. Record the actual result even if it differs. A synthetic pass checks the installed engine with fixtures. Native acquisition and positive Windows event observations have separate rows.

## Exercise the collector

### Start with a known saved file

In a guest Windows PowerShell console, use a fresh working copy such as `C:\LDIC-Collect` without embedded maps. The example supplies the verified account map explicitly. Use one approved saved file containing a known candidate whose XML and SHA-256 have already been recorded independently. Keep settings and sources on local storage. Substitute the guest's own paths.

~~~powershell
Set-Location C:\LDIC-Collect
$map = 'C:\LabInputs\CompanyITAdmins.csv'
$mapHash = Read-Host 'Independently retained SHA-256 of the approved lab map'
$selection = @{
    OfflineOnly = $true
    ArchiveFile = 'C:\LabInputs\Approved\Security.evtx'
    OutputDirectory = 'E:\Cases\01-offline'
    CompanyITAdminMap = $map
    ExpectedMapSHA256 = $mapHash
}
.\Invoke-LabDesktopIntegrityChecker.ps1 @selection -PreviewOnly
~~~

Confirm the map digest, source list, offline mode, absence of automatic archives and fresh destination. Verify that preview created no case. Stop if selection, available space or authorization is uncertain. Only after reviewing the preview, run the collection.

~~~powershell
$result = .\Invoke-LabDesktopIntegrityChecker.ps1 @selection
$result.Coverage | Format-List Source,Status,Records,Matches,AcquisitionStatus,IntegrityStatus,Error
$result.ManifestSHA256
~~~

Compare the approved input hash before and after collection and against the numbered `ByteCopy` file. Expect `Verified` integrity and the known candidate fields. Open the exact copied file in Event Viewer using **Open Saved Log** and compare record count, first and last IDs in reader order, provider, event ID, version, channel, computer, timestamp and XML fields. Save observations separately. Follow [verification](#verify-retain-and-decide) before trusting any report.

### Explicit live channels in an isolated guest

Use only fully authorized clean lab channels. Record pre-existing metadata for the chosen channels, for example `wevtutil.exe gl Security /f:xml` in the guest. Do not change settings. For the primary clock tests, when all three are authorized, use this example in the same guest console.

~~~powershell
$live = @{
    Channels = @('Security','System','Microsoft-Windows-Time-Service/Operational')
    SkipAutomaticArchives = $true
    OutputDirectory = 'E:\Cases\02-live'
    CompanyITAdminMap = $map
    ExpectedMapSHA256 = $mapHash
}
.\Invoke-LabDesktopIntegrityChecker.ps1 @live -PreviewOnly
~~~

Check the preview and narrow the channel list if necessary. After approval, run `.\Invoke-LabDesktopIntegrityChecker.ps1 @live`. Record the returned digest separately. Compare each `LogicalChannelExport` with an independent read of the numbered EVTX, including the source-local endpoints. Comparing with a later live count can be misleading. Record unavailable, denied or partial sources separately even if the launcher exits successfully. Never use a default no-selection call on a mixed-use PC.

### Clock and time-zone experiments

Only an authorized lab operator performs deliberate time experiments, and only in the disposable guest. The checker observes the saved records. Keep host time, physical desktop settings and evidence untouched. Use one isolated checkpoint branch per scenario and a new collection directory each time. Record sequence number, independent host UTC, guest UTC from `[DateTime]::UtcNow.ToString('o')`, local time, zone ID, actor, synchronization state and intended action before and after each observation.

| Scenario | Guest observation and acceptance |
|---|---|
| Manual forward and backward steps | Use a prepared guest isolated from time correction. Have the lab operator exercise each direction under the approved protocol. Record the actual adjustments and whether they persist. Compare Security-Auditing 4616 and Kernel-General 1 fields with independent observations and `clock.csv`. Preserve reader order through rollback. |
| Zone change and restore | Record the initial zone, transition between UTC and China Standard Time and restoration, using a distinct starting zone as needed. Check that UTC progresses by elapsed time while the offset changes. Inspect Kernel-General 1/22/24, EventLog 6013 and 4657 if already audited. Compare `timezone.csv` and `clock.csv`. Keep build-dependent interpretations provisional. |
| Automatic correction | Use an independently prepared synchronization case. Capture the actual correction source, observed offset and retained Time-Service context. A missing correction leaves the positive observation blocked. |
| Reboot | Use a fresh baseline branch and record an observed restart. Check before/after source positions and context boundaries. Do not assume record IDs remain continuous. |
| DST boundary | Observe a known seasonal transition in a prepared disposable branch. Record the independent offsets on either side. Distinguish setup changes from the transition. |

Bracket observations with source-local record IDs and capture the selected exports before reverting. Avoid suspend, resume and rollback between an action and its collection. A reset, repeated ID or gap prevents inferring order from an ID alone. Compare structured XML on each build. Localized message text, a refresh or an event ID alone cannot establish a deliberate change or human intent.

### Archives, coverage and fault cases

- **Native archives and names.** Use prevalidated full guest exports including two equal basenames under different directories, nested `历史[样本]` and an already-hidden fixture. Compare every size, digest and original reference. For the staged archive check use an approved pre-existing `Archive-*.evtx`. A narrow offline folder test with `-OfflineOnly -ArchiveRoot` covers every file beneath that root. It cannot establish automatic discovery. Use automatic discovery only in an isolated clone with every possible archive already approved, a preverified archive beside a selected channel or under the default archive location, and a separate preview. Leave the automatic positive blocked if that scope is unavailable. Never place files in a live log directory for this test.
- **Disabled history.** Find an already-disabled channel with independently readable history. Capture enablement, channel name and a known record ID. Select that channel explicitly with `-SkipAutomaticArchives`. Require an export attempt and compare the known record in the saved export. An unrelated record can legitimately yield `NoMatches`. Record errors and leave the positive blocked if no such fixture exists.
- **No matches, absence and denial.** Distinguish a readable nonempty file containing only unrelated events from a valid empty EVTX. Both can yield `NoMatches` with different record totals. Request an absent approved test path or nonexistent channel. Expect `Unavailable`. Under the ordinary user use a pre-restricted fixture and a readable sibling. Verify denial independently, require `AccessFailure` and confirm processing of the sibling.
- **Schemas.** Replay authorized Security 1102 and System 104 fixtures across languages, keeping original and replay builds separate. Compare `Microsoft-Windows-Eventlog` and namespaced `UserData/LogFileCleared` for 1102. For synthetic incomplete 4616 and 1102 payloads require retained candidates, `UnsupportedSchema` and named field diagnostics. Check unfamiliar versions separately. Do not generate these cases by clearing logs.
- **Faults.** Use existing synthetic damaged fixtures and the suite's mock mutation paths. Keep original files untouched. Verify `ReadFailure` for a source unreadable at entry, `Partial` for interrupted traversal with retained findings and `IntegrityFailure` for a demonstrated mismatch. Use a separate disposable scratch destination for interrupted and full-disk trials. Record checkpoints, errors and manifest completeness. Retain failed attempts and retry to fresh paths.
- **Portability.** Check UTF-8 CSV import, Chinese names, formula-safe presentation, HTML rendering offline and source/hash associations. Record actual drive type, filesystem, long paths, peak volume, process bitness and memory. A virtual disk trial covers only that transport. Keep untested limits open.

## Additional V0.2 through V0.6 checks

For guest comparisons use the same approved fixture set with independently recorded origins, expected outcomes and map hashes. Never enable an audit policy or install software to manufacture missing events. A working-copy launcher can use `-Guided -CompanyITAdminMap $map`. Use `Start-Integrity-Check.cmd` only with an approved map beside the launcher in a separate working copy. The guided path skips automatic archive discovery. Compare the preview with the independently approved map and folder hashes before confirming.

For folder checks add `FileReviewPaths` and `ExpectedFileScopeSHA256` to the selection. For explicitly approved process or script inputs add `IncludeProcessCreation` or `IncludeScriptMetadata` to the selection before both preview and collection. Keep all optional checks off for the baseline. Check with and without the option on separate saved-file runs. Filtered reports do not limit what the full source contains.

| Scenario in the ledger | Acceptance |
|---|---|
| Guided selection and cancellation | Preview one approved saved file in the guided launcher. Verify exact sources and map digest. Cancel before COLLECT and confirm no case was created. Repeat with approval to a new path. |
| Per-desktop IT comparison | Compare two independently mapped desktops with a same-name local account, a different administrator and an unmapped computer. Only the exact computer and full subject SID can match IT. Keep all items reviewable. |
| Invalid map and changed digest | Use separate invalid map fixtures for duplicate computers, repeated SIDs and the built-in Administrator. Try a valid map with a deliberately wrong expected digest. Reject each before case creation. |
| Audit policy and log continuity | Compare authorized 4719 and log disruption or backup fixtures with named XML fields. Distinguish supported subjects from actorless context, missing fields and unsupported builds. |
| Account group and privilege roles | Compare account, local group and special privilege fixtures. Separate subject, target, member and recipient. Keep privileged IT activity visible and avoid inferring approval. |
| Logon and session roles | Check successful and failed sign-ins, lock, unlock and logoff. Keep requester and session target distinct. Failed attempts and name-only reconnects must not establish a session identity. |
| Scoped file review | Compare approved and excluded folder fixtures. Distinguish requested rights from use. Test linked and unresolved deletion records, scope counters and omitted private paths. |
| Device recognition limits | Replay authorized 6416 XML from a supported origin. Compare version, registering identity and device details. No transfer claim. Keep Windows 7 native emission separate from replay. |
| Software and scheduled activity | Compare approved installation, update, service, task and registry records. Check subject versus configured account and outcome. Keep commands, task definitions and private setting values out of reports. |
| Optional process and script metadata | Compare approved 4688 and 4104 fixtures with checks off and explicitly on. Verify skipped counters, ExcludedBySelection, separate target and creator, and source-only sensitive payloads. |
| Protective controls and reliability | Inspect existing firewall, Defender and interruption or storage records. Validate schema and outcome. Withhold unsupported attribution and distinguish recorded context from a confirmed test impact. |
| Session and path context | Check an ordered Security sequence with sign-in, named file activity and logoff. Verify computer, SID and logon ID, source positions, prior identical path and the recorded context limits. |
| Broken sequence boundaries | Check record gaps, rollback, restart, filtering, conflicting identifier reuse, logoff and incomplete reads. Require no link across broken continuity and no reassignment of the original actor. |
| Overlapping exports | Replay two overlapping exports and conflicting or repeated positions. Count every original. Only identical eligible XML may share a display group. Verify all references and source-local context. |
| Restricted management summary | Reconcile case reference, each review ID, display groups, IT comparisons, coverage and impact questions. Exclude raw identifiers, time, paths, commands, settings, exception text and evidence links. |
| Independent review notes | On a separate protected case copy, record an open event question, a follow-up and a coverage decision. Verify original bytes and prior notes remain unchanged. Reject incorrect digest and absent reference. |

Consult the [file and device guide](FILE_DEVICE_REVIEW.md), [activity limits](ACTIVITY_REVIEW.md) and [review workflow](REVIEW_WORKFLOW.md) for the exact comparisons. In the review workflow verify the 4,096-position and 30-minute limits, the previous exact recorded path and each link's original source. Independent notes use a verified copy with a writable parent. Run `Add-LabReviewNote` twice for one event and once for a coverage row. Check that the earlier note, question, case and manifest remain unchanged. Store each returned note digest independently.

## Verify, retain and decide

1. Compare event XML against the preserved EVTX in Event Viewer. Match the coverage, number of retained findings and original references to `review.csv`. Check `run-start.clixml`, `run.clixml`, channel metadata where available and both checkpoints for each completed source. Verify the actual collector version, policy digests and selected inputs. Record missing history separately from an empty result.
2. Before reverting a branch, record the final manifest SHA-256 in the host worksheet independently of the copied case. Cross-check using `certutil.exe -hashfile E:\Cases\01-offline\manifest-sha256.csv SHA256` inside the guest, substituting the correct case. If the manifest is absent or incomplete, retain the attempt and mark the affected acquisition unverified.
3. Transfer the complete case including hidden files to protected local storage outside the checkpoint chain. Keep fixtures, observer records, stdout, errors and notes separately. On a trusted Windows PowerShell 5.1 host run the following from the verified validation kit, using the previously retained reference digest. Keep verifier output outside the case.

~~~powershell
$digest = Read-Host 'Independently retained manifest SHA-256'
.\tools\Test-LabCase.ps1 -CaseDirectory 'D:\LabReview\W7-EN\01-offline' -ManifestSHA256 $digest
~~~

Compare the full file list, byte sizes and SHA-256 digests against the manifest. A verified case can still contain failed sources or partial findings. Recheck the copied case after the notes test. Resolve all transfer discrepancies before relying on any result. Only after retaining the artifacts should the lab operator revert or discard the disposable branch and record its disposition.

### Complete the results ledger

Copy the [blank CSV](VM_RESULTS_TEMPLATE.csv) to a protected location outside the case and kit. Maintain one row per guest and scenario. Use separate ledger copies for retests. Preserve both original results and any blockers. Record independent verdicts for `WindowsObservationVerdict` and `CollectorVerdict`.

- **Pending** means untested. **Pass** requires a directly observed result consistent with the expected behavior and retained supporting evidence. For a synthetic or replay row, describe only the guest-side engine or fixture observation. Never count it as proof of native event emission. A positive native scenario requires its own independently observed event.
- **Fail** means a demonstrated discrepancy. **Blocked** means the required fixture, permission, media or observation was unavailable. Enter `IssueOrBlocker` for either. A correct missing-source outcome can pass a coverage check while the positive native case stays blocked.
- For a pass supply `ObservedOutcome`, `ArtifactPath`, `ActualOSBuild`, `ActualUI`, `PowerShellAndCLR`, `OperatorAndPrivilege`, `CheckpointID`, `HostUTCBefore` and `HostUTCAfter`. Use the actual target UI, numeric build such as `6.1.7601.1`, version pairs such as `2.0 / 2.0.50727.0` or `5.1.26100.0 / 4.0.30319.42000`, and ISO UTC timestamps ending in `Z`. Examples illustrate formatting only.
- Supply a genuine full 64-character SHA-256 digest in at least one of `SourceOrMediaSHA256`, `EvidenceSHA256` or `ManifestSHA256`. Record all relevant digests, source or channel, XML provider, version, event and record IDs, guest times and zones, and fixture origin and build. Keep additional details in the protected artifact directory.

On the trusted host check the working ledger with `.\tools\Test-ValidationMatrix.ps1 -ResultsPath 'D:\LabReview\Results.csv'`. Use `-RequireComplete` for the final status check. The checker cannot verify observations or the contents of artifact paths. Review that evidence independently. Claim compatibility only for the actual versions, languages, privileges, media and scenarios supported by the retained evidence.

## Physical USB pilot

Use one working copy of the [physical USB worksheet](USB_RESULTS_TEMPLATE.csv) per combination. Keep each verdict Pending until tested or record a concrete blocker. Store completed worksheets and all site details outside the kit and the case.

Keep a separate physical-device ledger for each approved spare desktop and media combination. Do not mark a guest row passed on the basis of this pilot. Use the [USB pilot procedure](INTEGRITY_CHECK_PLAN.md#usb-feasibility-and-first-pilot) with verified tools, a dedicated approved saved file and separate encrypted results storage where available.

Record the device identifier, tested OS build and UI, installed PowerShell, removable-media policy, drive letters, filesystem, available space, largest file, elapsed time and independent pre/post hashes. Include preview cancellation, actual collection, normal ejection, host verification and note handling. Keep the kit and cases separate and verify the kit again after use. Use only disposable scratch media and generated inputs for interruption tests. Protect original evidence. If no approved physical setup or safe fault fixture is available, record the affected gate as blocked.
