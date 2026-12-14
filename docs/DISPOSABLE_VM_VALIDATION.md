# Disposable-VM validation for Lab Desktop Integrity Checker 0.1.2

**Status on 2026-12-09.** All six guest runs are pending. V0.1.2 passed 96 synthetic assertions on Windows PowerShell 5.1. The next milestone is a successful full channel export, read of a valid saved EVTX, and independently verified report in each guest. [Guest results template](VM_RESULTS_TEMPLATE.csv)

## Host inventory and execution site

| Read-only check on the development PC | Observed result |
|---|---|
| OS and resources | Windows 11 Home Chinese Edition (`CoreCountrySpecific`), build 26300.9974, x64, i7-13650HX, 20 logical processors. About 15.7 GiB installed RAM, 2.7 GiB free RAM and 57.1 GiB free on C: at inspection. |
| Hyper-V management | No `Get-VM`, `Get-VMHost`, Hyper-V PowerShell module, `virtmgmt.msc`, or VM Management service found. CIM reported `HypervisorPresent=True`. Firmware virtualization, SLAT and VM monitor extension flags returned false in this running environment. Firmware settings and the identity of the active hypervisor remain unverified. |
| Windows virtualization components | WMI reported installation state 2 (disabled) for Virtual Machine Platform, Windows Hypervisor Platform and WSL. `wsl.exe` exists. Windows Sandbox executable and feature entry were not found. DISM online feature enumeration required an administrator token. [WMI feature state definitions](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-optionalfeature) |
| Other guest managers | No VirtualBox, VMware Workstation/Player or QEMU installation surfaced in command lookup, uninstall entries or the standard executable paths checked. Custom portable locations were outside the search. |

**Execution site.** Use a separate x64 lab machine with working Hyper-V, for example Windows Server 2022 with Hyper-V Manager. The development PC has no detected manager for this matrix, and Microsoft excludes the Hyper-V role from Windows Home. The inventory involved no guest boots or host configuration changes. [Hyper-V host editions](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/get-started/install-hyper-v?pivots=windows) · [Windows guest support](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/supported-windows-guest-operating-systems-for-hyper-v-on-windows)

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

1. On the lab host, open Hyper-V Manager, choose **New → Virtual Machine**, apply the case profile, leave the network adapter disconnected, and attach the matching ISO. For Windows 11, configure **Settings → Security** before first boot. An authorized clean, preprovisioned image is an alternative when installation requires network provisioning. Use local lab accounts, including an administrator and an ordinary user. Keep shared folders, redirected host drives and enhanced-session clipboard disconnected.
2. Transfer the launcher, `src` and `tests` from this workspace on a read-only ISO. Copy them to `C:\LDIC` in the guest so the synthetic harness can write its own test directory. Record SHA-256 for those three PowerShell files and compare guest bytes with the staged originals. Create a guest data volume for results, shown as `E:` below, and grant both lab accounts write access to its case parent. Keep source fixtures, collector output and observer notes in separate directories.
3. In a **guest console**, record the case ID, VM name, operator, edition, build/revision or service pack, bitness, RAM, disk, integration settings and privilege level. Record `$PSVersionTable`, `[Environment]::Version`, `[IntPtr]::Size`, `Get-UICulture`, `Get-Culture`, `tzutil /g` and `w32tm /query /status` (including errors). Record the installed UI language independently of the chosen time zone. Save channel metadata from `wevtutil gl Security /f:xml`, `wevtutil gl System /f:xml`, and the same command for `Microsoft-Windows-Time-Service/Operational` when present.
4. Shut down the guest and take a named clean checkpoint. Record its ID on the host. Start the guest and run the synthetic suite with the installed Windows PowerShell. Save stdout, stderr and exit code. Investigate failures under the actual engine. Continue independent native checks when possible, and keep any failed checks open.

```powershell
# Guest only. Process-scoped policy for the reviewed lab copy.
Set-Location C:\LDIC
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Run-Tests.ps1
$LASTEXITCODE
```

## Exercise the collector

Use fresh output names for every invocation. Run the commands below inside the named disposable guest, first as the lab administrator. Create `E:\Cases` and `C:\LabArchives` beforehand. The launcher defaults to all three primary channels. The examples use the same names in each guest because each guest has its own result volume.

```powershell
Set-Location C:\LDIC
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-LabDesktopIntegrityChecker.ps1 -OutputDirectory E:\Cases\01-baseline
$LASTEXITCODE
```

Record the exit code **and** inspect `coverage.csv`. A successful process can report inaccessible sources. For populated channels, find their `LogicalChannelExport` rows, resolve the numbered EVTX in `evidence`, and open **that export** in Event Viewer → Open Saved Log. Compare independently observed record count, first/last IDs in reader order and candidate XML against the same file. Live logs can grow between observations.

### Clock and time-zone experiments

Use a separate checkpoint branch per scenario. Keep a host-side worksheet with a sequence number, independent UTC, guest UTC, local time, zone ID, actor and intended action before and after each step. In the guest, read UTC with `[DateTime]::UtcNow.ToString('o')`. Bracket each action with Security/System record IDs. Use the highest observed ID in that channel to identify newly appended records even if time moves backward.

| Case in each guest | Guest operator steps | Acceptance evidence |
|---|---|---|
| Manual clock steps | On the clock-test branch, turn off the VM's **Time Synchronization** integration service in its Hyper-V settings and record the guest time service state. Disconnect all time sources. In the guest Date and Time panel advance 10 minutes, then move back 20 minutes. Record actual old/new UTC each time, check that the offsets persist, and run the launcher to `02-clock` before rollback. | In saved Security and System EVTX, inspect new records for Security-Auditing 4616 and Kernel-General 1. Compare provider, ID, version, record ID and previous/new times to the worksheet and `clock.csv`. Capture adjustments in both directions. Record observed differences or missing emissions. |
| Zone change and restore | Starting from baseline, hold the clock setting fixed. Record `tzutil /g`. Select UTC and then China Standard Time, recording each transition from a distinct starting zone. Restore the original zone and collect to `03-zone`. | Guest UTC advances by elapsed time while the displayed offset changes. Inspect the saved System XML for Kernel-General 1/22/24 and EventLog 6013, and Security 4657 if the lab already audits this key. Record actual field names, versions and values. Compare candidate/context routing and `BuildValidationRequired` with both CSVs. A refresh or bias update alone cannot identify a human actor. |
| Automatic correction, reboot and DST | In separate branches, allow the VM's synchronization service to correct a small recorded guest offset, then repeat a baseline reboot. For a DST test, choose a zone with seasonal adjustment and observe an actual transition from shortly before its boundary. Record the initial guest clock setup as a separate action. Collect after each to a fresh directory. | Log which source actually corrected the clock and whether a transition occurred. Compare Time-Service context, Kernel-General events and pre/post UTC offsets with the observations. If an integration correction produces no W32Time event, record that distinction. A missed transition or unavailable time source leaves that scenario unobserved. |

Avoid checkpoint restores, suspend/resume and reboots between the manual clock steps and their collection. These actions can independently reset guest time. The host clock remains the reference throughout. [Hyper-V integration service settings](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/manage/manage-hyper-v-integration-services)

### Archives, coverage and fault cases

1. **Valid native archives.** After the clock experiment and before rollback, make independent, full exports in the guest. Check each exit code and retain both original files. Open one saved file in Event Viewer, select a known candidate and save its XML details. Hash each source before and after the offline run. Repeat with a nested Chinese directory such as `历史[样本]` and two exports with the same basename under different directories.

   ```powershell
   wevtutil epl System C:\LabArchives\System.evtx
   if ($LASTEXITCODE -ne 0) { throw 'System export failed' }
   wevtutil epl Security C:\LabArchives\Security.evtx
   if ($LASTEXITCODE -ne 0) { throw 'Security export failed' }
   certutil -hashfile C:\LabArchives\System.evtx SHA256
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-LabDesktopIntegrityChecker.ps1 -OfflineOnly -ArchiveRoot C:\LabArchives -OutputDirectory E:\Cases\04-archives
   $LASTEXITCODE
   ```

   Require a `ByteCopy` row for each file, equal independent source/copy hashes, `Verified` integrity and the same candidate IDs/fields in its report as in that file. Check that offline coverage contains only the specified roots and inputs. In a fresh clone, stage an additional known export called `Archive-LDIC-<case>.evtx` in the default log directory, or beside a configured relocated lab channel. Run live discovery and verify its exact path in coverage. Label this a **staged discovery test**. A naturally rotated archive needs its own origin record.

   For the hidden-archive row, set the Hidden attribute on a separate lab fixture copy, then repeat the offline run in a fresh results directory. Confirm that the copied evidence retains the attribute and appears exactly once in the collection manifest with the independently measured length and SHA-256.
2. **Disabled channel with history.** In a separate clone select a disposable operational channel with a known retained record. Record its channel name, enablement and a record ID using Event Viewer. Disable that channel in guest Event Viewer, confirm the saved history is still independently readable, then run the launcher with `-Channels '<actual channel name>'` to a fresh output directory. Expect disabled metadata, an export attempt and the known ID in the exported EVTX. An unrelated record can correctly produce `NoMatches`. If the build refuses both independent export and collector export, retain both errors. The disabled-readable positive case remains open.
3. **Zero, unavailable and denied.** Supply a valid lab EVTX containing only independently checked, unrelated events. Expect a complete read with `Records > 0`, `Matches=0`, `NoMatches`. Repeat with a valid empty log if available and check `Records=0`. Request a deliberately nonexistent channel and an absent archive root. Expect `Unavailable` for those sources. Run as the standard lab user with a writable destination and an input explicitly restricted to the lab administrator. Confirm denial independently under that account. Expect `AccessFailure` and successful processing of a readable sibling. Record the actual Security channel ACL outcome as well.
4. **Schema fixtures.** If available, replay lab-origin EVTX containing Security 1102 and System 104 through offline mode. For 1102 compare provider `Microsoft-Windows-Eventlog`, version, and the subject in namespaced `UserData/LogFileCleared` with saved XML. Use the same immutable fixture across languages. Record OS/build of origin separately from OS/build of replay. For the incomplete-payload row, inspect the synthetic suite's empty 4616 timestamps and empty 1102 clearance container. Require retained candidate XML, `UnsupportedSchema`, and the affected field names in `PayloadIssue` in CSV and HTML. Record synthetic and native observations separately.
5. **Damaged evidence and interrupted runs.** Keep a verified source intact and truncate a separate disposable copy. Record its size/hash and whether an independent reader can open any records. Expect a preserved, hashed file with `ReadFailure` if unreadable from the start or `Partial` and retained findings if reading fails midstream. Exercise interrupted collection and disk-full using a small *guest-only scratch results disk*. Inspect start/end checkpoints, retained files, reported errors and final manifest completeness. Re-run to a fresh directory. Use the synthetic suite's controlled mutation and mismatch cases when native faults cannot be reliably reproduced.
6. **Portability and reporting.** Run the launcher from removable lab media or a second virtual disk and note which transport was actually tested. Compare before/after channel metadata, hashes, caller privilege and time settings across a collection with no deliberate state change. Open `report.html` offline. Inspect `events.csv`, `clock.csv`, `timezone.csv` and `coverage.csv` in a UTF-8 aware reader. Check Chinese paths and account text, raw UTC, formula-safe presentation and source/hash associations. Compare reruns of the same saved EVTX by provider, version, record ID, fields and hash. Run times and output paths may differ. For deployment-specific FAT32 large files, UNC, long paths or peak volumes, record a separate measured result or an outstanding gate.

## Verify, retain and decide

For every case, compare candidate XML with an independent read of the exact preserved EVTX. For example, on a saved Security file in the guest:

```powershell
wevtutil qe C:\LabArchives\Security.evtx /lf:true "/q:*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=4616]]" /f:xml
$LASTEXITCODE
```

Before reverting **each branch**, record the finished manifest's SHA-256 in the host worksheet using `certutil -hashfile <manifest-path> SHA256` inside the guest. Shut down the guest and copy its result bundle to lab storage outside the checkpoint chain, or export an independent copy of the branch's data disk. Include the original saved-log fixtures, observer worksheet, channel configuration, error text, stdout and collector output. On a modern verification workstation run the following read-only check from the copied **collection directory**. Keep verifier output outside that directory. This check passed under Windows PowerShell 5.1 against all 42 outputs in the V0.1.2 synthetic collection, including the hidden EVTX copy.

```powershell
$ErrorActionPreference = 'Stop'
$caseDir = (Get-Location).Path
$manifest = Join-Path $caseDir 'manifest-sha256.csv'
$files = @(Get-ChildItem -LiteralPath $caseDir -Recurse -File -Force | Where-Object { $_.FullName -ne $manifest })
$rows = @(Import-Csv -LiteralPath $manifest)
$listed = @{}
foreach ($row in $rows) {
    if ($listed.ContainsKey($row.Path)) { throw ('Duplicate manifest path ' + $row.Path) }
    $listed[$row.Path] = $row
}
if ($rows.Count -ne $files.Count -or $files.Count -eq 0) { throw 'Manifest file count differs or case is empty' }
foreach ($file in $files) {
    $relative = $file.FullName.Substring($caseDir.Length + 1)
    $row = $listed[$relative]
    if ($null -eq $row -or [string]$file.Length -ne $row.Bytes -or
        (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash -ne $row.SHA256) {
        throw ('File missing from manifest or size/hash mismatch: ' + $relative)
    }
}
Get-FileHash -LiteralPath $manifest -Algorithm SHA256
```

Inspect `run-start.clixml`, `run.clixml`, coverage and both checkpoints for each completed source. Confirm all requested sources have an outcome and all evidence files claimed to exist are present. A valid manifest can coexist with a partial investigation. Compare the manifest hash before and after transfer. After verification, restore the clean checkpoint or discard the clone and record its disposition.

Copy one row per scenario into the lab ledger. Record separate verdicts for native Windows emission and collector handling when they differ.

| Case / build / UI / shell | Branch and scenario | Host UTC and observed guest action | Source / hash / record IDs | Expected and observed outcome | Verdict / artifact path / issue |
|---|---|---|---|---|---|
| W7-EN / fill in | Manual clock forward | Fill in before and after | Fill in from saved EVTX | Compare 4616 fields and clock.csv | Pending |

**Pass** requires an independently observed input or fault, the expected collector behavior and retained supporting artifacts. **Fail** identifies a reproducible discrepancy, including a known event omitted from the report, altered source bytes, or an unreadable source labeled `NoMatches`. **Blocked** identifies missing media, an unavailable fixture or an unobserved action. Record an unavailable optional channel as a successful *coverage* check when independently confirmed, while leaving positive history validation open for that channel. Claim compatibility only for the recorded builds, languages, shells and scenarios that passed.
