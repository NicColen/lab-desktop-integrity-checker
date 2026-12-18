# Validation and release gates

## Windows 7 SP1 Chinese USB comparison — 18 December 2026

**Both revisions passed the Security-only pilot on one approved spare.** The four new reports identify Windows 7 SP1 (6.1.7601, zh-CN), elevated 64-bit Windows PowerShell 2.0 and CLR 2. Each sample reported Ready and classified the two fictional subjects correctly. Each live run acquired and read its own full Security export with the same designated local IT account map. Revision 7 reported “Review needed” because Windows recorded a gap in audit history.

| Check | R6 · V0.6.4-dev | R7 · V0.6.5-dev |
|---|---:|---:|
| Files verified in sample / live case | 22 / 19 | 22 / 19 |
| Records read | 380 | 380 |
| Parse failures / unsupported schemas | 0 / 0 | 0 / 0 |
| Review candidates / coverage flags | 304 / 0 | 305 / 1 |
| Subjects matching IT / other account | 10 / 10 | 10 / 10 |
| System or service / unknown subjects | 236 / 48 | 236 / 49 |
| Targets matching IT / different SID | 18 / 150 | 18 / 150 |
| Session links | 33 | 33 |

**Independent read on Windows 11.** All 26 application files in each kit matched its pinned ZIP. Both checkpoints for each case matched its 18 collector files. Manifest and evidence checks passed. Each EVTX retained its own SHA-256 before and after verification. The two binary exports have different hashes. Windows returned identical event XML in order at all 380 positions. All 304 shared candidates agreed on event details and account classifications. The target counts are separate from subjects. The 20 direct account comparisons concern 4672 session privilege assignments. These counts do not establish who exercised a privilege or whether an action was authorized.

**Only difference in candidate selection.** Both exports contain one Microsoft-Windows-Eventlog 1101 version 0 notice with a namespaced `UserData/AuditEventsDropped/Reason`. R7 correctly added one priority candidate with unknown subject and one AuditLoss coverage flag. R6 omitted the notice from review. The record does not establish the number of events lost, a responsible person or intent. Neither export contained Security 4616 or 1102. Missing records limit any inference about past changes. This pilot did not validate time-zone detection.

**Scope and follow-up.** Prefer [revision 7](QUICK_PILOT.md) for further approved pilots. The host review used only the saved cases and left them unchanged. Checking digests stored with the cases confirms consistency, with independent custody still to be established separately. The 64-bit Windows PowerShell 5.1 rerun passed 736 collector, 63 pilot, 29 case verification and 31 matrix checks. Empty-source handling and group-member counts remain synthetic checks for this comparison. The [six-guest matrix](DISPOSABLE_VM_VALIDATION.md), media acceptance, build-specific time-zone schemas and controlled clock tests remain open. No guest worksheet was marked complete.

## Revision 7 comparison build — 18 December 2026

**V0.6.5-dev.** Revision 7 adds Security 1101 audit-loss reporting, an Empty outcome for a successfully opened source containing zero records, and separate subject, target and group-member totals. It retains the revision 6 file reader. A validated notice is a priority event without actor attribution. Each verified source containing such notices gets one AuditLoss coverage flag, even when another problem makes the source partial. AuditLossEvents counts notices in each copy. The number of lost events and the cause are unknown. The event also interrupts session and deletion-path inferences.

**Automated checks on Windows 11.** Installed Windows PowerShell 5.1 passed 736 collector assertions and 63 pilot checks in each of 64-bit and 32-bit mode. The 64-bit verifier passed 29 checks and the validation matrix suite passed 31. Tests included valid, nested, ambiguous and unsupported 1101 payloads, two notices in one source, partial reads, an empty disabled channel, nonempty NoMatches, denial, failure before the first read, a SYSTEM requester with an IT target, group membership, withheld totals, and contradictory evidence and coverage claims. The host verifier also accepted earlier synthetic cases. Earlier versions did not measure EmptySources and AuditLossEvents, so the verifier leaves those totals blank for older cases.

**Read-only Windows 7 export check on Windows 11.** The new reader and parser ran in memory on the verified saved Security export, using its original verified per-desktop map. All 376 records agreed with Windows in order and on core metadata. All 301 existing candidates retained their source positions, subjects and related comparisons. The additional candidate was the single namespaced 1101 notice previously omitted, for 302 total with no unsupported schemas. Its classification was priority review with unknown subject. The original export, replay copy and account map hashes remained unchanged. No new live lookup or export was performed. The report and coverage tests used synthetic cases.

**Packaging and USB.** The [revision 7 ZIP](../dist/LDIC-USB-Pilot-0.6.5-dev-r7.zip) SHA-256 is `B5A1B91FF163D110DAE3AD1FD6665A69AA209CEF8EC7658C6CF68F367D363187`. The unpacked sample passed in a temporary path with Chinese characters and the separate prompt cancelled before lookup. The USB sample passed directly under 64-bit Windows PowerShell 5.1.26100.10248. Both sample cases verified with 22 files, two candidates, one IT and one other subject, no empty sources and no coverage flags. The effective policy in fresh sessions remained Restricted. All 26 files in each revision matched the respective pinned ZIP after the check. The root start guide describes both versions and the prior guide is preserved as START-HERE-R6.txt.

**Earlier samples.** The initial USB samples were produced on Windows 11. The native comparison above used four separate Windows 7 cases.

## Independent review of the revision 6 handoff — 18 December 2026

**Which build ran at handoff.** The operator confirmed that revision 5 ran on the Windows 7 SP1 zh-CN spare. The saved reports and checkpoints agree. The sample passed with two fictional subjects. The live run acquired and verified Security, then recorded ReadFailure before reading any records. The zero count cannot be interpreted as an empty log. At that stage revision 6 had only a Windows 11 sample and a separate offline replay. The native comparison above came later.

**Recheck on Windows 11.** All 26 USB program files matched the pinned revision 6 ZIP. The working sources and generated entry point agreed with that package. The sample passed again in a separate local temporary directory. The separate guided prompt cancelled on blank input before lookup. Windows PowerShell 5.1 passed 704 collector assertions and 51 pilot checks in each of 32-bit and 64-bit mode. The 64-bit case verifier and validation matrix suites passed 18 and 31 checks respectively. No guest result was added. An initial restricted-process reader probe failed. The normal host process passed the probe and performed the saved-file checks.

The saved revision 5 sample, revision 5 live attempt, revision 6 sample and revision 6 offline case all passed file and reference verification. Both checkpoints for the failed export and replay matched their respective 18 collector files and the same account map. The saved export matched the replay copy by SHA-256 before and after review. Manifest references stored with cases provide a consistency check, not independent custody.

The revision 6 reader, parser and comparator ran again in memory against the verified saved copy. Windows independently enumerated the file in reader order. All 376 records agreed on record ID, event ID, version, provider and channel. All 301 candidates agreed on source position, event fields, computer mapping, subject class and related account comparisons. The shared event and review columns and source positions also agreed. No new live channels or accounts were queried. No evidence or maps were copied into the workspace.

### Review limits confirmed before the next native trial

1. **Audit loss can go unreported.** The saved Security XML includes Microsoft-Windows-Eventlog 1101 version 0 with namespaced UserData/AuditEventsDropped/Reason. Revision 6 breaks session association at 1101 but omits it from the review list. A synthetic single-record 1101 trial reproduced NoMatches and a completed pilot. The zero coverage flags above describe the configured rules. They cannot establish continuous audit history. Prioritize a visible coverage warning without inferring intent, an actor or the number of lost events. Validate provider, channel, version, namespace and reason before interpreting it. See the [event 1101 reference](https://www.manageengine.com/products/active-directory-audit/kb/event-log-events/event-id-1101.html).
2. **Empty history can look complete.** A mocked empty channel produced zero records and a green completion. Display records read per source and warn separately when a channel has no retained records. Keep that case distinct from a failed read and from a nonempty source with no matches.
3. **Subject and target comparisons need separate wording.** A synthetic 4624 with SYSTEM as requester and the designated account as the target matched the target correctly, but the pilot said no SID comparison ran. Distinguish the subject, target and group member. [Event 4672](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4672) records privilege assignment to a session. It does not establish use of those privileges or authorization.

These are review findings against the unchanged revision 6 kit. The supplemental probes used the pilot's synthetic log and account mocks. The later Windows 7 comparison records acquisition, verification, actual record count, parse and schema failures, mapping and the limits above.

## Windows 7 export and revision 6 offline replay — 18 December 2026

**Revision 5 on the spare.** The fictional sample passed on Windows 7 SP1 zh-CN, 64-bit Windows PowerShell 2.0 and CLR 2.0. The live pilot resolved the designated account and exported Security. The export hash verified, but the EventLogQuery constructor failed before the first read. The recorded zero count describes the failed read. The original 19 case files and the account map verified before and after the offline replay.

**Revision 6, V0.6.4-dev.** Use the [EventLogReader file overload](https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.eventing.reader.eventlogreader.-ctor?view=netframework-4.8.1) with FilePath and the installed framework type. The readiness check invokes the same reader on a unique nonexistent local path. Only the native event-log missing-file response passes. A constructor failure or access denial blocks live mode. This check does not open any real channel.

**Authorized saved-file replay on Windows 11.** The packaged collector ran offline with just the saved Security EVTX and its hash-checked per-run map. It preserved and verified the full file on the protected USB. The independent case verifier accepted 18 files, one source and zero coverage flags. All 376 record IDs matched the Windows reader in order. All 301 review candidates matched the source positions, record IDs, event IDs, channels and providers. There were zero parse failures and zero unsupported schemas. These checks validate the replay only. Candidate counts do not establish whether actions were authorized. The restricted case and replay receipt remain on the USB outside the source tree.

**Workstation and media checks.** Installed 64-bit and 32-bit Windows PowerShell 5.1 each passed 704 collector assertions and 51 pilot checks. The 64-bit host also passed 18 case verification and 31 matrix checks. All 26 files on the USB matched the [revision 6 ZIP](../dist/LDIC-USB-Pilot-0.6.4-dev-r6.zip) before and after the packaged sample. ZIP SHA-256 is `290983445B7CD6910A674538BCD0972531F76D01C20B8F27CA44DEB4380B7AFC`. The USB sample under 64-bit Windows PowerShell 5.1.26100.10248 showed Ready, one Company IT subject and one Other account. The independent verifier accepted 22 files, two candidates and zero coverage flags.

**Follow-up.** The native pilot above subsequently confirmed successful reader construction and actual records read in both revisions.

## Windows 7 revision 4 results and revision 5 candidate — 18 December 2026

**Observed in both revision 4 fictional TEST reports.** Windows 7 SP1 build 7601, zh-CN UI, 64-bit Windows PowerShell 2.0 and CLR 2.0.50727.8806 reported the event reader types **Ready**. Both reports were **Incomplete**. In each run both XML inputs were Partial, with zero candidates and the same `RuntimeException / CannotIndex / LabIntegrity.psm1 line 206`. The installed module matched the revision 4 source by SHA-256. That line used `$computerNodes[0]` after finding a single Computer element. It failed before account comparison. This is a confirmed failure location for revision 4. It does not establish the original revision 3 failure location or successful live access.

The independent host verifier checked 22 files in each case against the digest from that case's own sample report. Each contained two preserved records and two coverage flags. The four input files matched the two generated revision 5 fictional inputs by SHA-256. Both earlier manifests still matched after staging and testing the new kit. Only fictional cases were examined.

**V0.6.3-dev / USB pilot revision 5.** Replaced 33 XML node-list bracket accesses across five parser files with explicit `Item(index)` calls. The existing count, namespace and ambiguity checks remain. Regression tests cover the original one-element case, nested Computer rejection, a scan for bracket access on node lists, and displaying sample counts only after verification. The pilot now shows both counts in the window and explains how to open the HTML report.

**Actually tested on Windows 11.** Installed 64-bit and 32-bit Windows PowerShell 5.1 each passed 701 collector assertions and 51 pilot checks. The 64-bit host also passed 18 case-verification and 31 matrix checks. The archived local revision 5 ZIP SHA-256 is `0C1792B446FFB487C93830C00D1B668D9E139A4761216E90441AF8C0BAA151C5`. The extracted sample passed from a temporary path containing Chinese characters. The live prompt cancelled on blank input before account lookup. All 26 USB files matched the ZIP. The packaged USB sample passed with the installed 64-bit Windows PowerShell 5.1.26100.10248. In both samples the window showed Ready, one Company IT and one Other account, and the host verifier accepted 22 files, two candidates and zero coverage flags. Fresh sessions reported Restricted before and after. The USB TEST folder starting with `800c9eb1` is this Windows 11 run.

**Follow-up.** The Windows 7 sample passed. The live export succeeded but the revision 5 reader failed before reading the first record.

## Windows 7 revision 3 results and revision 4 candidate — 18 December 2026

**Observed on the USB.** The revision 3 fictional TEST report recorded Windows 7 SP1 (6.1.7601), zh-CN UI, 64-bit Windows PowerShell 2.0, elevated, and an effective Bypass policy. It ended **Incomplete**. Both saved 1102 XML inputs had verified acquisition, one record, one parse failure at position 1 with RuntimeException, zero matches and Partial status. The host verifier agreed on 22 files, two preserved records, zero candidates and two coverage flags. The reference digest came from that same sample report. This verifies internal consistency only. The two inputs matched the newly generated fictional inputs by SHA-256. The older Windows 11 pass is a different TEST folder. No LIVE data was inspected.

**Reported separately by the operator.** The main run could not resolve `System.Diagnostics.Eventing.Reader.EventLogNotFoundException`. The revision 3 classifier evaluated this type while handling errors. That lookup can mask the initial failure. Its message alone cannot establish which operation failed, whether export began, or whether the log existed. The sample parser for 1102 did not require this exception type. Revision 3 withheld exception text and recorded no parser line, so the exact XML cause remains unknown.

**V0.6.2-dev / USB pilot revision 4.** Resolve installed System.Core by framework identity and check the five types used by metadata, export and reading without opening a channel. Classify missing reader support as RuntimeUnavailable. Compare the missing-log exception by full type name while traversing nested exceptions. A failed type check stops the pilot before account lookup and blocks a sample pass. Offline collection still preserves and hashes an EVTX before attempting to read it. XML parsing fills an existing document, uses explicit XML accessors, prohibits DTDs and disables external resolution. The XML-only path uses the [documented audit keyword values](https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.eventing.reader.standardeventkeywords?view=net-9.0). Parse failures now record available script position, exception type and selected diagnostic codes without raw XML, exception messages or paths. The sample displays those details and marks incomplete runs in red.

**Actually tested on Windows 11.** Installed Windows PowerShell 5.1, both 64-bit and 32-bit, passed 698 collector assertions and 47 pilot checks each. The 64-bit host also passed 18 case-verification and 31 matrix checks. Coverage included a wrapped log-not-found exception, a simulated missing reader during preview and offline acquisition, a deliberately invalid generated EVTX, denied access, both XML failures, withheld XML content, DTD rejection, mock identity and consent checks, and refusal to pass a sample when only XML worked. No guest results were added.

The archived local revision 4 ZIP SHA-256 is `3452EAEADCABCD23E8794564ABC16CF04321598C1970CCDE97F3CF472F4AD89B`. The extracted kit passed in a short temporary path containing Chinese characters. The separate live prompt cancelled on blank input before lookup. All 26 application files read back from USB matched the ZIP. TEST-ONLY.cmd passed directly on that drive with 64-bit Windows PowerShell 5.1.26100.10248 and CLR 4.0.30319.42000. Both local and USB runs showed Ready, one Company IT and one Other account. The host verifier accepted 22 files, two candidate records and zero coverage flags in each. The USB TEST folder beginning `70d8fd6c` belongs to this Windows 11 check. Fresh sessions reported Restricted before and after. The original Windows 7 sample manifest was unchanged.

**Follow-up.** The subsequent Windows 7 runs above confirmed reader type availability and exposed the XML indexing failure. The revision 5 sample supersedes this kit for retesting. No installation, auditing, clock, time-zone or persistent shell setting changes were made.

## Windows 7 sample failure and revision 3 retest — 18 December 2026

**Reported on the spare desktop.** The operator saw the sample stop during collection on Windows 7 with a missing PSObject property. Retain the incomplete attempt. The installed shell version, architecture, Windows build, UI language and failing line were not recorded in the message. No case files were supplied. This is a failed field trial, with no native retest yet. The error occurred after script startup. No change to the execution policy or permissions was indicated.

**Candidate correction.** V0.6.1-dev replaces all eight direct intrinsic property lookups with explicit activity membership and named data fields. Empty activity names still count. Empty tables get a header and missing optional cells stay blank. The collector now handles a null table explicitly and uses an empty collection for deliberately skipped XML fields. Microsoft [documents a change in how foreach handles null in PowerShell 3](https://learn.microsoft.com/en-us/powershell/scripting/learn/deep-dives/everything-about-null#foreach). That is a portability risk, not a confirmed diagnosis of this occurrence. A failure during collection now records runtime, stage and available script position in INCOMPLETE.txt outside the case, without raw exception text, script contents or full paths.

**Local checks.** On Windows 11 with the installed 32-bit and 64-bit Windows PowerShell 5.1 engines, 690 collector assertions and 43 pilot checks passed on each. The 64-bit host also passed 18 case-verification and 31 matrix checks. Tests covered sparse fields, empty tables, explicit subject classification, a simulated failure with limited diagnostics and rejection of inconsistent checkpoint versions. Both r2 and r3 passed locally, so the original problem did not reproduce here.

The two kits were unpacked side by side in a local temporary path containing Chinese characters. The packaged revision 3 sample returned one fictional IT subject and one other subject. The independent host verifier accepted 22 files in each synthetic case. The revision 3 live prompt cancelled before account lookup. Fresh sessions reported Restricted before and after testing. No real account lookup, live EVTX, Windows 7 execution, PowerShell 2 installation, USB write or formal guest verdict was involved in these local tests.

**Prepared USB check.** In a separate Windows 11 run, all 26 existing USB-Pilot-R3 program files matched the verified ZIP. The earlier manual kit, blank templates and revision 2 were restored alongside them. TEST-ONLY.cmd ran directly from USB under 64-bit Windows PowerShell 5.1.26100.10248. The sample showed one fictional IT subject and one other account. The independent host verifier accepted 22 files and two records with zero coverage flags. Fresh sessions reported Restricted before and after. No prior case files were restored. This same-host check leaves native Windows 7, live collection and independent transfer testing open.

**Retest required.** Use [the revision 3 guide](QUICK_PILOT.md) and the same authorized Windows 7 spare. The ZIP SHA-256 is `3F0923035DD27B000C261E891E134D08F1A499D633D69514DD9B6B8E147E39AB`. Confirm the banner and both sample counts before any live work. The earlier results and performance measurements below belong to their original builds. The revised report writer still needs representative-volume testing.

## Remote workstation transfer rehearsal — 17 December 2026

On the originating Windows 11 laptop, a clean Windows PowerShell 5.1 extraction of the [remote handoff](../SESSION_HANDOFF.md) passed the 79-file manifest check. A new working copy passed 687 core assertions, 17 case checks, 31 matrix checks and 33 pilot checks using a process-only development policy. The guest worksheet still showed 270 pending Windows observations and 270 pending collector verdicts. All eight USB worksheet entries were pending.

Applying the bundled patch to a fresh local clone at `3e77dac` reproduced all 76 project files byte for byte, including the 23 changed or new files. Rebuilding the USB kit from that checkout reproduced the contents of all 26 files in revision 2. The ZIP containers have different hashes because packaging can change metadata. Use the supplied revision 2 digest only for the supplied ZIP.

This was a local transfer rehearsal. No remote workstation session, live account lookup, native log acquisition or guest tests ran. Verify the separate outer digest on receipt and repeat the checks on the destination.

## Quick USB pilot, launcher revision 2 — 17 December 2026

The [revised launchers](QUICK_PILOT.md) and operator card are the only three changed files in `LDIC-USB-Pilot-0.6.0-dev-r2.zip`. Its SHA-256 is `9DD1E9F268B49FEB7167A6F6381A4C5A7B3108EF78315C0074A95786D289D421`. All 26 application files matched the archive after the SanDisk update. Existing results were preserved.

- Windows 11 development host, installed Windows PowerShell 5.1. All 33 [pilot assertions](../tests/QuickPilot.Tests.ps1) passed on both 32-bit and 64-bit engines. The 64-bit collector suite passed 687 assertions.
- An early development launch inherited PowerShell 7 module paths and reported an unknown policy. The revision sets the module path locally for each batch file. Both packaged CMD files were then tested from a fresh extraction and directly on USB. No process policy override was inherited. The live prompt cancelled on a blank account before lookup. Cancellation in the fresh extraction left no Results folder. The sample ran without extra launch arguments and reported Bypass, one fictional IT subject and one other subject.
- Separate Windows PowerShell processes reported Restricted before launch, after cancellation and after the sample. All five policy scopes remained Undefined. The calling shell's module path was unchanged. The independent host checker verified 22 files, two synthetic records and two groups on USB against manifest SHA-256 `e0b418dc82d1da98a528c543aa59a588dd8b0425f363fcf4ce2e9f798ac6264e`.
- These checks cover local startup and synthetic data only. Enforced company policies, elevated execution, real account resolution, native EVTX exports, ejection and transfer, and the six guest combinations remain open. No live event logs or employee records were accessed.

## Original quick USB pilot — 17 December 2026

The [standalone pilot](QUICK_PILOT.md) uses the unchanged V0.6.0-dev collector from `3e77dac`. The development host packaged 26 files in `LDIC-USB-Pilot-0.6.0-dev.zip` and checked the 18 collector files against Git. The ZIP SHA-256 was `EF9DB8C13EAA7773A432C4A5756324EB165FFA2AA470DDF1E7CEDA13DC1ADAAD`. This package is separate from the original validation ZIP.

| Check | Observed on the Windows 11 development laptop |
|---|---|
| [Pilot tests](../tests/QuickPilot.Tests.ps1) | 28 checks passed in both installed 64-bit and 32-bit Windows PowerShell 5.1. The native helper compiled. Account and computer lookups, channel discovery, exports and readers were simulated. The tests covered a Chinese name, rejected accounts, selection, cancellation, identity change, exact SID matching, unmapped names, disabled logs, denied access, unavailable metadata, no matches, unsupported schema, digest mismatches and withheld attribution. |
| [Collector tests](../tests/Run-Tests.ps1) | 687 assertions passed in installed 64-bit Windows PowerShell 5.1 using synthetic data, including the deliberately invalid generated EVTX test. |
| Fresh ZIP extraction | The packaged sample passed. A blank account cancelled with no new results. Changing a helper in a disposable copy stopped startup before collection. |
| USB | The 26 copied files matched the ZIP on read-back from the NTFS SanDisk. The original manual kit was left in place. Default PowerShell startup from USB was blocked by Restricted. The sample ran from USB in an authorized development process with a process-only policy. No persistent policy changes were made. |
| USB sample report | Two synthetic XML fixtures gave one IT subject and one other account. The separate host verifier confirmed 22 case files, two records and two groups against manifest SHA-256 `c8478b3532b188d3453dc4d14c20a067b3509e87b9a202a3f21b8557f60175be`. This was a same-host check before ejection. |

**Still open.** No real accounts, employee records or live logs were queried. Native local SID lookup, direct group membership on English and Chinese systems, fully qualified event computer matching, live EVTX export, actual access rights, ordinary launcher permission on the spare, transfer after ejection and the existing offline acceptance worksheet remain unverified. The sample does not establish release readiness on Windows 7, 10 or 11. No VM verdicts changed.

## V1.0 validation in progress — 15 December 2026

**Candidate under test** · V0.6.0-dev from private Git commit `3e77dacd71cc2d210005d45b69b131fa91796dfc`. The validation tools are separate Windows PowerShell 5.1 host scripts. The collector and its PowerShell 2.0 portability target are unchanged. [Receiving and test instructions](../START-HERE-LAB.md)

| Local check | Actual result |
|---|---|
| Source snapshot | The 18-file V0.6 revision passed 687 assertions before publication. GitHub's private main branch, commit, tree and all 64 file entries matched. |
| Clean 32-bit run | Verified 43 files against the published Git blobs in a fresh Unicode directory. The installed SysWOW64 Windows PowerShell passed 687 assertions and exited zero. |
| Clean 64-bit run | Verified the same 43 files independently in a second Unicode directory. The installed System32 Windows PowerShell passed 687 assertions and exited zero. |
| [Case verifier](../tools/Test-LabCase.ps1) | 17 [synthetic checks](../tests/CaseVerification.Tests.ps1) passed. Included hidden files, literal brackets, moved copies, digest mismatch, missing or extra files, redirected folders, malformed inventories and inconsistent report references, checkpoint, no-match and grouping claims. |
| Case reconciliation | The verifier accepted 28 generated case directories containing 796 manifest entries, 170 event rows, 156 groups, five links and 42 coverage flags. This development sweep recomputed the reference from each generated manifest to test consistency. Independent retention and transport are still required in the lab. |
| [Ledger checker](../tools/Test-ValidationMatrix.ps1) | 31 [synthetic checks](../tests/Matrix.Tests.ps1) passed on fictional records. The blank matrix retains both verdicts as Pending on every row. The tool checks documentation and consistency only. It does not inspect any referenced artifacts. |

**Environment.** One Windows 11 laptop, edition ID `CoreCountrySpecific`, build 26300.10251, both installed Windows PowerShell engines 5.1.26100.10248, CLR 4.0.30319.42000. Both shells reported UI culture `en-US` and formatting culture `zh-CN`. Both reported Restricted as their default execution policy. The development tests used a process-only execution policy. These runs establish neither bilingual native coverage nor script permission on a lab PC. No system settings changed. The suites used generated data, mocked readers and a deliberately invalid generated EVTX. No production records or native live channels were read.

**Open gates.** All six guest builds and both verdicts for [45 scenarios per guest](VM_RESULTS_TEMPLATE.csv) remain pending. No guest manager surfaced in the current command lookup for Hyper-V, VirtualBox, VMware, QEMU or Windows Sandbox. No removable volumes were reported during the drive-type check. Physical media and [eight separate pilot checks](USB_RESULTS_TEMPLATE.csv) remain untested. The first positive test still requires a known, authorized populated EVTX, an independently verified account map and a comparison on the actual Windows build. Native exports, actual auditing, time-zone interpretations, Windows 7 SP1 PowerShell 2.0, localized report rendering and real interruptions need separate validation. Keep deliberate clock changes confined to authorized disposable guests.

## V0.6.0-dev review workflow — 15 December 2026

**687 assertions passed** in [Run-Tests.ps1](../tests/Run-Tests.ps1) using installed Windows PowerShell 5.1.26100.10248. The test process used `-NoProfile -ExecutionPolicy Bypass`. The full suite ran outside the restricted environment for the existing deliberately invalid EVTX reader check. Positive cases used generated XML and mocked readers. No production records, live channels or employee accounts were accessed. No clocks, zones, auditing, channel configuration or persistent execution policy were changed.

| Synthetic check | Observed behavior |
|---|---|
| [Association and overlap](../tests/Associations.Tests.ps1) | Three ordered sources produced ten events, eight display groups and five possible session links. A repeated file path retained its previous review reference. The second export had no sign-in and acquired no link. A service requester, IT session target and separate desktop mappings stayed distinct. |
| Interruption and uncertainty | No links survived the boundary fixtures covering startup, shutdown, clock and log changes, rollback inside a filtered record, mixed desktop or channel, ambiguous order, record gaps, unsupported events, identifier reuse, logoff with conflicting type, missing or invalid account context, time window, malformed XML and late reader failure. An excluded file audit interrupted an otherwise possible link. Altered and missing synthetic evidence withheld attribution and grouping. |
| Grouping and privacy | Nine candidates with conflicting private script text, repeated IDs, changed timestamps or ambiguous order stayed separate. The complete original XML controlled equivalence even when the displayed payload was blank. All supported copies remained individually reviewable. |
| [Management page](../tests/ManagementSummary.Tests.ps1) | Case references, review IDs, priority flags, roles, IT comparisons, coverage exceptions and zero-result limitations reconciled. Generated identity, settings, path and script markers stayed out. Invalid references and attempts to replace an existing summary failed. |
| [Independent notes](../tests/ReviewNotes.Tests.ps1) | Three notes on a bracketed case path preserved earlier opinions, open questions, Chinese text and markup. Every original file and manifest hash stayed unchanged. Bad digests, absent IDs, damaged or missing files, extra hidden files, nested cases and a redirected notes folder were refused. |

**Independent reconciliation.** A separate check enumerated the files, compared sizes and SHA-256 digests, checked 551 recorded tool digests and reconciled the two report types against the original and grouped rows. It covered **814 manifest entries in 29 synthetic cases** including the load case, with 5,170 event rows, 5,156 display groups, five possible links and 42 coverage flags. This verifies internal consistency of the synthetic outputs. Deliberately invalid review copies and incomplete attempts were outside the positive sweep.

**Synthetic volume.** A fresh Windows PowerShell process ran `tests\Measure-SyntheticLoad.ps1 -Records 5000 -ProcessEvents`. The mock 4688 collection through manifest completion took 26.443 seconds, peaked at 327.3 MiB and produced a 20.4 MiB case. Each of the 5,000 original references appeared in the management page. The earlier V0.5 measurement below used 242.5 MiB. This single comparison cannot establish production capacity. Check memory on low-RAM and 32-bit desktops. Full case verification for each note also needs a realistic storage timing check.

**Remaining gates.** Validate populated native EVTX reads, real overlaps and XML differences across exports, actual boot and clock boundaries, the selected correlation limits and reviewer permissions. Test bilingual HTML and CSV presentation, summary disclosure, note storage and interrupted writes on the intended media. Native compatibility and lab approval remain open on Windows 7 SP1, 10 and 11 in English and Chinese. Use the installed PowerShell on each machine and disposable VMs for clock experiments. [Reviewer guide](REVIEW_WORKFLOW.md) · [Six-guest runbook](DISPOSABLE_VM_VALIDATION.md)

## V0.5.0-dev activity review — 14 December 2026

**596 assertions passed** in tests/Run-Tests.ps1 using installed Windows PowerShell 5.1.26100.10248. The suite ran outside the restricted environment for the existing deliberately invalid EVTX reader test. Positive cases used generated XML and mocked event readers. No actual Windows event records, employee data, live exports or real company accounts were accessed. No clock, time-zone, audit, channel or persistent script policy settings were changed.

Synthetic HTML review (`test-results/run-25916f4491a24dd29345c7fa72546385/activity-review/report.html`) · Activity list (`test-results/run-25916f4491a24dd29345c7fa72546385/activity-review/activity.csv`) · Coverage (`test-results/run-25916f4491a24dd29345c7fa72546385/activity-review/coverage.csv`) (local test outputs)

| Check | Observed result |
|---|---|
| Installed definitions | Read-only provider metadata on the development laptop confirmed selected templates for 4657, 4688, 4697–4702, 4946–4948, Defender, updates, PowerShell, Kernel-Power, Kernel-PnP, application errors and system bug checks. This identified the three v1 client process fields on 4697 and a v1 system 1001 layout. Kernel-Power 41 v0 lacks the expected template here and is unsupported. |
| Mixed activity case | 20 synthetic sources across five channels produced 18 candidates and five coverage flags. Two unrelated registry references were excluded. IT creator and separate process target comparisons reversed appropriately across two configured desktops. Service accounts, firewall and Defender records, failures and publisher identities never supplied a missing initiator. |
| Privacy and reporting | Markers in commands, task definitions, scripts, private paths and settings remained in the preserved inputs only. Malformed XML errors recorded the reader position without echoing content. Duplicate fields and ambiguous event IDs or timestamps withheld attribution. CSV quoting, formula protection, Chinese text and HTML escaping passed. |
| Optional checks | Two omitted records produced independent ExcludedBySelection items. The explicit PowerShell channel was rejected before collection without authorization. A staged guided preview with both selections displayed the two policy digests. Cancellation created no case. This used RemoteSigned in a test process. The default policy on the laptop remains Restricted. |
| Independent verification | Checked filenames, sizes and SHA-256 for 313 entries across 11 cases. Verified recorded tool hashes and reconciled activity, file/device, review and event totals with source and run metadata. |

### Synthetic load measurements

The optional [load check](../tests/Measure-SyntheticLoad.ps1) feeds generated records from a mock reader in a fresh Windows PowerShell process. All input events matched. Time covers collection through manifest generation. Peak working set includes PowerShell and its runtime. Case size includes outputs and the small placeholder source. Each row is one local measurement.

| Build and fixture | Records | Elapsed | Peak working set | Case size |
|---|---:|---:|---:|---:|
| V0.4.0-dev, Security 4672 | 2,000 | 9.438 s | 202.2 MiB | 7.2 MiB |
| V0.5.0-dev, Security 4672 | 2,000 | 7.858 s | 238.1 MiB | 7.3 MiB |
| V0.5.0-dev, Security 4688 enabled | 5,000 | 19.876 s | 242.5 MiB | 16.5 MiB |

The comparable run finished sooner and used more peak memory. CSV is written row by row and HTML in chunks. Event objects still accumulate in memory. Reconciled the two V0.5 load cases against event and review CSV counts, HTML row counts and final records, activity counts and 30 additional manifest hashes. These measurements exclude native EVTX throughput and physical USB behavior. No safe maximum is established.

~~~powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Measure-SyntheticLoad.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Measure-SyntheticLoad.ps1 -Records 5000 -ProcessEvents
~~~

**Open gates.** Use approved real lab exports for positive reader and acquisition checks, including localized provider layouts. Confirm the approved maps, task/client fields, actual audit and channel availability, sensitive content handling, policy, representative volume, media operation and interruptions. Native testing on Windows 7 SP1 with installed PowerShell 2.0 and Windows 10/11 in English and Chinese remains open. Clock experiments still require disposable VMs. [Pilot checks](ACTIVITY_REVIEW.md#lab-validation-still-required)

## V0.4.0-dev file and device review — 14 December 2026

**393 assertions passed** in tests/Run-Tests.ps1 under installed Windows PowerShell 5.1.26100.10248. The process-only test policy allowed the suite to run outside the restricted environment for the deliberately invalid EVTX reader check. All event content was synthetic. Positive multi-record cases used a mocked reader over copied placeholders. No employee records, production logs or real company identifiers were accessed.

Mixed synthetic report (`test-results/run-f84da26f87b342748524f4da4abb8c1f/file-device-review/report.html`) · File and device list (`test-results/run-f84da26f87b342748524f4da4abb8c1f/file-device-review/file-device.csv`) · Coverage (`test-results/run-f84da26f87b342748524f4da4abb8c1f/file-device-review/coverage.csv`) (local test outputs)

| Check | Observed result |
|---|---|
| Folder policy | Exact computer, component boundaries, quoted commas, literal brackets, Chinese names, longest roots, invalid UTF-8, duplicate and unsafe paths. A changed digest and a kit override stopped collection before case creation. |
| File and device rules | The mixed case read 17 generated events. Eight file candidates and two device candidates reached both review lists. There were two coverage flags, one for schema problems and one for file review limitations. Tested failed requests, rights used, deletion, permission and device records across IT, other, service and unresolved subjects. |
| Evidence and scope | Excluded path markers stayed out of the matched XML, event and review tables and HTML. Full generated inputs stayed preserved. Disabling the folder list still produced the two device records. The no-Security and out-of-scope cases produced distinct outcomes. |
| Deletion ambiguity | A valid sequence retained a possible path separately. An independent check found two issues with competing names and duplicate order metadata. Regression cases now reject both along with close, reuse, gaps, clock reversal, parsing errors and cross-file links. |
| Independent checks | Enumerated the full file sets and verified sizes and SHA-256 for 180 entries in eight synthetic cases. Reconciled event, focused list and coverage counts with run metadata and verified the recorded tool hashes. |
| Guided launch | A staged local copy displayed both verified policy digests and cancellation created no output. That test used a process-only RemoteSigned policy. The default Windows PowerShell policy here remains Restricted. No persistent policy change was made. |

**Still open.** Obtain approved desktop assignments and lab folders. Check script policy, positive valid EVTX acquisition and interpretation, actual device and audit availability, large-log performance, physical USB operation and English/Chinese builds of Windows 7, 10 and 11. Stock Windows 7 PowerShell 2.0 execution remains untested. Event 6416 is outside its documented OS range. No automatic device-to-file association was validated or implemented. [Pilot checks](FILE_DEVICE_REVIEW.md#pilot-on-each-target-build)

## V0.3.0-dev per-desktop review — 14 December 2026

**248 assertions passed** with installed Windows PowerShell 5.1.26100.10248. The suite used generated records and mocked channel operations with a process-only test policy. It ran outside the sandbox for the generated invalid EVTX reader check. No production logs, employee records or actual company identities were used. Synthetic mixed-desktop report (`test-results/run-cfff32d3b0224b659434f20e7fe40633/desktop-review/report.html`) · Review CSV (`test-results/run-cfff32d3b0224b659434f20e7fe40633/desktop-review/review.csv`) (local test outputs)

| Check | Observed result |
|---|---|
| Desktop selection | A mocked reader returned 13 events from a single synthetic archive. Two subjects matched their own desktop's IT SID. The same SID on the other desktop was flagged as a different account. Six events lacked an unambiguous mapped computer, including an unlisted service event. |
| Configuration | Exact names matched across letter case. Short names and different DNS names stayed separate. Duplicate names or local SIDs, invalid headers, wildcard names, reserved identities, empty rosters, conflicting kit settings and a changed digest were rejected before collection. |
| Security event roles | The 16 new event rules were exercised with synthetic XML. The report separates requesting services, attempted accounts, session identities, affected accounts, group members and recipients of special privileges. Tests include Chinese names, malformed fields, conflicting outcomes and missing subject data. |
| Independent case check | Verified file sets, sizes and hashes for 162 files across five synthetic cases. Reconciled review totals and subject classifications with run metadata. Desktop mapping gaps are distinct from source acquisition/parse failures. |
| Launcher | A local staged copy ran the CMD workflow in a test process with RemoteSigned. Preview and collection agreed on the map hash and one approved synthetic file. The sandbox denied the reader access to this deliberately invalid EVTX. The report showed zero events with one AccessFailure. |

Before deployment, confirm the actual local SID and recorded computer name for each desktop, the site script policy and the approved roster digest. Physical USB, valid populated EVTX, real channel exports, load testing for high-volume sign-ins and compatibility on Windows 7/10/11 in both languages remain open. Windows 7 PowerShell 2.0 requires native validation. The historical V0.1.2 ZIP and its previous tests cover the earlier build.

## V0.2.0-dev first milestone — 14 December 2026

**174 assertions passed** on installed Windows PowerShell 5.1.26100.10248 with synthetic data and mocked live sources. The full suite used a process-only test execution policy outside the restricted sandbox so the native reader could attempt the deliberately invalid EVTX. It read no employee records or live channels. Synthetic HTML (`test-results/run-bf63a872bea24a50b71e36860b88ac33/account-review/report.html`) · Review list (`test-results/run-bf63a872bea24a50b71e36860b88ac33/account-review/review.csv`) (local ignored test output)

| Check | Result |
|---|---|
| Single-account review | 17 synthetic events yielded 5 company IT matches, 2 other accounts, 1 Windows service and 9 unresolved actors. Eight coverage exceptions were listed separately. All events remained visible, including an IT log clear and an IT audit-policy change. |
| Attribution safeguards | Tests covered same-name users with different SIDs, renamed accounts, built-in Administrator, missing or conflicting identity, wrong channel, unsupported version, target-only fields, time-zone registry ambiguity, changed evidence and an absent comparator. A kit-supplied SID rejected a conflicting launcher argument. |
| Audit and coverage | Synthetic 4719 policy changes and Eventlog 1100, 1104, 1105 and 1108 included valid and incomplete examples. Selected-file preview and mocked disabled channels exercised scope, metadata, skipped automatic discovery and empty selections. |
| Independent verification | Enumerated actual files including hidden entries, verified sizes and SHA-256 against each manifest and reconciled CSV totals against run.clixml. The account review, original collection, empty selection and mocked selection had 77, 43, 9 and 20 verified files respectively. |
| Guided entry points | The default client policy on this laptop blocked the CMD launcher before collection. In a process-only RemoteSigned test, the CMD preview worked and cancellation created no case. A guided PowerShell test with a process-only test policy selected one generated invalid EVTX. In the sandbox it reported AccessFailure and one coverage flag with zero events. No persistent policy changed. |

Outstanding gates include approved script deployment, a real company IT user SID confirmed by IT, populated authorized EVTX and live channel export, physical USB operation, large logs, English and Chinese native builds and stock Windows 7 PowerShell 2.0. No clock, time-zone or audit changes were performed. [Pilot and milestones](INTEGRITY_CHECK_PLAN.md#milestones)

## Windows development tools

Inspected 2026-12-09: host reports Windows kernel 10.0.26300; installed Windows PowerShell **5.1.26100.9818**, CLR **4.0.30319.42000**, bundled PowerShell **7.6.9**, Git and wevtutil. Pester 3.4.0 is available but not required. A dotnet command exists but `--list-sdks` returned no SDKs; cl/msbuild/csc were not on PATH. The Python command resolves to a WindowsApps alias and was not relied on. No software installed.

## V0.1.2 audit fixes

**96 assertions passed** on installed Windows PowerShell 5.1.26100.9818. The synthetic run is `test-results/run-eb51c3a0247f459eab96d896e8588711/`. The independent file-set, size and SHA-256 verifier in the VM runbook also passed against its collection directory. [Original 0.1.1 findings](BASE_AUDIT_0.1.1.md)

| Regression | Observed result |
|---|---|
| Manifest membership after copying a hidden archive | A generated 15-byte invalid EVTX retained its Hidden attribute. The reader reported `ReadFailure`. Its numbered evidence copy appeared exactly once with the original size and SHA-256. All 42 collection outputs matched the manifest. |
| Incomplete Security-Auditing 4616 | Empty or whitespace timestamp fields retained the clock candidate and reported `UnsupportedSchema` with both field names in `PayloadIssue`. A missing timestamp, an impossible date, an invalid offset, and missing version 1 process fields were also flagged. Complete v0 and v1 examples passed, and the v1 report preserved the nine-digit fraction. |
| Incomplete Eventlog 1102 | An empty namespaced clearance container retained the candidate, reported `UnsupportedSchema` and named its four missing fields. A blank SID preserved the available user name. Unrelated EventData and a foreign-namespace subject name could not complete the payload. The complete namespaced example passed. |

The CSV and HTML checks verified both diagnostics. Source coverage counted the two incomplete synthetic records as retained candidates with unsupported payloads. Both run checkpoints identified the release as 0.1.2. Native EVTX positives and compatibility on the six guest installations remain pending.

## Earlier synthetic checks

Patch 0.1.1 passed 70 assertions on Windows PowerShell 5.1 in `test-results/run-851adf5c0571497680ff2d4940a3e696/`. The original V0.1 run passed 39 assertions. [V0.1 review](V0.1_REVIEW.md)

`tests/Run-Tests.ps1` uses a dependency-free assertion harness and creates synthetic XML and deliberately invalid EVTX only. Tests cover provider+ID selection, known/unknown versions, 1102 UserData namespaces, Chinese account characters, backward clock values, registry control-set paths, time-zone validation flags, DTD rejection, absent paths, no-match versus unsupported/partial outcomes, byte-copy preservation, SHA-256 manifests, output collision/overlap rejection, typed access errors, basic HTML output and an injected midstream failure retaining an earlier event.

Patch 0.1.1 additionally tests bracket/relative paths, duplicate XML fields, XML declarations, source mutation between hashes, evidence mutation/disappearance during a mocked read, disabled-channel export attempts (fully mocked), failed partial exports (mocked), nonterminating output errors promoted to fatal errors, provenance retention after report failure, and junction alias rejection/explicit skipped-directory coverage. Only generated synthetic evidence copies are modified/deleted in fault-injection tests; originals are retained except for the deliberate synthetic source-mutation case. Native Add-Type compilation and redirecting reparse-tag detection were exercised on this host; actual PowerShell 2.0/.NET 3.5 remains untested.

Initial normal `-File` invocation was blocked by local script execution policy. Test runs use process-only `-ExecutionPolicy Bypass`; no persistent policy was changed. The restricted sandbox denied native EventLogReader access, even to a generated invalid EVTX. Running this synthetic suite outside the sandbox allowed the native reader to reject that file as corrupt, verifying the ReadFailure path. Synthetic fault injection is not a successful native EVTX or channel-export test.

## V0.1.2 portable folder check on 14 December 2026

The [physical desktop and USB pilot plan](INTEGRITY_CHECK_PLAN.md) includes a proposed expansion of the review. The check below used the existing release ZIP and local folders on this laptop. Actual removable media, a valid EVTX, active channel collection and the proposed new rules remain unverified.

Verified the release ZIP digest and all 14 payload files. Launched the extracted script from a different working directory with Windows PowerShell 5.1.26100.10248, process-only execution policy bypass and `-OfflineOnly`. The input was one deliberately invalid synthetic EVTX. The tool, input and result folders were separate, with spaces and Chinese characters in the paths.

| Local run in test-results | Reader outcome | Independently checked |
|---|---|---|
| portable-3bc64ca0 | AccessFailure in the sandbox | Source and evidence digests agreed, all 12 manifest entries matched the actual files and all 14 package files still verified |
| portable-2493ea81 | ReadFailure outside the sandbox | Same checks passed for this new case |

Both processes exited 0 and reported the source failure in coverage.csv. Both cases had zero live channel rows. This exercises portable paths, copying and verification of an unreadable source. For a positive pilot, verify a populated authorized EVTX against an independent read and repeat on the actual USB media.

## Remaining Windows compatibility gates

Use the [disposable-VM validation plan](DISPOSABLE_VM_VALIDATION.md) for the host inventory, six guest profiles, operator steps, independent checks and results ledger. All six native runs are pending.

Before production, test **each** English and Chinese Windows 7 SP1, Windows 10 deployment build, and Windows 11 deployment build; include x86 where used. Record exact build, culture, installed PowerShell, CLR, privileges, channel/provider metadata, fixture origins and hashes. Use disposable VMs and independent reference timestamps. Never enable PowerShell 2.0 on modern Windows. Stock Windows 7's installed engine is a target requiring actual execution, including cmdlet parameter availability; syntax conservatism alone is insufficient.

1. Native full export of populated and empty Security/System/Time-Service channels; read copied valid EVTX without provider message resources. Validate export consistency and reported endpoints. A successful positive native EVTX test has **not** been run here.
2. Disabled but populated channel remains readable/exportable; absent Time-Service channel and permissions denied produce distinct outcomes. Capture current log path, size, retention and enablement. Test custom channel archive directories.
3. Manual clock forward/backward and restore, automatic time-service correction, time-zone change, daylight-saving refresh and reboot. Validate XML provider+ID+version+fields separately for every build. Keep Kernel-General and time-zone rules unvalidated until fixtures support promotion. Do not infer human intent from event ID or account alone.
4. Known Security 4616 versions and missing-field variants; native Eventlog 1102 namespaced UserData and System 104; registry 4657 only where auditing already exists in the disposable lab. Do not clear production logs to create fixtures.
5. Real archives, Unicode/long paths, UNC/USB destinations, FAT32 file-size limits, large EVTX, disk full, lost access, source mutation during copy, interruption and malformed record midstream. Reports must retain partial findings and preserved files. Collection currently retains matched rows/payloads in memory; large collections need scale validation.
6. Verify files unchanged byte-for-byte, output manifest independently, report HTML rendering and CSV import in bilingual environments. No visual browser QA or Excel import has been run here. Full EVTX is authoritative; matched XML serialization is derived evidence.
7. Confirm runtime is offline and does not install services, change audit policy, enable channels or mutate evidence. Existing VSS, registry snapshots, application evidence and central collectors remain outside V0.1 automatic discovery.

No test has modified a system clock or time zone or accessed production employee records. This is a working prototype, not a compatibility-certified forensic release.
