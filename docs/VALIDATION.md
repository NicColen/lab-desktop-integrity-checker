# Validation and release gates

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
