# Software, controls and reliability review

V0.5.0-dev uses Windows records already retained on the source computer. It performs no live inventory of installed applications, registry keys, services, tasks, scripts or protection settings. It does not enable logging, execute a recorded command or contact another system.

## Choose the evidence

Use the [desktop account map and approved folders](../README.md) prepared by IT. A complete EVTX may include records outside the review criteria. Use only authorized lab sources. Protect the kit, case and reviewer notes separately.

| Guided choice | Source | Questions supported |
|---|---|---|
| 1 | Security | Who requested a process, service, task or registry change? Was a local firewall rule changed? |
| 2 | System | Which services, updates, restarts, disk and driver problems did Windows report? |
| 3 | Time-Service Operational | What time-service context is available when comparing the records? |
| 4 | Application | Did Windows Installer record a product operation or did software report a failure? |
| 5 | Microsoft-Windows-Windows Defender/Operational | What threats, actions and configuration changes were logged? |
| 6 | Microsoft-Windows-PowerShell/Operational | Which script block identifiers and fragments were recorded? Only select this channel with explicit authorization for its full contents. |

The guided launcher accepts one approved saved EVTX or a selection of full channels. Use explicit archive files for multi-file offline review. The legacy channel defaults remain Security, System and Time-Service Operational. An older OS, different protection product, disabled logging, rotation, access limits or an omitted source can all limit what is available.

**Optional checks.** Use PROCESS in the guide or the IncludeProcessCreation switch to review 4688. Use SCRIPT or IncludeScriptMetadata only with authorization for 4104. These choices control reporting. They cannot remove sensitive data from a full preserved log. Preview and subsequent collection must use the same options. For manual collection, retain the switches and pass the previewed policy digests as shown in the [run instructions](../README.md#run).

## What the records support

The checker compares a documented initiating subject SID against the assignment for the event's computer. Every other account, including another administrator, needs separate authorization review. A match also requires confirmation of the work order. The account running a service, a process target, a reporting user's name or an event publisher SID cannot supply the initiator.

| Records | Interpretation and follow-up |
|---|---|
| Security 4688 v0–2 | Process creation, image, process ID and creator process ID. Version 2 can add a parent image and separate target token. Check whether the process was expected during testing. Command arguments stay restricted. |
| Security 4697 v0–1 and System Service Control Manager 7045 v0 | Check the service name, recoverable executable, service identity and startup context in the source. Only 4697 has a supported installer subject. Keep both records when present. An ambiguous image path is withheld. |
| Security 4698–4702 v0–1 | Scheduled task creation, deletion, enablement, disablement and update. Check the name, initiating account and available client process references. The record cannot establish that the task ran. Review the definition only in the restricted source. |
| Application MsiInstaller 1033–1035, 11707, 11708, 11724 v0 | Installation, removal and reconfiguration leads. Check the product, version and numeric status where insertion fields are usable. A logged operation can have a failure status. Localized free text remains in the source. |
| System WindowsUpdateClient 19/20 v0–1 | Installation success or failure, title, GUID, revision and available error code. Compare with servicing and restarts. |
| Security 4657 v0 | Check Run and RunOnce startup keys, including the alternate software view. Also flag other registry values directly referencing a folder or descendant on that desktop's approved list in old or new data. Compare restricted values with the instrument configuration. Embedded command strings, environment variables, vendor-specific encodings and unlisted destinations are outside this matching rule. The time-zone rule remains separate. |
| PowerShell Operational 4104 v1 | Script block GUID and fragment number. Missing fragments limit interpretation. The check does not reconstruct content, infer who executed it or determine success. |
| Security 4946–4948 v0 | Local firewall rule added, modified or removed. Inspect the actual rule and effective profile separately. These records do not provide complete Group Policy history. |
| Defender Operational 1116, 1117, 5007 v0 | Keep detections, actions and configuration changes separate. Check numeric threat ID, action and error code where present. An action can allow a threat. A zero error code alone cannot establish remediation. |
| System User32 1074 v0, Kernel-Power 41 v1–10, EventLog 6008 v0, WER-SystemErrorReporting 1001 v0–1 | Check shutdown requests, unclean restarts and bug checks. The planned flag on a request cannot establish successful completion. Check independent notes for power or equipment failure. |
| Application Error 1000 and Windows Error Reporting 1001 v0 | Inspect the safe image name, exception code or report type available. Corroborate a crash before judging whether it interrupted a measurement. |
| System disk 7/11/51/153/157, selected storage adapters 129, NTFS 55/98, Kernel-PnP 219 | Review warning or error records for device removal, disk problems, retries, resets and driver failures. Check for transient recovery and affected volumes. Informational health messages are excluded. These leads require build-specific confirmation. |

## Review a case

1. Check the manifest independently. In **coverage.csv**, compare acquisition and integrity with source status, channel counts, records, matches, unsupported layouts and parse failures. A channel count measures parsed envelopes, including records outside the selected rules. It cannot establish continuity or prior audit policy.
2. Read **report.html** and **review.csv**. Check coverage items marked ExcludedBySelection and the ProcessCreationSkipped and ScriptMetadataSkipped counts. The report can contain no matches when optional records were omitted.
3. Filter **activity.csv** by computer, evidence file and event category. Use the recorded subject role and separate target SID comparison. The category totals count records, including uncertain candidates and overlaps between exports.
4. Compare evidence SHA-256, channel, provider, version and record ID with the complete preserved source. Records marked PreservedSourceOnly have no raw XML in the report or matched XML. Check SourceOnlyPayloads before reconciling those files. Never distribute the unrestricted case as a management summary.
5. Compare the observations against approved work, the test interval and any instrument issues. Record alternative explanations, remaining evidence gaps and the human decision in separate notes.

**Example.** A new service followed by a restart and a missing acquisition interval warrants checking the software maintenance record. Look for a 4697 installer subject and the corresponding 7045 service context. Confirm whether a restart was requested and whether the instrument resumed normally. The service account alone cannot identify the installer, and timing alone cannot establish causation.

## Lab validation still required

Use pre-existing approved examples on each [target guest](VM_RESULTS_TEMPLATE.csv) or a controlled physical pilot. Compare individual records and missing-field cases with Event Viewer on the same saved source. Include English and Chinese software titles, task names and profiles. Check whether optional providers exist and which prior auditing was available. Keep disabled channels in the attempted selection when authorized. Do not alter auditing or log settings to fill a gap.

Check the site execution policy and media controls before launch. Measure memory, free space, duration, record counts and report usability on representative large logs. Validate cancellation, interruptions and manifest recovery with disposable cases. Treat an incomplete run as partial. See the [measured results](VALIDATION.md) and [source notes](RESEARCH.md).
