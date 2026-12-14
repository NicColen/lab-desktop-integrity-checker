# Review file activity and external devices

Use this guide with **V0.4.0-dev**. Work from an approved lab-only Security log. Keep the complete case restricted. No file names from events are opened on the source or analyst PC.

## Read a case

1. Check **coverage.csv** before reading findings. Verify acquisition, integrity, source status, Security records read, file review status and any scope issues. Look at **review.csv** for separate coverage flags. A complete read of a short or sparsely audited log can miss the period of interest.
2. In **file-device.csv**, filter to a single recorded computer and evidence file. Read in source order. Compare record IDs and recorded times with independent test notes. A backward clock adjustment or archive overlap can make a timestamp sort misleading.
3. Compare the recorded subject, SID, logon ID and process with the approved work order. Check the desktop's own IT account assignment. Keep every IT match in the review. A shared login or service account does not establish who acted.
4. Locate the exact record in the preserved EVTX by provider, channel and record ID. Compare the XML and source hash. Retain reviewer notes outside the original case, including any unresolved alternatives.

| Observation | What to check next |
|---|---|
| 4656 handle request | Read the success, failure or unknown outcome. A successful request can precede an operation that never happens. |
| 4663 right used | Review the mask, file or directory, application and session. A read can be directory listing. A write can be a normal save or export. DELETE can accompany a rename. Compare with expected steps for the run. |
| 4660 unnamed object deletion | Check both the deletion and the proposed 4663 reference. Windows omits the path and object type. A suggested name remains uncertain. |
| 4670 permissions changed | Compare OldSd and NewSd in the restricted XML with the approved permissions. Check whether access to methods, results or calibration files changed. |
| 6416 external device recognition | Compare the instance ID when present, class, location and vendor fields with the instrument, licensing dongle, approved storage and review USB inventory. Registration often runs under a system account. |

**Example.** A device registration under SYSTEM followed by a report-folder read by another account merits review. Either record can occur during normal instrument use. To associate a removable-storage operation, verify the audit subcategory on that build and the historical device-to-volume assignment independently. Compare the source and destination activity, process and session. An adjacent event, USB storage identifier or drive letter alone cannot establish file movement. Without supporting evidence, leave the association unresolved.

## Check what was assessable

The [folder list](../README.md#choose-the-approved-folders) controls which named file operations are reported. Directories and files share a Windows object type. Path matching is lexical. It cannot resolve short aliases, mounted devices, redirected drives or links on a historical system. The complete EVTX can contain unrelated activity even if the report has no matches.

| Coverage field | Interpretation |
|---|---|
| SecurityRecords, FileMatches, DeviceMatches | Counts by source. Candidates include incomplete records when the record can safely be included. |
| FileReviewStatus | Disabled, Unverified, Unreadable, Partial, NoSecurityRecords, Candidates or NoScopedMatches. Always inspect the main source status and Unsupported count too. |
| FileReviewSkipped | No approved folder list was supplied. File review was disabled. |
| FileOutsideScope | Named file operations outside the selected folders. Their paths are excluded from file findings. |
| FileComputerUnmapped | No approved folders for the recorded computer, including unusable machine names. Check the folder list separately from the IT account map. |
| FilePathUnusable | A missing, ambiguous or unsupported path or type prevented review. |
| UnlinkedDeletes | Unnamed object deletions lacking a usable link. These could involve non-file objects. |

**Deletion matching.** The collector keeps one pending 4663 with the DELETE bit in each source. It looks for an ensuing 4660 on the same computer with the same subject SID, logon ID, process ID, process image and handle. Nonzero identifiers are required. Available task numbers must agree. The sequence must have consecutive record IDs, unambiguous ordering and nondecreasing times. The maximum separation is 32 records and five seconds. Both limits are project choices for conservative review.

A handle close, conflicting candidate names, an intervening object operation, a parse failure, a clock change, a restart or log disruption can prevent a link. Events never link across files. The checker keeps ObjectName blank on 4660. CandidateObjectName and RelatedRecordId identify the possible path and earlier record. Even a close match cannot exclude handle reuse or omitted history.

## Pilot on each target build

- Use the [existing six-guest matrix](VM_RESULTS_TEMPLATE.csv) or a clean, explicitly authorized physical test desktop for a limited pilot. Do not change auditing, log settings, clocks or source evidence. Use previously prepared lab-only records. Record missing prerequisites as gaps.
- Prepare the [account map](../README.md#set-up-the-local-it-account-map) and [folder list](../README.md#choose-the-approved-folders) on a trusted system. Record both hashes independently. Check script policy, storage capacity and the largest retained Security export. Confirm both digests in preview.
- Verify a known in-scope file record and a similarly named out-of-scope folder. Compare the account, role, path, rights, process, record ID and source hash. Check Chinese paths and user names on the Chinese installations. Verify that an account with the same name on another PC cannot inherit IT status.
- For an existing deletion sequence, verify the proposed 4663 row or the unlinked count. Record whether auditing supplied enough context. For devices, compare the lab inventory and known collector USB with the retained records. Windows 7 falls outside the documented 6416 range. Treat missing device coverage as a limitation.
- Compare event and coverage totals with the reports. Verify every manifest entry and check for unlisted files. Record elapsed time, peak memory, case size and any interruptions. Preserve partial cases. [Verification procedure](DISPOSABLE_VM_VALIDATION.md#verify-retain-and-decide)

See [Microsoft references and implementation limits](RESEARCH.md) and [actual validation results](VALIDATION.md).
