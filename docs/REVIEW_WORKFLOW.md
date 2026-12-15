# Reviewing a lab desktop case

V0.6.0-dev · 15 December 2026 · [Validation record](VALIDATION.md)

## Start with coverage

1. At collection, retain the returned `ManifestSHA256` separately from the case. The guided launcher displays it. Record the operator, independent time, approved inputs and test interval in the lab's protected records.
2. On a trusted review PC, compare the full file inventory, sizes and hashes with the manifest and the independently retained digest. Preserve the originals. Work from a protected local copy with no concurrent writers. [Verification steps](DISPOSABLE_VM_VALIDATION.md#verify-retain-and-decide)
3. Open `report.html`. Read coverage and `coverage.csv` before interpreting the findings. Check which channels and periods were available, the desktop map, the approved folders and the optional process and script selections. A readable source with zero matches cannot rule out changes.
4. Use the same random `C-` case reference in both HTML reports, `review.csv` and the run checkpoints. Each `R` number identifies one event or one coverage exception within that case. Each `G` number identifies one display group. Numbers start over in new cases. Only the manifest digest binds a note to the exact collected files.

## Trace a finding

For example, a synthetic remote logon is recorded as `R000001`. The requester is a service and the new session account matches the designated IT SID. An audited use of file modification rights in `R000002` has the same account SID and logon ID as the new session. A second export contains the same file record as `R000007` and has no sign-in history.

- **Analyst view.** Follow the possible session link from `R000002` to `R000001`. Check both roles, the desktop, the exact SID, the operation and the maintenance approval. A logon supplies context. The record's own subject determines its IT comparison.
- **Duplicate view.** In `observations.csv` the two copies share `G000002`. The field `R000002=00001.evtx#3` identifies the third reader position in that evidence copy. Use `ReviewIds` to find each original's full source hash, record ID, channel, status and schema in `review.csv`. Only the first copy has a session link. Both count in the original totals.
- **Quality review.** Confirm whether the access fits the approved support window and whether the instrument output needs independent review. A SID match cannot establish who used the account, approval or an actual change to measured values.

## How to read possible links

`correlations.csv` lists linked events. `LogonReviewId` points to a preceding Security 4624. `PriorPathReviewId` points to the previous supported named file audit of the exact same recorded path within that possible session. A blank field means the rule did not establish a link. Consult `CorrelationStatus` on the full review row. `SequenceStart` is a reader position and `SequenceReason` explains where continuity began or was lost. Neither establishes a boot time.

The collector applies these conservative rules in reader order.

- Require one verified source, a supported schema, a usable computer and channel, unambiguous record order, valid times and consecutive positive record IDs of up to 18 digits. A partial or failed source cannot supply a link. A source with unsupported rows can still supply eligible rows in separate, supported sequences.
- Use the sign-in **target** SID and nonzero hexadecimal logon ID. Compare those with the subject of eligible account, privilege, audit-policy, process, task, service, registry and scoped file records, or the session fields of 4634, 4647, 4800 and 4801. A failed sign-in, name-only reconnect, process target or nearby device record cannot supply a missing actor.
- Stop on a gap, reset, ambiguous position, computer or channel switch, backwards recorded time, parse failure, unvalidated candidate, omitted file audit or skipped process creation. Treat clock, boot and logging markers as boundaries even when omitted from the event list. Logoff ends the matching context. Conflicting account or logon type and repeated session identifiers prevent further matching for that ID within the sequence.
- Stay within **4,096 reader positions and 30 recorded minutes** of the sign-in. These are development limits. Neither the existence of an uninterrupted boot nor the accuracy of the desktop clock can be established by these rules. Check independent timing and restart records. Missing history can conceal a boundary.
- Only an identical directly recorded path qualifies. Case, spelling and aliases matter. No lab file is opened. The separate possible 4660 deletion path from 4663 remains an inference. A device event cannot establish a file transfer.

## How overlapping copies are grouped

The grouping rule compares the SHA-256 of the entire original event XML string encoded as UTF-8, including fields suppressed from reports. It keeps this comparison value in memory only. Whitespace and serialization differences can keep equivalent events separate. The full exported evidence has its own retained SHA-256.

Only verified, documented candidates with usable positions in distinct sources of the same kind of evidence can share a group. Repeated positions in one source or conflicting XML at the same computer, channel and record ID prevent grouping. A 4660 path depends on its surrounding records and stays separate. The rule preserves every event, evidence file, flag and source-specific link. Group totals describe matching presentations, never a count of unique human actions.

## Restricted management review

Use `management-summary.html` for the quality discussion. It shows review questions, potential routine explanations, IT status by role, gaps and the references needed to ask the authorized analyst for detail. Similar questions may share a row. Long lists retain all references below the table.

The page uses fixed descriptions, counts and generated references. It omits recorded names, SIDs, computer names, timestamps, paths, settings, commands, script contents, exception text and direct links to evidence. It is still sensitive. The tool does not enforce recipient access, encrypt the report or approve disclosure. Review its contents before sharing under site policy. Keep other case files and notes restricted.

## Record a review decision

From the project root in installed Windows PowerShell, use a protected local V0.6 case copy with a writable parent directory. Substitute the actual local case path, reference and reviewer code. Enter the previously retained digest when prompted.

~~~powershell
Import-Module .\src\LabIntegrity.psm1 -Force
$decision = @{
    CaseDirectory = 'E:\Cases\Pilot001'
    ManifestSHA256 = (Read-Host 'Independently retained manifest SHA-256')
    ReviewId = 'R000002'
    Reviewer = 'QA-01'
    Decision = 'Open'
    Note = 'The support window needs confirmation.'
    FollowUp = 'Was this method folder covered by the maintenance approval?'
}
Add-LabReviewNote @decision
~~~

Choose `Open`, `Reviewed` or `Escalated`. Use an original `R` reference for an event or coverage flag. Record subsequent opinions as new notes. A later entry cannot close another reviewer's question automatically.

Each call checks the manifest digest, rereads and hashes the full case including hidden files, checks the inventory and resolves one review row. Large cases can take time. A mismatch, missing file, unexpected file or redirected directory stops the operation. Investigate any failure and preserve incomplete attempts.

The command writes a fresh UTF-8 XML file to a sibling folder named `LDIC-notes-` followed by the first 16 digest characters. Keep the reported `NotePath` and `NoteSHA256` separately. The file contains the complete manifest and review hashes. Interrupted attempts can leave `.xml.partial` files. Protect this folder against edits and retain prior versions. The tool never revises a previous note. Reviewer codes are self-declared, the workstation supplies the timestamp, and a note hash supplies no digital signature.
