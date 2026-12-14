# 0.1.1 base audit for the Hyper-V lab transfer

**Disposition on 2026-12-09.** Transfer the byte-identified 0.1.1 collector for disposable-guest validation. Its prototype components are present. Two concrete limitations affect interpretation of results, and the six native compatibility runs are pending. Production acceptance remains open.

## Base identity and local checks

The three SHA-256 digests below match the values recorded during the preceding VM runbook preparation. Git has no commits or release tags in this workspace. These comparisons establish continuity with that observed base. Publisher authentication would require a separately trusted signature or release record.

| File | SHA-256 |
|---|---|
| Invoke-LabDesktopIntegrityChecker.ps1 | B31E247A1D214783E0F5A03DA7EA4D1ED77F1B3637049246CF21C8258542BC29 |
| src/LabIntegrity.psm1 | 712C60A5795C7B9058CA9911F06401792719986A0268C8525EBFCE4633F6D8B6 |
| tests/Run-Tests.ps1 | 5318B8F868DC1DE4D519BBE9145486465A753548DEC590CAEA2E17D11F01F0D1 |

All three parsed in installed Windows PowerShell 5.1. The unchanged suite exited 0 with 70 assertions passed in local run `run-4fbcea4304ce41d18e639a5c3d98d43a`. An independent comparison using forced file enumeration and Get-FileHash verified all 34 payload files, sizes and hashes in that run's standard synthetic collection. The previous 0.1.1 collection also matched its earlier recorded manifest hash, all 34 entries, seven start/end checkpoint pairs and six evidence hashes. The checks used synthetic evidence.

## Objective results

| Planned objective | Evidence at transfer | Outstanding work |
|---|---|---|
| Discover selected active channels, default/configured archives and recursive explicit roots | Launcher and discovery paths present. Explicit-root discovery exercised through the public launcher. Mocked disabled channel reached export. | Confirm default and relocated archive discovery and a disabled channel with a known retained record in the guest. |
| Export whole channels and preserve archive bytes before parsing | Full-channel export uses the Windows Event Log API. File-copy, corrupt-file read failure and partial-export retention exercised. | Compare successful native export with an independent read of that saved EVTX on each build. |
| SHA-256 and provenance | Source/copy and post-read hashes, acquisition states and source checkpoints exercised. Synthetic mutation blocked parsing or marked findings as mismatched. | **Incomplete** for collection-manifest membership when a copied archive is hidden. See finding 1. |
| Parse clock, zone, service and clearance XML without localized message text | Synthetic 4616 and namespaced Eventlog 1102 positives, wrong-provider negative, unknown versions and build-validation flags exercised. Clock, zone and context routing is present. | **Limited** for incomplete payloads. See finding 2. Validate positive EVTX and time-zone schemas on each build. |
| Distinguish coverage outcomes | Observed Matches, NoMatches, Unavailable, ReadFailure, UnsupportedSchema and Partial in the ordinary synthetic collection. Typed access errors, integrity failures and interrupted reads covered by separate suite cases. | Demonstrate real access denial, real readable empty/unrelated sources and populated disabled history in guests. |
| Produce usable HTML/CSV, retain XML and preserve Unicode | Suite produced reports and parsed Chinese account characters. Clock and time-zone CSVs are separate. The standard collection contained the expected 4616, 1102 and zone-candidate rows. | Inspect CSV import, offline HTML, names and paths on both UI languages. |
| Portable offline runtime on Windows 7/10/11 in English and Chinese | Source review and Windows PowerShell 5.1 synthetic checks complete. No external PowerShell modules required by the collector. | All six x64 guest cases pending, including stock Windows 7 PowerShell 2.0/CLR, media transport, long paths and large log/storage limits. |

Correlation, deduplication, VSS, historical registry acquisition and a GUI belong to later milestones in the [reconciled handoff](../PROJECT_HANDOFF.md).

## Findings to reproduce in the lab

1. **Hidden archive omitted from the collection manifest.** Through the public launcher with `-OfflineOnly`, the audit supplied one generated file named `hidden.evtx` with the Windows Hidden attribute and deliberately invalid contents. Coverage reported `Acquired` and the expected native `ReadFailure`. The source and copy SHA-256 both equaled `1214AD8E49A2E5F37809D2189AB26A692D5CED365D97C9A3535E817DF897DFAF`. The copy retained its Hidden attribute. Forced enumeration found 12 payload files while the collection manifest listed 11, omitting `evidence\00001.evtx`. The collector's final enumeration lacks `-Force`. Keep the original evidence and manifest, run the independent file-set check in the VM runbook, and record the discrepancy. This finding concerns **collector-generated case manifests**. The transfer manifest uses an explicit package file list.
2. **Incomplete candidate fields can receive `DocumentedFields`.** Separate Windows PowerShell 5.1 probes supplied Security-Auditing 4616 version 1 with empty named PreviousTime/NewTime elements and Eventlog 1102 version 0 with an empty correctly namespaced LogFileCleared element. Both returned `DocumentedFields`. Treat this label as recognition of a shape. Inspect the original XML before accepting a clock value or attributing a clearance. Keep empty values and the evidence reference in the worksheet.

Carry both findings forward for correction and regression coverage in a subsequent revision. This package preserves the executable base used in the hash comparisons above.
