# Quick USB pilot

The prepared USB has both **USB-Pilot-R6** and **USB-Pilot-R7**. For fresh media, use the [revision 7 ZIP](../dist/LDIC-USB-Pilot-0.6.5-dev-r7.zip) and [checksum](../dist/LDIC-USB-Pilot-0.6.5-dev-r7.zip.sha256). The [revision 6 ZIP](../dist/LDIC-USB-Pilot-0.6.4-dev-r6.zip) and [checksum](../dist/LDIC-USB-Pilot-0.6.4-dev-r6.zip.sha256) remain available for comparison. Verify each ZIP before extracting to its own unused location on a protected drive. Leave every existing run in place.

**Preferred pilot.** Use **USB-Pilot-R7** for further approved checks. Both builds passed the [Windows 7 SP1 zh-CN pilot](VALIDATION.md). R7 correctly warned about a gap in the saved Security history.

**Optional side-by-side comparison.** Do the steps below in **USB-Pilot-R6**, then repeat them in **USB-Pilot-R7**. Each version must pass its own **TEST-ONLY.cmd** before its live check. Confirm the revision banner, **EVTX reader check: Ready**, **Company IT 1 / Other account 1** and **Sample test passed**. For an approved live comparison use the same separately created IT account and Security alone in both versions. Verify the SID and destination each time. The two exports can have different counts because Windows continues recording events.

**Opening the report.** Press **Windows + E** and open the USB drive. The drive letter may change between computers. Open the version you used, **Results**, then the **TEST-…** or **LIVE-…** folder shown in the window. Double-click **PILOT-RESULT**. Windows may hide the `.html` ending. If prompted, choose a browser. The report works offline. **TEST-3f123666…** in R6 and **TEST-9652494d…** in R7 are the Windows 11 development runs.

If the reader says **RuntimeUnavailable**, either row says **Partial**, or the overall result is incomplete, stop before live collection. Keep the whole folder. Share only the reader status, PowerShell and CLR versions, script name, line and error type from the sample window, report or **INCOMPLETE.txt**. Do not share logs or case files. No PowerShell or .NET installation or policy change is requested.

1. On an approved clean spare, run **TEST-ONLY.cmd**. This exercises the file reader with a unique nonexistent local path, compiles the local helper and reads two fictional XML records. The sample requires the native missing-file response. It does not read actual logs, look up accounts or test export permissions.
2. Use **START-PILOT.cmd** for the live check. Choose **Run as administrator** if authorized. Enter the designated local IT user name alone. The checker never requests a password. Press Enter for Security only, or choose any combination of 1 Security, 2 System, 3 Application and 4 Time Service Operational, separated by commas.
3. Review the exact local SID, computer, full logs, destination and free space. Confirm the account belongs to company IT using a trusted record. Type **COLLECT** only when approved for the entire contents of those logs on a spare without employee records. Anything else cancels before export. Even disabled channels can contain retained history.
4. Open **PILOT-RESULT.html** in the new **Results** subfolder shown on screen. TEST folders hold samples. LIVE folders contain restricted data. Keep the run together, record the case manifest SHA-256 independently and safely eject the drive. The [validation guide](../START-HERE-LAB.md) covers independent verification and the separate offline acceptance checks.

**Temporary launch setting retained from revision 2.** Both launchers request `-ExecutionPolicy Bypass` for their Windows PowerShell process and any child sessions. The request leaves the user's and computer's stored settings intact. It applies to scripts throughout that session, so verify the kit before use. The report shows the effective policy. The launchers also set a local module search path to avoid conflicts with PowerShell 7. [Microsoft documents the process scope and Group Policy precedence](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies?view=powershell-5.1).

Company Group Policy and application controls can still block startup. If that happens, stop and ask IT. Access to protected logs still depends on the operator's permissions. The earlier manual launcher is unchanged.

## Reading a revision 7 result

| Result | Interpretation |
|---|---|
| **Review needed** in yellow | The read finished. Check the warning for an empty source or a reported gap in the original audit history. The launcher returns 2 for review. |
| **Empty** | The verified file opened and returned zero records. Check other retained sources. |
| **NoMatches** | At least one record was read and none matched the selected checks. |
| **Audit loss** | Windows reported dropped audit events. The number of 1101 notices does not identify how many records were lost, the cause or a responsible account. |
| **Incomplete** in red | Check access, read failures, schema issues, mapping and verification. Keep partial files. A zero count after a failed read cannot establish an empty log. |

Read **Subjects**, **Targets** and **Group members** separately. A requester can be SYSTEM while the new sign-in target matches company IT. A privilege recipient can appear as the subject. Do not add these overlapping counts. The detailed report and CSV retain each record's role. A SID match alone does not prove authorization.

## What is checked

The preview reads channel metadata. The helper asks Windows about the named local user using [NetUserGetInfo](https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/nf-lmaccess-netusergetinfo) and [NetUserGetLocalGroups](https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/nf-lmaccess-netusergetlocalgroups). It requires an enabled, separately created local user with direct membership in the group identified by [S-1-5-32-544](https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/security-identifiers). This lets the operator choose the designated account regardless of the operator's own identity or the installed group language. Membership by itself cannot establish the company designation. The group lookup, local names and language behavior still require native validation.

After consent, the helper rechecks the account and [local computer name](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getcomputernameexw). It creates a fresh one-row UTF-8 map beside the case and passes the expected hash of the intended bytes to the collector. The current fully qualified name must match the event computer, ignoring case. Check naming differences, reimaging, renamed or recreated accounts and historical assignments manually. Use a verified historical map in the manual workflow if needed.

The collector performs a full logical EVTX export per selected live channel, preserves it inside **Case**, hashes it, reads it and checks the hash again. This short pilot excludes automatic archives, scoped file review and optional process and script metadata. Full logs may still contain sensitive content. The wrapper verifies the retained case inventory and map. It reports gaps, incomplete results, failed exports, unsupported schemas and whether any subject SID comparison was possible. A completed run says nothing about authorization or whether activity occurred outside the available records.

The convenience report and map are outside the sealed case. The report is a local aid. Retain the manifest digest separately, then use the independent host verifier for transfer. A failed run may have only checkpoints or **INCOMPLETE.txt**. Preserve the whole attempt. Retry in a fresh folder.

## Rebuilding on the development host

Run `tests\QuickPilot.Tests.ps1` and `tests\Run-Tests.ps1` under installed Windows PowerShell 5.1. Then run `tools\New-QuickPilot.ps1` from the checkout. It checks 10 collector files against commit `3e77dac` and eight revised files against pinned Git blob IDs, then produces the ZIP and digest in **dist**. The packaged entry point pins the 21 helper and collector files through **app/files.csv**. Verify the ZIP using an independently held hash before launch. The internal checks cannot authenticate replaced launchers. Extract to a short local path outside synchronized or linked folders. The project source folder is a build input, so launch the packaged copy.
