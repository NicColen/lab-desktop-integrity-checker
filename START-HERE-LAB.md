# Lab Desktop Integrity Checker validation kit

**Remote workstation transfer dated 17 December 2026.** Follow [SESSION_HANDOFF.md](SESSION_HANDOFF.md) for the current ZIP, four test suites and Git recovery. The archive name and three-suite instructions below describe the earlier 15 December validation kit.

**For a short first check**, use the separate [USB pilot](docs/QUICK_PILOT.md). Its sample and guided live export leave the original offline validation steps and results worksheet open.

**V1.0 validation in progress** · Collector V0.6.0-dev · 15 December 2026

The collector, launchers, templates and core test suite come from private commit `3e77dacd71cc2d210005d45b69b131fa91796dfc`. This kit adds host verification tools, host tests and updated pilot materials. Keep it for controlled lab validation. Native compatibility, USB behavior and deployment are still open. Earlier V0.1.2 and V0.5 packages retain their own instructions.

## Verify before use

On a trusted Windows PowerShell 5.1 host, put the validation ZIP and its SHA-256 companion in a new transfer folder. Obtain the expected digest independently from the originating session or a separate trusted record. Stop on any mismatch. Use a fresh short local destination. Existing site policy must allow the scripts.

~~~powershell
$ErrorActionPreference = 'Stop'
$zip = '.\LDIC-0.6.0-dev-validation-3e77dac.zip'
$expected = (Read-Host 'Independently retained ZIP SHA-256').Trim()
$actual = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
$sidecar = ((Get-Content -LiteralPath ($zip + '.sha256') -Raw).Trim() -split '\s+')[0]
if ($actual -ne $expected -or $actual -ne $sidecar) { throw 'ZIP hash mismatch' }
$master = 'C:\LDIC-V06'
if (Test-Path -LiteralPath $master) { throw 'Choose a new directory' }
Expand-Archive -LiteralPath $zip -DestinationPath $master
Set-Location -LiteralPath $master
.\tools\Verify-LabTransfer.ps1
.\tools\Test-ValidationMatrix.ps1 -ResultsPath .\docs\VM_RESULTS_TEMPLATE.csv
~~~

Expect 270 pending Windows observations and 270 pending collector verdicts. Keep the verified master unchanged. Copy the complete directory to a separate writable location for testing. The transfer manifest covers the initial contents. It excludes only itself. Generated outputs or local site configuration change the file set.

## Run the checks

On a **writable working copy** in installed Windows PowerShell 5.1, use the following commands. Tests generate synthetic files under `test-results`. The last two suites and all scripts in `tools` are for the modern verification host. In a Windows 7 guest use its installed Windows PowerShell for the core suite only.

~~~powershell
powershell.exe -NoProfile -File .\tests\Run-Tests.ps1
if ($LASTEXITCODE) { throw 'Core suite failed' }
powershell.exe -NoProfile -File .\tests\CaseVerification.Tests.ps1
if ($LASTEXITCODE) { throw 'Case verification tests failed' }
powershell.exe -NoProfile -File .\tests\Matrix.Tests.ps1
if ($LASTEXITCODE) { throw 'Matrix tests failed' }
~~~

Check the exit codes and the final counts of 687, 17 and 31 respectively. Keep the actual console output outside the kit. These are synthetic tests only. [Validation record](docs/VALIDATION.md)

## Choose the next lab check

- **Approved offline pilot.** Start with a known populated lab-only saved log and the exact local IT account map for that computer. [Offline preview and comparison](docs/DISPOSABLE_VM_VALIDATION.md#start-with-a-known-saved-file)
- **Physical USB.** Use an authorized spare desktop and a working copy of the [eight-check USB record](docs/USB_RESULTS_TEMPLATE.csv). Do not use employee records. [Pilot procedure](docs/DISPOSABLE_VM_VALIDATION.md#physical-usb-pilot)
- **Disposable guests.** Copy the [six-guest worksheet](docs/VM_RESULTS_TEMPLATE.csv) to protected storage. Keep the Windows observation separate from the collector verdict. Clock experiments require authorized disposable guests. [Guest runbook](docs/DISPOSABLE_VM_VALIDATION.md)
- **Verify each case.** Retain the manifest digest independently and run [the host check](docs/DISPOSABLE_VM_VALIDATION.md#verify-retain-and-decide) before interpreting results or adding [separate notes](docs/REVIEW_WORKFLOW.md#record-a-review-decision). A complete transfer can contain failed sources. Inspect coverage and compare with the original Windows records.
