# Receiving the Lab Desktop Integrity Checker 0.1.2 lab package

This ZIP contains the corrected 0.1.2 collector and the materials for six disposable Windows guest runs. Start on the Hyper-V host in Windows PowerShell 5.1.

1. Place the ZIP and its companion `.zip.sha256` in the transfer directory. Calculate the ZIP hash below and compare it to the digest delivered with the release. Also compare with the value from the originating chat or an independently retained copy. A mismatch means the bytes changed in transit.

   ```powershell
   Get-FileHash -LiteralPath .\LDIC-0.1.2-HyperV-Lab.zip -Algorithm SHA256
   ```

2. Extract into a new empty directory. Run the verifier immediately, before using the template or running the suite. A successful verification covers every file except the internal manifest itself, which is covered by the outer ZIP hash.

   ```powershell
   Expand-Archive -LiteralPath .\LDIC-0.1.2-HyperV-Lab.zip -DestinationPath .\LDIC-0.1.2
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\LDIC-0.1.2\tools\Verify-LabTransfer.ps1
   if ($LASTEXITCODE -ne 0) { throw 'Transfer verification failed.' }
   ```

3. Read the [V0.1.2 validation results](docs/VALIDATION.md). Make a working copy of [the six-guest results template](docs/VM_RESULTS_TEMPLATE.csv) outside the verified directory. Record the Windows observation, collector verdict, evidence hash and artifact location for each scenario. The hidden-archive and incomplete-payload rows exercise the two fixes from the [0.1.1 audit](docs/BASE_AUDIT_0.1.1.md).
4. Follow the [VM setup and validation runbook](docs/DISPOSABLE_VM_VALIDATION.md). Copy the launcher, `src` and `tests` into each guest via the lab transfer media. Run the collector in the guest. The verifier above runs on the modern lab host, including when checking a package destined for Windows 7. Retain each guest's results outside its checkpoint before rollback.
