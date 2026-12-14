# Lab Desktop Integrity Checker

Preserve handoffs under handoffs/ unchanged. Treat historical chat technical claims as research, not verified behavior. Current user requirements and PROJECT_HANDOFF.md define V0.1.

Work only with synthetic or explicitly authorized lab evidence. Never access employee records during development. Never change clocks, time zones, auditing, log configuration, or source evidence. Clock-changing validation requires disposable VMs.

Use installed Windows PowerShell. Keep runtime syntax compatible with PowerShell 2.0 for stock Windows 7, but never install or enable PowerShell 2.0 on modern Windows. Native execution on each supported OS remains a release gate. No network or external modules at runtime.

Preserve full EVTX before parsing, hash with SHA-256, record provenance and failures. Never describe absent matches as proof of no changes. Disabled channels must still be attempted. Match XML provider, event ID, version and fields; do not depend on localized message text. Time-zone schemas require build-specific validation. Security 1102 is Microsoft-Windows-Eventlog with namespaced UserData.

Run tests/Run-Tests.ps1 with installed Windows PowerShell after code changes. Record what was actually tested and what remains unverified in docs/VALIDATION.md.
