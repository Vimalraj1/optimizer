# Security changes in this fork

This fork hardens installer downloads and prevents a privacy switch from disabling Defender protection features.

- Installer requests require HTTPS. Redirects are followed manually and each destination must also use HTTPS; missing destinations and redirect loops are rejected. Windows certificate validation remains enabled.
- The bundled BS.Player HTTP-only installer entry has been removed. Old or remotely supplied feeds cannot bypass the HTTPS requirement.
- Auto Install requires successful Windows Authenticode verification, including chain/revocation checks. Unsigned, modified or unverifiable installers remain downloaded but are not launched; the download warnings include the verification error. An unreadable revocation service can therefore prevent automatic installation.
- The verified installer is held open without write/delete sharing until its process exits, preventing replacement between verification and launch. A trusted signature establishes publisher identity and integrity, not that software is harmless. Expected publisher pinning per app is not implemented.
- Updates are notification-only: accepting the update prompt opens this fork's release page. The app no longer downloads, replaces or executes its own executable without authenticated update metadata. Manual installation is required. An upstream release does not automatically include these changes.
- The Defender telemetry toggle only disables MRT infection reporting. It restores the Defender cloud reporting, sample-submission, Block at First Sight and potentially unwanted application policy values that older versions of that toggle changed to their Windows defaults. Domain/MDM policy and Windows protection settings remain authoritative.

Other intentionally powerful tweaks (including Windows Update and VBS settings) remain available. These changes do not make every tweak appropriate for every machine, and do not undo changes previously applied until the corresponding action is selected.

## Validation

Run `./tests/run-security-tests.ps1` on Windows with .NET Framework and Git for Windows installed. The test harness compiles the production download/trust helpers and tests HTTPS enforcement, secure redirects, downgrade prevention, redirect limits, status failures, credential URLs, progress, unsigned/tampered file rejection and acceptance/locking of an embedded-signed Git executable. It does not execute any installer or alter Windows protection settings. HTTP transport is simulated; Windows trust verification uses the real Windows API.

The `Security regression checks` workflow also restores dependencies and builds the full Windows GUI with modern MSBuild. The app itself has not been launched as administrator during this work.
