# Code signing policy

This policy covers the Windows files that ADInternals Lens publishes on the
[Releases](https://github.com/adinternalshub/ADLens/releases) page: `ADLens.exe` and `ADLens.exe.config`.

## Status

ADLens is applying to the [SignPath Foundation](https://signpath.org/) open-source program. Once the application is
approved, release builds will carry this line:

> Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org).

Until then, release files are unsigned. Every release lists the SHA-256 hash of each file.

## How a release is built

- Every release file is built by GitHub Actions ([`build.yml`](.github/workflows/build.yml)) from a tag in this public
  repository, with the .NET Framework compiler that ships with Windows. Nothing is built or signed on a personal computer.
- The build runs the self-tests and a few offline checks before anything is published.
- Only files built from this repository's source are signed. No third-party binaries are included.

## Team roles

| Role | Who |
|---|---|
| Committers and reviewers | [Jinish Kunjilikkattil (@adinternalshub)](https://github.com/adinternalshub) |
| Approvers (approve each signing request) | [Jinish Kunjilikkattil (@adinternalshub)](https://github.com/adinternalshub) |

All team members use multi-factor authentication on GitHub and SignPath.

## Privacy

ADLens does not send anything anywhere. It talks only to the domain controllers you point it at (LDAP, and the Security
event log when you ask "who did it"), and to SYSVOL of your own domain. There is no telemetry, no update check and no
phone-home. Reports and snapshots are written only where you save them.

## Contact

Report a problem with a signed file to support@adinternalshub.com, or see [SECURITY.md](SECURITY.md).
