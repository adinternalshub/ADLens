# Contributing to ADInternals Lens

Thank you for your interest in improving the tool. Issues and pull requests are welcome.

## Ground rules

- **The tool is read-only.** It must never change anything in the directory or on a domain controller: LDAP search
  requests only, no writes, no registry or service changes. Changes that could do so will be rejected.
- **No elevation, no runas.** The tool must keep working as a normal user (`asInvoker`). Alternate accounts are typed
  into the tool.
- **No runtime dependencies.** It targets .NET Framework 4.5 on a plain Windows install: no NuGet packages, no
  PowerShell modules, no RSAT, no internet resources.
- **Keep it buildable with `build.cmd`.** The code must compile with the compiler that ships with .NET Framework 4.x
  (language version 5): no string interpolation, no `?.`, no `nameof`, no expression-bodied members.
- **Explain mode.** New findings come with a plain-English explanation and the native command that proves them.

## Building

```bat
build.cmd
```

The build also runs the self-tests (`tests\Tests.cs`) in a temporary folder. Then run `bin\ADLens.exe /demo` to check
the interface with sample data, or `bin\ADLens.exe /demo /snap:<folder>` to save a screenshot of every tab.

## Pull requests

1. Fork the repository and create a feature branch.
2. Keep changes focused and match the existing code style.
3. Describe **what** and **why** in the pull request, and the testing you did in a lab domain.
4. Add a line to `CHANGELOG.md` under an *Unreleased* heading.

## Reporting bugs

Open an issue with the version (About tab or `ADLens.exe version`), the Windows and .NET Framework versions, and the
error message. **Never paste real distinguished names, account names, host names or domain names from a production
environment** - replace them first.

Questions? Visit [adinternalshub.com](https://adinternalshub.com/) or write to support@adinternalshub.com.
