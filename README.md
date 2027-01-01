<p align="center">
  <img src="docs/icon.png" alt="ADInternals Lens" width="112">
</p>

<h1 align="center">ADInternals Lens</h1>

<p align="center">
  A free Active Directory engineering tool by <a href="https://adinternalshub.com/"><b>ADInternals Hub</b></a> &middot; <a href="https://adinternalshub.com/">adinternalshub.com</a> &middot; by Jinish Kunjilikkattil
</p>

<p align="center">
  <b>See inside Active Directory, safely: a domain-wide risk scan with fixes, who changed what, where and when, the forest's hidden switches, and every bit flag in plain English.</b><br>
  Reads only &middot; changes nothing &middot; runs as a normal user &middot; window and command line in one executable.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License">
  <a href="https://doi.org/10.5281/zenodo.25856143"><img src="https://zenodo.org/badge/DOI/10.5281/zenodo.25856143.svg" alt="DOI"></a>
  <img src="https://img.shields.io/badge/platform-Windows-0078D6.svg" alt="Windows">
  <img src="https://img.shields.io/badge/.NET%20Framework-4.5%2B-512BD4.svg" alt=".NET Framework 4.5+">
  <img src="https://img.shields.io/badge/elevation-not%20required-2ea44f.svg" alt="No elevation required">
  <a href="https://adinternalshub.com/"><img src="https://img.shields.io/badge/adinternalshub.com-0f6c7c.svg" alt="adinternalshub.com"></a>
</p>

<p align="center">
  <img src="docs/images/adlens-tour.gif" alt="A tour of ADInternals Lens: Risk Scan, Attribute Exposure, Replication Time Machine, Switch Explorer, Forest overview and Decoders" width="900">
</p>

---

## Documentation

| Guide | What is in it |
|---|---|
| [How-to guides](docs/HOWTO.md) | First run, Risk Scan, who can read sensitive attributes, who changed a group, cross-DC checks, dSHeuristics, PAW / smart card, offline analysis, scheduled scans, troubleshooting |
| [Reference guide](docs/REFERENCE.md) | Every dSHeuristics switch, userAccountControl flag, Kerberos encryption type, trust attribute, searchFlags / systemFlags bit and AD time value explained |
| [Command line](docs/USAGE.md) | Every command and option, examples, exit codes, permissions |
| [Changelog](CHANGELOG.md) &middot; [Security](SECURITY.md) &middot; [Contributing](CONTRIBUTING.md) | Release history, security policy, how to contribute |

## Download

**PowerShell, one line, no installer** (downloads the latest release into the current folder):

```powershell
iwr https://github.com/adinternalshub/ADLens/releases/latest/download/ADLens.exe -OutFile ADLens.exe; .\ADLens.exe
```

**winget** (once Microsoft has reviewed the package):

```powershell
winget install ADInternalsHub.ADLens
```

**Scoop:**

```powershell
scoop install https://raw.githubusercontent.com/adinternalshub/ADLens/main/packaging/scoop/adlens.json
```

Or download `ADLens.exe` (and the optional `ADLens.exe.config`) from the
[**Releases**](https://github.com/adinternalshub/ADLens/releases/latest) page and double-click it. There is nothing to install.

**Check what you downloaded.** Every release lists the SHA-256 hash of each file. Compare it before you run the exe on a
server:

```powershell
Get-FileHash .\ADLens.exe -Algorithm SHA256
```

Code signing: ADLens is applying for free code signing from the [SignPath Foundation](https://signpath.org/) (see the
[code signing policy](CODE_SIGNING_POLICY.md)). Until that is approved, the exe is not signed, so Windows SmartScreen may
warn on first start. The hashes above, and the open build log on GitHub Actions, show that the file is exactly what the
public source produced.

Want to build it yourself? See [Build](#build). You don't need Visual Studio or any extra tools.

## How it compares

I use the other tools too. They answer different questions, so here is where ADLens fits:

| | **ADLens** | PingCastle | Purple Knight | BloodHound CE |
|---|---|---|---|---|
| Main question | What is risky, who can read what, and who changed what, where and when | How mature is my AD security (score) | Which indicators of exposure and compromise are present (score) | Which attack paths lead to Domain Admin |
| Source and license | Open source, MIT | Source under Non-Profit OSL 3.0; free for your own organisation, paid licence to audit others | Free, closed source | Open source, Apache 2.0 |
| Getting it | One exe of about 600 KB, no install | One exe | Download after a sign-up form | Collector plus a server (Docker) |
| Runs as a normal user, no elevation | Yes, by design | Yes; some checks are more complete with privileged rights | Domain user | Yes (collector) |
| Replication history per attribute and per group member, with the originating DC | **Yes** (Time Machine, cross-DC compare, Security-log lookup) | No | No | No |
| Every `dSHeuristics` position decoded, with apply and rollback commands | **Yes** | Checks selected positions | Checks selected positions | No |
| Sensitive attributes: readable by broad groups **and** populated (values never read) | **Yes**, for every attribute in the schema | Selected checks | Selected checks | Shows read rights on objects as graph edges |
| Attack-path graph | No | Control paths | No | **Yes** |
| Entra ID / Okta | No | No (on-premises AD) | **Yes** | Entra ID (AzureHound) |

If you need a graph of attack paths, use BloodHound. If you need a maturity score for management, PingCastle or Purple
Knight give you one. ADLens is the tool I open when I need to see *why*: the exact ACE, the exact switch, the exact
change and the DC it came from.

## Why this tool exists

Active Directory records far more than its consoles show:

- **Every attribute of every object carries a replication stamp**: version, originating time, the DC where the change started, and USNs. Linked attributes such as `member` keep a stamp **per value**, even for members who were removed. Together, these stamps are a complete history of *what* changed, *where* and *when*. Yet most admins only ever see it as raw `repadmin /showobjmeta` output.
- **The forest has hidden switches.** `dSHeuristics` is one string where each character turns a forest-wide behaviour on or off: anonymous LDAP, List Object mode, AdminSDHolder exclusions, UPN/SPN uniqueness, and the Windows Server 2025 confidential-attribute encryption. One wrong character changes the whole forest.
- **Bit flags hide risk.** `userAccountControl 4260352` looks harmless until you see `DONT_REQ_PREAUTH` (AS-REP roasting) inside it.

**ADInternals Lens** turns all of this into readable answers. Every result also shows how it works inside AD and
the native command that proves it.

## Features

- **Risk Scan** - one click (or `ADLens.exe scan`) checks the whole domain, read-only:
  - Accounts: AS-REP roastable users, accounts that may have an empty password, reversible encryption, DES-only, fake DC accounts, passwords stored in `userPassword`, `sIDHistory`, stale users and old passwords.
  - Kerberos: accounts that allow DES or only RC4, and Kerberoastable users (privileged ones flagged HIGH).
  - Delegation: unconstrained delegation on non-DCs, protocol transition, constrained delegation targets, resource-based constrained delegation (RBCD).
  - Privileged accounts whose password never expires or that can be delegated.
  - Domain and forest: MachineAccountQuota, account lockout, password length, krbtgt password age, Recycle Bin, tombstone lifetime, functional level, dSHeuristics.
  - Trusts: SID filtering, SID history, TGT delegation, RC4, selective authentication.
  - Exposure: who can read sensitive attributes (see below), Pre-Windows 2000 Compatible Access members, passwords written in `description`/`info`, gMSA passwords retrievable by broad groups, and whether *Audit Directory Service Changes* is on in the DC GPOs.
  - Every finding comes with **why it matters, a recommendation, a ready-to-review fix command and a link to the [reference guide](docs/REFERENCE.md)**, plus an HTML report.
- **Attribute Exposure** (new in 1.1) - for **every attribute in the schema**, which broad groups (Everyone, Authenticated Users, Domain Users, Domain Computers, Pre-Windows 2000 Compatible Access, Anonymous) can read it:
  - Worked out from the **real permissions** of the domain, every OU and container and the default permissions of new objects, including property sets and the **confidential** bit (read property *and* control access).
  - **Sensitive attributes first:** LAPS passwords (`ms-Mcs-AdmPwd`, `msLAPS-*`), BitLocker recovery keys, gMSA passwords, TPM owner information, `userPassword`/`unixUserPassword`, credential-roaming keys and replication metadata.
  - **Two-stage rating (1.2):** stage 1 asks whether a broad group's permissions allow the read; stage 2 counts whether any object really holds a value (**counted, never read**). HIGH needs both; readable but empty is LOW; a count that could not finish says *manual validation required*.
  - **Full ACE scope:** this object only / descendants / object class / property set / inherited / allow or deny / control access.
  - **DCSync check:** replication rights resolved by GUID on the domain head, expected holders left out.
  - Flags custom attributes whose names suggest secrets (`...Password`, `...Pin`, `...Token`) but are **not confidential**.
  - Shows where each broad permission is set, with a `dsacls` command to check it.

- **[Reference guide](docs/REFERENCE.md)** - every dSHeuristics switch, userAccountControl flag, Kerberos encryption type, trust attribute, searchFlags/systemFlags bit and AD time value: what it is, what it changes, the impact, when admins change it, and the recommendation. It is generated from the same knowledge base that the explain panels show.
- **Replication Time Machine**
  - **Timeline:** every attribute change and every group member added or removed, with the originating DC, version and USNs.
  - **Risk flags:** privileged group membership, ACLs, SPNs, delegation, RBCD, `msDS-KeyCredentialLink` (shadow credentials), `sIDHistory`, logon scripts, `gPLink`...
  - **Insights:** creation time and DC, last change, frequently changed attributes, changes made by DCs that no longer exist.
  - **Tampering signs** (new in 1.1): changes stamped in the future (a DC clock was moved) and risky changes from a DC that no longer exists (decommissioned, or a rogue DC - DCShadow).
  - **Operations:** changes written by one transaction shown as one row.
  - **Cross-DC comparison:** reads the object from **every DC of its domain** and shows changes that have **not replicated yet**. It also shows **conflicts** (same version, different stamp: a sign of USN rollback or lingering objects).
  - **Who did it:** select any change and ADLens asks the **originating DC's Security log** for the matching events in a short window (5136, 4728/4729, 4732/4733, 4756/4757, 4723/4724, 4738/4742, 5137...). It shows the account that made the change.
  - **Output:** HTML report and JSON snapshots, with offline analysis on any machine.
- **Switch Explorer (`dSHeuristics`)**
  - Decodes all 31 positions documented in MS-ADTS, checks the 10th/20th/30th check characters, and flags unknown positions (useful on preview builds).
  - Builds a **change plan**: the new string that keeps every other character, plus apply and rollback commands. ADLens never writes; you run the command yourself.
- **Forest overview:** functional levels, schema version (flags anything newer than Windows Server 2025), tombstone and deleted-object lifetimes, Recycle Bin and PAM, Default Query Policy, dSHeuristics findings. Also available as an HTML report.
- **Decoders**
  - Covers `userAccountControl`, `msDS-SupportedEncryptionTypes`, `searchFlags`, `systemFlags` and `trustAttributes`.
  - Works both ways: type a number to see the flags, or tick flags to build the number. You also get the LDAP filter that finds every object with the same risky flag.
  - AD time values: FILETIME, intervals, Generalized Time, and dates converted to FILETIME.
- **Explain mode:** every page shows *how it works* and a *check it yourself* command with a Copy button.
- **No runas:** runs as the signed-in user. To use another account, type it in the tool (**Account...** or `--user`).
- **Read-only:** LDAP search requests only (signed and sealed), plus Security-log reads for "who did it". Nothing is ever written.

## Screenshots

| Risk Scan | Replication Time Machine |
|---|---|
| <img src="docs/images/adlens-1-risk-scan.png" alt="Risk Scan" width="440"> | <img src="docs/images/adlens-2-time-machine.png" alt="Replication Time Machine" width="440"> |
| **Switch Explorer** | **Forest overview** |
| <img src="docs/images/adlens-3-switch-explorer.png" alt="Switch Explorer" width="440"> | <img src="docs/images/adlens-4-forest.png" alt="Forest overview" width="440"> |
| **Decoders** | **About** |
| <img src="docs/images/adlens-5-decoders.png" alt="Decoders" width="440"> | <img src="docs/images/adlens-6-about.png" alt="About" width="440"> |
| **Attribute Exposure** (1.1) | |
| <img src="docs/images/adlens-7-attribute-exposure.png" alt="Attribute Exposure" width="440"> | |

Example reports: [Risk Scan](samples/risk-scan-report.html) &middot; [Attribute Exposure](samples/attribute-exposure-report.html) &middot; [Replication Time Machine](samples/domain-admins-report.html) &middot; [Forest](samples/forest-report.html).

The Risk Scan, Switch Explorer, Forest overview and Decoders screenshots come from a lab forest (`mylab.local`); the others (including Attribute Exposure) use the built-in sample data (`ADLens.exe /demo`).

## Requirements

| What | Detail |
|---|---|
| Operating system | Windows 10 / 11, or Windows Server 2012 R2 and later |
| Runtime | .NET Framework 4.5 or later (included in all supported Windows versions) |
| Rights | A normal domain account. **No local administrator rights, no "Run as administrator", no runas.** |
| Directory data | Any authenticated user can read what ADLens shows (rootDSE, configuration objects, the schema, permissions of OUs, replication metadata of objects you can read). |
| Audit check | Reads the DC GPOs' audit settings from SYSVOL with your own logon (skipped when another account is chosen). |
| "Who did it" | Read access to the **Security** log of the originating DC (**Event Log Readers**), and the **Remote Event Log Management** firewall rules on the DCs. Event **5136** also needs *Audit Directory Service Changes* and a SACL on the object. |

## PAW and smart-card logon

ADLens works on a Privileged Access Workstation (PAW) with smart-card-only admin accounts:

| Situation | What to do |
|---|---|
| You sign in to the PAW **with the admin smart card** (the normal PAW design) | Nothing. ADLens uses your logon's Kerberos ticket (smart-card PKINIT logon) for LDAP and the event log. No password is needed anywhere. |
| You are signed in as one account and want ADLens to use **another account's smart card** (what `runas /smartcard` would do) | Window: **Account... > Smart card / Windows Hello...** Command line: `--smartcard`. The Windows Security dialog asks for the card and PIN; ADLens uses the credential in memory only. |
| Admin accounts in **Protected Users** (Kerberos only, no NTLM/RC4/DES) | Use DNS names, never IP addresses, for the DC (an IP address forces NTLM). ADLens itself uses DNS names (DC Locator, `dNSHostName`), including for "Who did it". |
| **Authentication policy silos** that allow admin logons only from PAWs | Run ADLens on the PAW. It needs no local admin rights. |

Reading the DCs from a PAW is a remote (network) logon, so UAC on the PAW does not filter your rights the way it does
when ADLens runs on a DC itself.

## Quick start

1. Double-click `ADLens.exe` (do **not** use "Run as administrator"). Want to look around first? Run `ADLens.exe /demo`.
2. **Risk Scan**: press **Scan domain**. Select a finding to see the affected accounts, why it matters, the recommendation and the fix command.
3. **Attribute Exposure**: press **Scan attributes** - ideally as a normal (non-admin) user. Sensitive attributes that broad groups can read are listed first.
4. **Replication Time Machine**: type a user, group, `computer$` or DN, tick **Compare all DCs**, and press **Analyze**.
5. Click a change in the timeline. The panel at the bottom explains it. Press **Who did the selected change?** to search the originating DC's Security log.
6. Press **Export HTML report...** to share the result.
7. Look at **Switch Explorer** and **Forest overview** for forest-wide settings, and **Decoders** for any flag value.

## Command line

```text
ADLens.exe                                   open the window
ADLens.exe /demo                             open the window with sample data
ADLens.exe meta <user|group|computer$|DN>    replication timeline + insights
     --all-dcs  --who  --attr member  --since 30  --ops  --html f.html  --save f.json  --load a.json,b.json
ADLens.exe scan [--html f.html] [--save f.json]   (exit code 4 = HIGH findings)
     --threads 4  parallel LDAP connections (default 2-4)   --timeout 120  seconds per search page
ADLens.exe exposure [--all] [--attr ms-Mcs-AdmPwd] [--html f.html]   who can read which attribute
ADLens.exe reference --out REFERENCE.md
ADLens.exe switch get | explain pos7 | plan pos7 0
ADLens.exe forest info [--html f.html]
ADLens.exe decode uac 66048 | enctypes 0x1C | time 0 --attr pwdLastSet
     --server <dc>  --user DOMAIN\name  --json  --brief  --no-color
```

From a `cmd` prompt use `start /wait ADLens.exe ...` so the prompt waits for the result. The full reference, examples,
exit codes and offline export steps are in [docs/USAGE.md](docs/USAGE.md).

## How it works

1. **LDAP** uses `System.DirectoryServices.Protocols` with Negotiate (Kerberos, then NTLM), signing and sealing. It sends only Search requests. No RSAT and no PowerShell modules are needed.
2. **Replication history** comes from the constructed attributes `msDS-ReplAttributeMetaData` (DS_REPL_ATTR_META_DATA) and `msDS-ReplValueMetaData` (DS_REPL_VALUE_META_DATA). ADLens reads them with ranged retrieval, so large groups work too.
3. **Cross-DC comparison** finds every `nTDSDSA` whose `msDS-hasDomainNCs` contains the object's domain and reads the object from each of those DCs. Per attribute and per value, the highest version wins. A lower version or a missing value means "not replicated yet". The same version with a different originating stamp means a conflict.
4. **Who did it** opens an `EventLogSession` to the originating DC and runs one structured query on the Security log. The query covers a ± few-minutes window and only the event IDs that match the changed attribute. Results are then matched to the object by DN (5136/5137) or by account name.
5. **Risk Scan** runs one paged subtree search per check (bitwise matching rule `1.2.840.113556.1.4.803` for flags, `...804` for "any of these bits"), then reads the domain policy, the krbtgt account, the trustedDomain objects and the forest settings. It never reads password values.
6. **dSHeuristics** decoding follows [MS-ADTS] 6.1.1.2.4.1.2. Change plans keep every other character, pad missing positions with `0` and set the check characters, which is what a DC enforces on write.

## Build

The project builds with the compiler that is part of the .NET Framework on every Windows machine.

```bat
build.cmd
```

The output is `bin\ADLens.exe` with its `.config` file. The build also compiles and runs the self-tests in a temporary
folder, then deletes them. The GitHub workflow in [.github/workflows/build.yml](.github/workflows/build.yml) runs the
same script and attaches the exe to each release.

## Project layout

```text
ADLens/
|- src/              Program, Branding
|  |- Core/          decoders, dSHeuristics, replication analysis, risk scan, attribute exposure, who-changed, HTML reports, demo data
|  |- Live/          LDAP session, forest, metadata, scan and exposure readers, Security-log reader, credentials
|  |- Cli/           command-line mode
|  `- Gui/           Windows Forms window: Risk Scan, Attribute Exposure, Time Machine, Switch Explorer, Forest, Decoders, About
|- tests/            self-tests (run by build.cmd)
|- samples/          sample snapshots and HTML reports
|- res/              app.ico (drawn by the build from the logo in code)
|- Properties/       AssemblyInfo.cs
|- docs/             REFERENCE.md (generated), HOWTO.md, USAGE.md, images
|- app.manifest      asInvoker (no elevation), DPI aware
|- build.cmd         build without Visual Studio
`- LICENSE           MIT
```

## Contributing and security

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Please report security issues
privately as described in [SECURITY.md](SECURITY.md). Snapshots and reports contain distinguished names and account
names: treat them as confidential and never attach real ones to a public issue.

## License

Released under the [MIT License](LICENSE). &copy; 2026 Jinish Kunjilikkattil.

## Author

**Jinish Kunjilikkattil** - Active Directory Engineer & Researcher - [adinternalshub.com](https://adinternalshub.com/) - support@adinternalshub.com
Part of the **ADInternals Hub** collection of Active Directory engineering tools.
