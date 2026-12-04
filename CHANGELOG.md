# Changelog

All notable changes to this project are documented here. This project adheres to
[Semantic Versioning](https://semver.org/).

## [1.1.0] - 2026-12-04
### Added
- **Attribute Exposure** (new tab, `ADLens.exe exposure`): for every attribute in the schema, which broad groups (Everyone, Authenticated Users, Domain Users, Domain Computers, Pre-Windows 2000 Compatible Access, Anonymous) can read it. Worked out from the real permissions (DACLs) of the domain, every OU and container and the default permissions of new users, computers and groups, including property sets, inherited-object-type scoping and the confidential bit (read property plus control access). Sensitive attributes first: LAPS (`ms-Mcs-AdmPwd`, `msLAPS-*`), BitLocker, TPM, gMSA, `userPassword`/`unixUserPassword`/`msSFU30Password`, credential roaming, `msDS-KeyCredentialLink`, replication metadata. A "you could read" count per sensitive attribute (counted with a presence filter that returns no attributes; values are never read). HTML and JSON output.
- New Risk Scan checks: sensitive attributes readable by broad groups, custom attributes with secret-like names that are not confidential, broad members of Pre-Windows 2000 Compatible Access, passwords in `description`/`info`, gMSA passwords retrievable by broad groups, *Audit Directory Service Changes* not enabled in the GPOs linked to the Domain Controllers OU (read from SYSVOL).
- Replication Time Machine: tampering signs - changes stamped in the future, and risky changes that came from a DC that no longer exists (possible DCShadow).
- Reference guide: new *Attribute exposure* section; how-to guide 10; screenshot of the new tab.

## [1.0.0] - 2026-12-03
### Added
- First public release under the MIT License.
- **Risk Scan** (first tab, and `ADLens.exe scan`): read-only, paged LDAP scan of the whole domain - AS-REP roastable users, PASSWD_NOTREQD, reversible encryption, DES, RC4-only accounts, Kerberoastable (privileged) users, unconstrained / protocol-transition / constrained delegation, RBCD, privileged accounts that never expire or can be delegated, sIDHistory, passwords in userPassword, fake DC accounts, unsupported operating systems, stale users and old passwords; plus MachineAccountQuota, lockout, minimum password length, krbtgt password age, Recycle Bin, tombstone lifetime, functional level, dSHeuristics and trust checks. Every finding has why it matters, a recommendation, a fix command and a link to the reference guide; HTML report, JSON snapshot, exit code 4 when a HIGH finding exists.
- **Reference guide** (`docs/REFERENCE.md`, `ADLens.exe reference`): every dSHeuristics switch, userAccountControl flag, Kerberos encryption type, trust attribute, searchFlags and systemFlags bit and AD time value - what it is, what it changes, impact, when admins change it, recommendation - generated from the knowledge base that also feeds the explain panels.
- **Replication Time Machine**: timeline of every attribute change and every linked-value add/remove (group members) with the originating DC, version and USNs, read from `msDS-ReplAttributeMetaData` / `msDS-ReplValueMetaData` with ranged retrieval.
- Risk flags for privileged-group membership, ACL, SPN, delegation, RBCD, `msDS-KeyCredentialLink`, `sIDHistory`, logon script, `gPLink` and more; values written at creation are not flagged.
- Insights: creation time and DC, last change, frequently changed attributes, changes from deleted DCs, removed links still visible.
- Operations view: changes grouped by transaction (same originating DC and USN).
- Cross-DC comparison: reads the object from every DC of its domain and shows changes that have not replicated (older version or missing value) and conflicts (same version, different stamp).
- **Who did it**: queries the originating DC's Security log in a short window for the matching events (5136, 5137, 4720/4741, 4723/4724, 4728/4729/4732/4733/4756/4757, 4738/4742); click any change in the window to ask.
- HTML reports and JSON snapshots; offline analysis from snapshots or exported XML.
- **Switch Explorer**: decodes all 31 known `dSHeuristics` positions (MS-ADTS), validates the check characters, flags unknown positions, and builds change plans with apply and rollback commands (never writes).
- Forest overview: functional levels, schema version, lifetimes, optional features, LDAP query policy, dSHeuristics findings.
- Decoders for `userAccountControl`, `msDS-SupportedEncryptionTypes`, `searchFlags`, `systemFlags`, `trustAttributes` (two-way: tick flags to build the number) and AD time values.
- Window and command-line modes in one executable; `/demo` sample data and `/demo /snap:<folder>` screenshots.
- Runs as the signed-in user (`asInvoker`); an alternate account can be typed in the tool - no runas. Smart card / Windows Hello for an alternate account (Account... button, `--smartcard`) for PAW and smart-card-only admins; "Who did it" targets the DC by DNS name so Kerberos-only (Protected Users) accounts work, and explains an access-denied result: local UAC token filtering on a DC versus missing Event Log Readers rights on a remote DC.
- Builds with `build.cmd` and the in-box .NET Framework compiler; self-tests run during the build.

---

ADInternals Lens is developed by Jinish Kunjilikkattil - [ADInternals Hub](https://adinternalshub.com/) - MIT License.
