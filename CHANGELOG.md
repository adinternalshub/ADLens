# Changelog

All notable changes to this project are documented here. This project adheres to
[Semantic Versioning](https://semver.org/).

## [1.2.1] - 2027-01-01
### Added
- `PRIVACY.md`: what the tool reads and stores, where, retention and deletion, and your controls.
- `CITATION.cff` with the author's ORCID iD, so GitHub shows **Cite this repository**. Releases are archived on Zenodo with a DOI.
- `CODE_SIGNING_POLICY.md`, winget and Scoop manifests, and one-line install instructions in the README.
- Every release lists the SHA-256 hash of each file.

No change to what the tool does.

## [1.2.0] - 2026-12-04
Based on validation feedback from a production domain controller.
### Changed
- **Two-stage exposure rating.** Stage 1 asks whether a broad group's permissions allow reading an attribute. Stage 2 asks whether any object actually holds a value (a presence-only count; values are never requested). HIGH now needs both. Readable but not populated is LOW (a hygiene item). A count that could not finish is "manual validation required" (MEDIUM for high-risk attributes). The table has a new *Validation* column.
- `userPassword` carries a caveat: being able to read it does not prove an AD password is stored there. `dSHeuristics` position 9 (fUserPwdSupport) is read and shown.
- Permissions now show their full scope: this object only, this object and descendants, descendants only, which object class, which property or property set, inherited or explicit, allow or deny, and whether control access is needed. A "this object only" entry on an OU (for example Authenticated Users read on the Domain Controllers OU) is no longer treated as reaching the objects below it.
- Pre-Windows 2000 Compatible Access with Authenticated Users is reported as a MEDIUM *configuration review*, not as an exposure.
- Population counts are scoped to the object class that carries the attribute and stop at 10,000 ("10000+").
### Added
- **DCSync detection** done properly: DS-Replication-Get-Changes and Get-Changes-All are resolved by GUID on the domain head, both are needed, and the expected holders (domain controllers, Enterprise DCs, RODCs, Administrators, Domain and Enterprise Admins) are left out. GenericRead or unrelated extended rights are never read as DCSync. Other extended rights of broad groups on the domain head are listed as INFO.
- **Parallel scan engine.** The Risk Scan rules, policy, trusts, forest settings and every exposure check run side by side on several LDAP connections pinned to the same DC (`--threads`, default 2-4). Each search page has a server-side time limit (`--timeout`, default 120 s); a search that hits it keeps what it has, and the scan lists it as an incomplete check instead of hanging. A busy DC is retried. The DC's port 389 is tested first (5 s) so an offline DC fails fast.
- The SYSVOL audit read runs under a watchdog, so an unreachable DFS target no longer blocks the scan.
- Cross-DC comparison (Replication Time Machine) reads all DCs in parallel and finds them with two searches instead of one read per DC: quicker in large forests and with offline DCs.
- A LOW finding lists checks that did not finish, so an empty result is never mistaken for a clean one.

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
