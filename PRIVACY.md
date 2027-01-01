# Privacy policy: ADInternals Lens (ADLens)

This policy covers ADInternals Lens (ADLens), the free, open-source tool published by ADInternals Hub (Jinish Kunjilikkattil) at
https://github.com/adinternalshub/ADLens.
It runs entirely on your own computer. Everything it reads stays on your computer and your network.

## What it reads

ADLens reads from the domain controllers you point it at, over LDAP, and only when you start a page or a command:

- directory objects and their attributes (names, distinguished names, group membership, account flags, time stamps);
- replication metadata (which DC changed which attribute or member, and when);
- configuration such as `dSHeuristics`, functional levels, trusts and permissions (security descriptors);
- for the *who did it* lookup only, the Security event log of the DC you select;
- for the audit-settings check only, the group policy files in your domain's SYSVOL.

For sensitive attributes (LAPS passwords, BitLocker keys and similar), ADLens asks the DC **how many** objects hold a
value. It never requests or shows the values themselves.

## What it stores, and where

ADLens saves nothing by itself. It writes a file only when you ask for one:

| File | When | What it contains | Where |
|---|---|---|---|
| HTML report | `--html file` or **Export HTML report...** | Findings with distinguished names, account names, DC names, time stamps | The path you choose |
| Snapshot (JSON) | `--save file`, **Save scan...** or **Save snapshot...** | The collected data for later comparison: the same kinds of data as the report | The path you choose |
| Reference (Markdown) | `reference --out file` | Product documentation only, no directory data | The path you choose |

Nothing is kept between sessions. When you close the window, everything it read is gone unless you saved it.

## Retention and deletion

There is no retention period because ADLens keeps nothing itself. Saved files stay until you delete them.

## What it does not do

- No telemetry, analytics, crash reporting, update checks or advertising. The tool never connects to the internet, to
  ADInternals Hub or to any third party.
- No data is sent to the author. I never see what you scan or what the tool finds.
- No settings, history or credentials are written to the registry, to AppData or anywhere else on the computer.
- It never changes anything in Active Directory or on the domain controllers. It only reads.

## Credentials

If you give it an alternate account, the password is held in memory only for the session and is never written to disk,
to a report or to a log. With no alternate account, it uses the Windows sign-in of the person running it (Kerberos or
NTLM).

## Your control over the data

- You decide when the tool runs, against which domain controllers, and whether any file is saved.
- Everything it saves is a normal file in a folder you can see. Delete the file or the folder and the data is gone; the
  tool keeps no other copy.
- The reports hold information about your directory. Treat them as internal and confidential: store them where only the
  right people can read them, and delete them when the work is done.

## Changes to this policy

Changes are made in this file, so its full history is public in the repository. The version below applies to every
release up to the date shown.

## Contact

Questions about privacy: support@adinternalshub.com, or open an issue in this repository.

Last updated: 1 January 2027
