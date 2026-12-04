<p align="center"><img src="icon.png" alt="ADInternals Lens" width="96"></p>

# ADInternals Lens - How-to guides

Step-by-step guides for the most common jobs. Each guide says what you need, the steps in the window and on the command
line, and how to read the result. For the meaning of every switch and flag see the [reference guide](REFERENCE.md);
for every command option see [USAGE.md](USAGE.md).

## Contents

1. [Get ADLens running](#1-get-adlens-running)
2. [Run your first Risk Scan and act on it](#2-run-your-first-risk-scan-and-act-on-it)
3. [Find out who changed a group's membership](#3-find-out-who-changed-a-groups-membership)
4. [Check that a change has reached every DC](#4-check-that-a-change-has-reached-every-dc)
5. [Explore and safely change dSHeuristics](#5-explore-and-safely-change-dsheuristics)
6. [Use ADLens on a PAW with a smart card](#6-use-adlens-on-a-paw-with-a-smart-card)
7. [Analyse an air-gapped or customer forest offline](#7-analyse-an-air-gapped-or-customer-forest-offline)
8. [Schedule a weekly Risk Scan](#8-schedule-a-weekly-risk-scan)
9. [Troubleshooting](#9-troubleshooting)
10. [Find out who can read sensitive attributes (LAPS, BitLocker, gMSA...)](#10-find-out-who-can-read-sensitive-attributes)

---

## 1. Get ADLens running

**You need:** a domain-joined Windows 10/11 PC or server with .NET Framework 4.5+ (built into Windows). No admin rights.

1. Download `ADLens.exe` and `ADLens.exe.config` from the [latest release](https://github.com/adinternalshub/ADLens/releases/latest),
   or build them yourself: download the source and run `build.cmd` (it uses the C# compiler that ships with Windows,
   runs the self-tests and writes `bin\ADLens.exe`).
2. Keep both files in the same folder. Double-click `ADLens.exe` - **not** "Run as administrator".
3. No domain at hand? Run `ADLens.exe /demo` to open the window with sample data from a lab forest.

The header shows the account ADLens uses. Leave **Domain controller** empty so Windows picks a DC, or type a DC's DNS name.

## 2. Run your first Risk Scan and act on it

1. Open the **Risk Scan** tab and press **Scan domain**. The scan is read-only; a large domain takes a minute.
2. The cards show the number of **High / Medium / Low / Info** findings. The list is sorted with the highest risk first.
3. Select a finding. The lower list shows the affected accounts; the panel at the bottom shows **why it matters**,
   the **recommendation** and the full reference text.
4. Select an account to get a **fix command** for that account in the *Check it yourself* box. Press **Copy**.
5. Review the command, test it in a lab or on one account first, then run it in PowerShell as an admin.
   ADLens never runs a fix itself.
6. Press **Export HTML report...** to share the result (it contains account names - treat it as confidential).
7. After fixing, scan again and compare.

Command line: `start /wait ADLens.exe scan --html C:\Temp\scan.html --save C:\Temp\scan.json`

**Good first targets:** accounts that do not require pre-authentication, accounts that may have an empty password,
unconstrained delegation on non-DCs, privileged accounts with SPNs, and a MachineAccountQuota above 0.

## 3. Find out who changed a group's membership

**You need:** read access to the directory (any user) and, for the "who" part, read access to the Security log of
the DC where the change was made (*Event Log Readers* on the DCs) with *Audit Security Group Management* or
*Audit Directory Service Changes* enabled.

1. Open **Replication Time Machine**, type the group name (for example `Domain Admins`) and press **Analyze**.
2. Set **Attribute** to `member`. The timeline now shows every member added (`+`) or removed (`-`), when, and on which DC.
   Removed members stay visible until the tombstone lifetime ends.
3. Select the change you care about and press **Who did the selected change?**. ADLens asks that DC's Security log
   for the matching events (4728/4729, 4732/4733, 4756/4757, 5136) in a short window around the change.
4. The **Who did it** tab shows the account that made the change. No events? Widen **Who-window ± minutes** to 10,
   check the auditing policy, or copy the `Get-WinEvent` command and give it to someone with access.

Command line: `start /wait ADLens.exe meta "Domain Admins" --attr member --who`

## 4. Check that a change has reached every DC

1. In **Replication Time Machine**, type the object and tick **Compare all DCs**, then **Analyze**.
2. Open the **Cross-DC comparison** tab:
   - **Converged** (grey) - the same on every DC.
   - **Behind / Missing** - a DC has an older version or no value yet: replication has not delivered the change.
     Fresh changes (under an hour) are normal; older ones point to a replication problem.
   - **Conflict** (HIGH) - the same version with a different originating stamp. This should never stay: check for
     USN rollback or lingering objects (`repadmin /showrepl`, `repadmin /removelingeringobjects`).

Command line: `start /wait ADLens.exe meta j.smith --all-dcs`

## 5. Explore and safely change dSHeuristics

1. Open **Switch Explorer** and press **Read from forest**. All 31 positions are decoded; grey rows are not set
   (default). Risky values are coloured.
2. Select a position to read what it is, what it changes, the impact, when admins use it and the recommendation.
3. To test a value without touching AD, paste a string into **or paste a value** and press **Decode**.
4. To change a switch: select it, choose the **new value**, press **Build plan**. ADLens shows the full new string
   (every other position kept, check characters set) with the **Apply** and **Rollback** commands.
5. Run the Apply command as an Enterprise Admin **in a lab first**. The change is forest-wide and needs no restart.
   Keep the Rollback command until you are sure.

Command line: `ADLens.exe switch get`, `switch explain pos7`, `switch plan pos7 0` (each with `start /wait`).

## 6. Use ADLens on a PAW with a smart card

- **Signed in to the PAW with your admin smart card:** just start ADLens - it uses your Kerberos logon. No password anywhere.
- **Signed in as another account:** in the window press **Account... > Smart card / Windows Hello...**, choose the card
  and type the PIN (command line: `--smartcard`). Nothing is stored.
- **Protected Users / Kerberos-only admins:** type DCs by DNS name, never by IP address (an IP forces NTLM, which these
  accounts cannot use).
- Reading DCs from a PAW is a network logon, so UAC on the PAW does not limit your rights.

## 7. Analyse an air-gapped or customer forest offline

1. On a machine in that forest, save snapshots:
   `ADLens.exe scan --save scan.json`, `ADLens.exe meta "Domain Admins" --all-dcs --save da.json`,
   `ADLens.exe forest info --save forest.json`.
   No ADLens there? Export replication metadata with PowerShell (see [USAGE.md](USAGE.md#offline--air-gapped-analysis)).
2. Copy the JSON files (they contain names - handle them as confidential).
3. Anywhere else: **Load scan...** / **Load snapshot...** in the window, or
   `ADLens.exe scan --load scan.json --html scan.html`, `ADLens.exe meta --load da.json --html da.html`.

## 8. Schedule a weekly Risk Scan

`ADLens.exe scan` returns exit code **4** when at least one HIGH finding exists, so a scheduled task can alert on it.

```powershell
$action  = New-ScheduledTaskAction -Execute 'C:\Tools\ADLens\ADLens.exe' -Argument 'scan --html C:\Reports\adlens-scan.html --save C:\Reports\adlens-scan.json'
$trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Monday -At 7am
Register-ScheduledTask -TaskName 'ADLens weekly Risk Scan' -Action $action -Trigger $trigger -User 'DOMAIN\svc-adlens' -Password '<password>'
```

Use a dedicated low-privilege account (or a gMSA with `-Principal`), keep the report folder access-controlled, and
compare the JSON files week by week.

## 9. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| "LDAP connection failed" | No DC reachable, wrong name, or an IP address with a Kerberos-only account | Type the DC's DNS name; check DNS and that the PC is domain-joined |
| "Access denied to the Security log" while running **on a DC** | UAC gives non-elevated programs a filtered token: Domain/Enterprise Admin rights are off locally | Add the account to *Event Log Readers*, or run ADLens from another computer, or use **Account...** |
| "Access denied to the Security log" on a **remote** DC | The account is not in *Event Log Readers* (or admin) on that DC, or the firewall blocks it | Grant *Event Log Readers*; enable the *Remote Event Log Management* firewall rules on the DCs |
| "Who did it" finds no events | Auditing is off, no SACL for 5136, or the log rolled over | Enable *Audit Directory Service Changes* and *Audit Security Group Management*; widen the window; forward logs to a SIEM |
| A Risk Scan check finds nothing although you expect hits | Your account cannot read that attribute (for example `userPassword`) | Run the scan with an account that has read access |
| Command output appears after the prompt in `cmd` | `ADLens.exe` is a window application | Use `start /wait ADLens.exe ...` |
| A scan seems slow or stops at one check in a big forest | One search is expensive on that DC (huge OU tree, unindexed substring search) or the DC is busy | Since 1.2 every search page has a time limit; the check returns what it has and appears under *checks that did not finish*. Point `--server` at a DC in your own site, try `--threads 2`, or give the DC more time with `--timeout 300` |
| The DC is already loaded and you want to be gentle | Parallel connections add load for the duration of the scan | `--threads 1` runs the old sequential way |
| Screenshots or fonts look different | Different Windows display scaling | Purely cosmetic; ADLens is DPI-aware |

Still stuck? Open an [issue](https://github.com/adinternalshub/ADLens/issues) (remove real names first) or write to
support@adinternalshub.com.

---

&copy; 2026 Jinish Kunjilikkattil &middot; [ADInternals Hub](https://adinternalshub.com/) &middot; MIT License

## 10. Find out who can read sensitive attributes

**You need:** ADLens 1.1 or later and, ideally, a **normal (non-admin) domain account** - that shows what any user, or an attacker with a phished account, can read.

1. Sign in with the normal account (or use **Account...** in the header) and open **Attribute Exposure**.
2. Press **Scan attributes**. ADLens reads the schema (every attribute), the permissions of the domain, every OU and container, and the default permissions of new users, computers and groups. A large domain takes a minute.
3. Read the cards: **Sensitive exposed** should be 0. **Scanned as** tells you whether the account was a normal user or an admin (an admin can read much more, as expected).
4. The list shows sensitive attributes first. For each one:
   - **Readable by** - the broad groups (Everyone, Authenticated Users, Domain Users, Domain Computers, Pre-Windows 2000 Compatible Access, Anonymous) that can read it.
   - **Validation** - stage 2. *Populated (n)* means n objects really hold a value that your account could see; *Not populated* means the permission exists but nothing is stored, so it is a hygiene item (LOW), not an exposure; *Manual validation required* means the count could not finish, so check it yourself. ADLens counts with a presence filter; it never requests the values.
   - A **HIGH** needs both stages: a broad group can read it **and** a value is there.
5. Select an attribute. The lower list shows **where** each permission is set (the OU), its **scope** (this object only, this object and descendants, descendants only, which object class), whether it is inherited, and what it is (for example *read all properties + control access on 'computer' objects* - the typical result of giving *All extended rights* to a big group). The *Check it yourself* box has the `dsacls` command for that OU.
6. Fix it in **Active Directory Users and Computers** (View > Advanced Features > OU > Properties > Security > Advanced): remove the entry for the broad group and grant the right only to the help-desk group that needs it. For LAPS use `Set-AdmPwdReadPasswordPermission` / `Set-LapsADReadPasswordPermission`.
7. Tick **Show every attribute** to see the whole schema, or type in **Find** (for example `Domain Users` or `Personal`).

Command line:

```text
start /wait ADLens.exe exposure                      sensitive and exposed attributes
start /wait ADLens.exe exposure --attr ms-Mcs-AdmPwd every broad group that can read LAPS, and where
start /wait ADLens.exe exposure --all --html C:\Temp\exposure.html
```

**How to read the result**

| You see | It means | Do |
|---|---|---|
| LAPS or BitLocker readable by Domain Users / Authenticated Users | Someone gave *All extended rights* or *Full control* on a computer OU to a broad group | Remove it; grant read only to the help-desk group |
| `userPassword` readable, with a count above 0 | An application wrote passwords into it, and everyone can read them | Clear the values, reset those passwords |
| Custom attribute such as `acmeAppPassword`, not confidential | An application stores something secret-looking where everyone can read it | Ask the owner; set the confidential bit (searchFlags 0x80) |
| Replication metadata readable by Pre-Windows 2000 Compatible Access (INFO) | Normal - by design | Optional hardening: remove Authenticated Users from that group after testing |
| Risk Scan: *Audit Directory Service Changes is not turned on* | Replication metadata can tell you where and when, but nothing can tell you who | Enable it in a GPO linked to the Domain Controllers OU |

**Limits:** permissions set directly on single objects (not on OUs or containers) are not in the table - the *You could read* count includes them. Deny entries are honoured when they are on the same OU as the grant. The audit check reads GPOs from SYSVOL, not the DCs' local policy (`auditpol /get /subcategory:"Directory Service Changes"` on a DC shows the effective setting).

