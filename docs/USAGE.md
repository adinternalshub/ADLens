# ADInternals Lens - usage

`ADLens.exe` is one executable with two faces:

- **Window** - double-click it (do **not** use "Run as administrator"). `ADLens.exe /demo` opens it with sample data.
- **Commands** - `ADLens.exe <command> [options]` writes to the console that started it.

Because `ADLens.exe` is a window application, `cmd` does not wait for it. Use `start /wait`:

```bat
start /wait ADLens.exe meta "Domain Admins" --all-dcs
```

In PowerShell:

```powershell
Start-Process .\ADLens.exe -ArgumentList 'meta','Domain Admins','--all-dcs' -NoNewWindow -Wait
```

## Command reference

```text
ADInternals Lens 1.1.0 - https://adinternalshub.com/
See inside Active Directory, safely. Runs as a normal user (no runas, no elevation). Read-only.

  ADLens.exe                 open the window (ADLens.exe /demo: window with sample data)
  ADLens.exe <command> ...   run a command; from cmd use: start /wait ADLens.exe <command> ...

DECODE  (offline)
  ADLens.exe decode list                           List the decoders
  ADLens.exe decode uac 66048                      userAccountControl bits
  ADLens.exe decode enctypes 0x1C                  msDS-SupportedEncryptionTypes
  ADLens.exe decode searchflags|systemflags|trust <value>
  ADLens.exe decode uac --names NORMAL_ACCOUNT,DONT_EXPIRE_PASSWORD
  ADLens.exe decode time 133781234560000000 [--attr pwdLastSet]
  ADLens.exe decode time 2026-01-01                (date -> FILETIME for filters)

SWITCH EXPLORER  (dSHeuristics, the forest's hidden switches)
  ADLens.exe switch list | explain <name|posN>
  ADLens.exe switch get [--value <str>] [--notset]
  ADLens.exe switch plan pos7 0 [--current <str>]  (builds apply + rollback commands)

FOREST
  ADLens.exe forest info [--save f.json] [--html f.html]
  ADLens.exe forest info --snapshot f.json         (offline)

REPLICATION TIME MACHINE  (who changed what, where, when)
  ADLens.exe meta <user|group|computer$|DN|GUID>   Timeline + insights from one DC
    --attr member        only one attribute      --since 30      last N days
    --ops                group into operations   --limit 60      rows to show
    --all-dcs            compare every DC holding the domain (finds unreplicated changes)
    --who                ask the originating DC's Security log who did it
    --window 5           minutes around the change for --who (default 2)
    --html report.html   shareable report        --save meta.json / --load a.json,b.json

RISK SCAN  (read-only scan of the whole domain, with recommendations)
  ADLens.exe scan [--html f.html] [--save f.json]   exit code 4 = at least one HIGH finding
  ADLens.exe scan --load f.json | --demo            (offline)
    --limit 10    objects shown per finding        --max 5000   objects collected per check
    --no-exposure skip the attribute exposure part (faster)

ATTRIBUTE EXPOSURE  (who can read which attribute - every attribute in the schema)
  ADLens.exe exposure                              sensitive and exposed attributes first
  ADLens.exe exposure --all                        every attribute of the schema
  ADLens.exe exposure --attr ms-Mcs-AdmPwd         one attribute: every broad group that can read it, and where
  ADLens.exe exposure --html exposure.html         also --json, --demo, --load scan.json
    Run it as a NORMAL user to see what any user can read. Sensitive values are counted, never read.

REFERENCE GUIDE
  ADLens.exe reference --out REFERENCE.md          every switch, flag and time value explained

COMMON OPTIONS
  --server <dc>      DC to query (default: auto)
  --user DOM\name    other account; asks for the password (instead of runas)
  --json             machine-readable output     --brief   hide 'How it works'
  --no-color         plain text
```

## Examples

```bat
:: Risk Scan of the whole domain (read-only), with a shareable report
start /wait ADLens.exe scan --html C:\Temp\scan.html --save C:\Temp\scan.json

:: Regenerate the reference guide
start /wait ADLens.exe reference --out docs\REFERENCE.md
```

```bat
:: Who changed Domain Admins membership in the last 30 days, and who did it
start /wait ADLens.exe meta "Domain Admins" --attr member --since 30 --who

:: Has a change to this account reached every DC?
start /wait ADLens.exe meta j.smith --all-dcs

:: Share the full story as a report
start /wait ADLens.exe meta "Domain Admins" --all-dcs --html C:\Temp\da.html

:: Save now, analyse later (or on another machine)
start /wait ADLens.exe meta "Domain Admins" --all-dcs --save C:\Temp\da.json
start /wait ADLens.exe meta --load C:\Temp\da.json --ops

:: Another account, without runas: ADLens asks for the password in its own dialog
start /wait ADLens.exe forest info --user LAB\adm-jinish

:: dSHeuristics: decode, explain, plan a change (printed, never applied)
start /wait ADLens.exe switch get
start /wait ADLens.exe switch explain pos7
start /wait ADLens.exe switch plan pos7 0

:: Decoders (offline)
start /wait ADLens.exe decode uac 4260352
start /wait ADLens.exe decode enctypes 0x1C
start /wait ADLens.exe decode time 0 --attr pwdLastSet
```

## Offline / air-gapped analysis

Export on any machine with the AD PowerShell module:

```powershell
$dn = (Get-ADGroup "Domain Admins").DistinguishedName
Get-ADObject $dn -Server dc01 -Properties msDS-ReplAttributeMetaData | Select -Expand msDS-ReplAttributeMetaData | Out-File attr.xml -Encoding utf8
Get-ADObject $dn -Server dc01 -Properties msDS-ReplValueMetaData    | Select -Expand msDS-ReplValueMetaData    | Out-File values.xml -Encoding utf8
```

Analyse anywhere:

```bat
start /wait ADLens.exe meta "CN=Domain Admins,CN=Users,DC=lab,DC=local" --xml attr.xml --value-xml values.xml --server dc01 --html report.html
```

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

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Bad arguments, object not found, or another error (message on the console) |
| `2` | LDAP connection failed |
| `3` | `switch get`: the dSHeuristics value is invalid (wrong check character) |
| `4` | `scan`: at least one HIGH finding (handy in a scheduled task) |

## Permissions

| Command | Who can run it |
|---|---|
| `decode`, `switch explain`, anything with `--load`, `--xml`, `--snapshot`, `--value`, `--current` | Anyone, offline |
| `forest info`, `switch get`, `meta`, `meta --all-dcs`, `scan` | Any authenticated domain user (a few checks, such as userPassword presence, depend on your read rights) |
| `meta --who` (and the "Who did the selected change?" button) | Read access to the Security log of the originating DC (Event Log Readers) and Remote Event Log Management (RPC). Event 5136 also needs *Audit Directory Service Changes* and a SACL. |
| Applying a `switch plan` | Enterprise Admins. ADLens only prints the command. |
