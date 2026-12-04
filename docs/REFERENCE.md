<p align="center"><img src="icon.png" alt="ADInternals Lens" width="96"></p>

# ADInternals Lens - Reference Guide

**Every switch, flag and time value that ADLens decodes - what it is, what it changes, its impact, when admins change it, and what we recommend.**

Version 1.2.0 &middot; Jinish Kunjilikkattil &middot; [ADInternals Hub](https://adinternalshub.com/) &middot; [github.com/adinternalshub/ADLens](https://github.com/adinternalshub/ADLens)

> This guide is generated from the same knowledge base that ADLens shows in its explain panels and uses for Risk Scan recommendations (`ADLens.exe reference --out docs\REFERENCE.md`), so the tool and the guide always agree.

## How to read this guide

Each entry answers five questions:

| Heading | Answers |
|---|---|
| **What it is** | The setting in plain words |
| **What it changes** | What the DC or the KDC does differently |
| **Impact** | What this means for security and operations |
| **When admins change it** | The real-world reasons people set it |
| **Recommendation** | What we suggest, and how to fix it |

Risk levels used by ADLens: **HIGH** - fix soon; **MEDIUM** - plan a fix; **LOW** - hygiene; **INFO** - good to know; **OK** - normal.

## Contents

- [dSHeuristics](#sec-dsh)
- [userAccountControl](#sec-uac)
- [msDS-SupportedEncryptionTypes](#sec-enc)
- [trustAttributes](#sec-trust)
- [searchFlags](#sec-sf)
- [systemFlags](#sec-sys)
- [AD time values](#sec-time)
- [Replication metadata](#sec-repl)
- [Attribute exposure](#sec-exp)
- [Risk Scan checks](#sec-scan)

<a id="sec-dsh"></a>

## dSHeuristics - the forest's hidden switches

dSHeuristics is a single Unicode string. Each character position is an independent switch for the whole forest: every DC in every domain reads it, and a change replicates through the configuration partition and takes effect without a restart. By default the attribute does not exist and every switch is '0'. The order of the characters is fixed; to set position 7 you must also write positions 1 to 6. Every 10th character is a check character that must equal the position divided by ten ('1' at position 10, '2' at 20, '3' at 30); DCs reject a value with a wrong check character. When you change one switch, keep every other character exactly as it is. The positions are documented in [MS-ADTS] 6.1.1.2.4.1.2.

| | |
|---|---|
| **Attribute** | dSHeuristics on CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,<forest root> |
| **Read it** | `Get-ADObject "CN=Directory Service,CN=Windows NT,CN=Services,$((Get-ADRootDSE).configurationNamingContext)" -Properties dSHeuristics` |
| **Change it** | Enterprise Admins only. Use 'ADLens.exe switch plan' to build the full new string with its rollback, test in a lab, then run Set-ADObject. |

| Pos | Switch | What it controls |
|---|---|---|
| 1 | [fSupFirstLastANR](#dsh-1) | ANR: stop matching 'givenName surname' for searches with a space. |
| 2 | [fSupLastFirstANR](#dsh-2) | ANR: stop matching 'surname givenName' for searches with a space. |
| 3 | [fDoListObject](#dsh-3) | List Object mode: enforce the LIST_OBJECT right so objects can be hidden. |
| 4 | [fDoNickRes](#dsh-4) | MAPI ANR: exact nickname match first ('nickname snap'). |
| 5 | [fLDAPUsePermMod](#dsh-5) | Treat every LDAP modify as 'permissive modify'. |
| 6 | [ulHideDSID](#dsh-6) | Whether internal DSID codes appear in LDAP error strings. |
| 7 | [fLDAPBlockAnonOps](#dsh-7) | Allow anonymous LDAP operations (beyond rootDSE and bind). |
| 8 | [fAllowAnonNSPI](#dsh-8) | Allow anonymous calls to the NSPI (address book) RPC interface. |
| 9 | [fUserPwdSupport](#dsh-9) | Make the userPassword attribute behave as the real account password. |
| 10 | [tenthChar](#dsh-10) | Validation character: must be '1' when the string is 10+ characters long. |
| 11 | [fSpecifyGUIDOnAdd](#dsh-11) | Allow a client to supply objectGUID when creating an object (AD DS only). |
| 12 | [fDontStandardizeSDs](#dsh-12) | Do not put security descriptors into canonical ACE order. |
| 13 | [fAllowPasswordOperationsOverNonSecureConnection](#dsh-13) | AD LDS only: allow password operations without encryption. |
| 14 | [fDontPropagateOnNoChangeUpdate](#dsh-14) | Skip ACL propagation when an identical security descriptor is written. |
| 15 | [fComputeANRStats](#dsh-15) | Optimise ANR searches with cardinality estimates. |
| 16 | [dwAdminSDExMask](#dsh-16) | Exclude operator groups from AdminSDHolder (SDProp) protection. |
| 17 | [fKVNOEmuW2K](#dsh-17) | Emulate Windows 2000 behaviour for msDS-KeyVersionNumber. |
| 18 | [fLDAPBypassUpperBoundsOnLimits](#dsh-18) | Let LDAP query policies exceed the built-in upper limits. |
| 19 | [fDisableAutoIndexingOnSchemaUpdate](#dsh-19) | Delay index builds after searchFlags changes. |
| 20 | [twentiethChar](#dsh-20) | Validation character: must be '2' when the string is 20+ characters long. |
| 21 | [DoNotVerifyUPNAndOrSPNUniqueness](#dsh-21) | Turn off UPN / SPN uniqueness checks (bit field). |
| 22-23 | [MinimumGetChangesRequestVersion](#dsh-22) | Minimum DRS GetNCChanges request version accepted/sent. |
| 24-25 | [MinimumGetChangesReplyVersion](#dsh-24) | Minimum DRS GetNCChanges reply version accepted/sent. |
| 26 | [fLoadV1AddressBooksOnlySetting](#dsh-26) | MAPI address book hierarchy uses V1 attributes only. |
| 27 | [fTreatTokenGroupsAsLDAPTransitiveAttribute](#dsh-27) | tokenGroups* results use MaxValRangeTransitive instead of MaxValRange. |
| 28 | [AttributeAuthorizationOnLDAPAdd](#dsh-28) | Extra authorization checks on LDAP add (CVE-2021-42291 hardening). |
| 29 | [BlockOwnerImplicitRights](#dsh-29) | Limit the implicit rights of an object's owner (CVE-2021-42291 hardening). |
| 30 | [thirtiethChar](#dsh-30) | Validation character: must be '3' when the string is 30+ characters long. |
| 31 | [DisableConfidentialAttributeEncryptionRequirements](#dsh-31) | Windows Server 2025+: allow confidential attributes over unencrypted LDAP (bit field). |

<a id="dsh-1"></a>

### Position 1 - fSupFirstLastANR

**Risk when set:** LOW (for the riskiest value)

- **What it is:** Ambiguous Name Resolution (ANR) normally splits a search like 'John Smith' into givenName=John* AND sn=Smith*. Setting this character to 1 turns off that 'First Last' split.
- **What it changes:** ANR searches (Outlook address book, 'Find Users' dialog, LDAP filters with anr=) no longer try the first-name / last-name combination.
- **Impact:** Fewer and more predictable ANR results. Users who type 'First Last' may get no match.
- **When admins change it:** Organisations where names are always typed 'Last First', or where ANR returns too many ambiguous matches.
- **Recommendation:** Leave the default unless the address book team asks for it.
- **Reference:** MS-ADTS 6.1.1.2.4.1.2

<a id="dsh-2"></a>

### Position 2 - fSupLastFirstANR

**Risk when set:** LOW (for the riskiest value)

- **What it is:** Same as position 1, but turns off the 'Last First' split (sn=John* AND givenName=Smith*).
- **What it changes:** ANR no longer tries the last-name / first-name combination.
- **Impact:** Searches typed 'Last First' may no longer match.
- **When admins change it:** Organisations where names are always typed 'First Last'.
- **Recommendation:** Leave the default.
- **Reference:** MS-ADTS 6.1.1.2.4.1.2

<a id="dsh-3"></a>

### Position 3 - fDoListObject

**Risk when set:** INFO (for the riskiest value)

- **What it is:** List Object mode. When it is 1, DCs evaluate the LIST_OBJECT (LO) right, so an object can be hidden from users who have List Contents on the parent but no LO on the object.
- **What it changes:** Every search does an extra access check per object; delegated ACLs can now hide individual objects.
- **Impact:** Allows real object hiding (for example in multi-tenant or hosting directories) but costs search performance and makes ACL design harder. A wrong ACL can hide objects that applications need.
- **When admins change it:** Hosting and multi-tenant designs that must hide one tenant's objects from another.
- **Recommendation:** Keep it off unless you have a designed and tested object-hiding model.
- **Reference:** MS-ADTS 6.1.1.2.4.1.2

<a id="dsh-4"></a>

### Position 4 - fDoNickRes

**Risk when set:** LOW (for the riskiest value)

- **What it is:** 'Nickname snap' for MAPI clients: if an ANR string exactly matches the MAPI nickname of exactly one object, that object is returned and the rest of ANR is skipped.
- **What it changes:** MAPI (Exchange address book) ANR resolution only; LDAP is not affected.
- **Impact:** Faster, exact address-book resolution by alias.
- **When admins change it:** Exchange environments that want alias-first resolution.
- **Recommendation:** Leave the default.
- **Reference:** MS-ADTS 6.1.1.2.4.1.2

<a id="dsh-5"></a>

### Position 5 - fLDAPUsePermMod

**Risk when set:** LOW (for the riskiest value)

- **What it is:** Makes every LDAP modify behave as if the client sent the 'permissive modify' control.
- **What it changes:** Adding a value that already exists, or deleting a value that does not exist, no longer returns an error.
- **Impact:** Old scripts stop failing on duplicates, but real mistakes are also hidden.
- **When admins change it:** Legacy applications that expect permissive modify and cannot send the control.
- **Recommendation:** Keep it off; modern tools send the control themselves when they need it.
- **Reference:** MS-ADTS 6.1.1.2.4.1.2

<a id="dsh-6"></a>

### Position 6 - ulHideDSID

**Risk when set:** OK

- **What it is:** Controls whether LDAP error messages include DSIDs - internal codes such as 'DSID-0C090D3E' that point to the place in the DC's code where the error happened.
- **What it changes:** 0: always shown. 1: hidden for name errors (where different DSIDs could reveal that a hidden object exists). 2 or higher: never shown.
- **Impact:** Hiding DSIDs leaks less information but makes troubleshooting with Microsoft harder.
- **When admins change it:** Together with List Object mode, so that error codes cannot reveal hidden objects.
- **Recommendation:** Leave 0, or use 1 if you use List Object mode.
- **Reference:** MS-ADTS 6.1.1.2.4.1.2

<a id="dsh-7"></a>

### Position 7 - fLDAPBlockAnonOps

**Risk when set:** HIGH (for the riskiest value)

- **What it is:** Allows anonymous (unauthenticated) LDAP operations beyond reading rootDSE and binding. Only the value '2' allows them; since Windows Server 2003 they are blocked by default.
- **What it changes:** Anonymous clients can search and read whatever the ACLs grant to ANONYMOUS LOGON (and to Everyone, if the 'Pre-Windows 2000 Compatible Access' group contains Anonymous).
- **Impact:** HIGH risk: anyone on the network can enumerate users, groups and computers without an account - the classic first step of an attack.
- **When admins change it:** Very old printers, scanners, UNIX or Java applications that only know anonymous bind.
- **Recommendation:** Keep it blocked. Give legacy systems a service account. If it is '2', find the client (LDAP Interface Events, event 2889/1644) and fix it.
- **Reference:** MS-ADTS 6.1.1.2.4.1.2; KB326690

<a id="dsh-8"></a>

### Position 8 - fAllowAnonNSPI

**Risk when set:** HIGH (for the riskiest value)

- **What it is:** Allows anonymous calls to the NSPI interface - the RPC address book interface used by older Exchange and Outlook clients.
- **What it changes:** Unauthenticated clients can bind to NSPI and browse the address book.
- **Impact:** HIGH risk: anonymous address-book enumeration.
- **When admins change it:** Very old Exchange / MAPI integrations.
- **Recommendation:** Keep it off.
- **Reference:** MS-ADTS 6.1.1.2.4.1.2

<a id="dsh-9"></a>

### Position 9 - fUserPwdSupport

**Risk when set:** MEDIUM (for the riskiest value)

- **What it is:** fUserPwdSupport. In AD DS, userPassword is normally an ordinary attribute. With '1' a write to userPassword sets the real account password, like unicodePwd (an encrypted connection is required).
- **What it changes:** LDAP clients can change passwords through userPassword.
- **Impact:** Useful for non-Windows LDAP applications. The bigger risk is the opposite case: with the default, some applications store passwords in userPassword as ordinary readable text. The Risk Scan reports accounts that have userPassword set.
- **When admins change it:** Integrating LDAP applications that only know the userPassword attribute.
- **Recommendation:** Leave the default and make sure no account stores a password in userPassword.
- **Reference:** MS-ADTS 6.1.1.2.4.1.2

<a id="dsh-10"></a>

### Position 10 - tenthChar

- **What it is:** Check character for the first ten positions. It must be '1' when the string is 10 or more characters long.
- **What it changes:** Nothing by itself; DCs use it to reject a badly built string.
- **Impact:** A wrong value makes the whole write fail (constraint violation).
- **When admins change it:** Never by hand - ADLens sets it automatically in a change plan.
- **Recommendation:** Never edit it directly.
- **Reference:** MS-ADTS 6.1.1.2.4.1.2

<a id="dsh-11"></a>

### Position 11 - fSpecifyGUIDOnAdd

**Risk when set:** MEDIUM (for the riskiest value)

- **What it is:** Allows a client to supply its own objectGUID when it creates an object (AD DS only).
- **What it changes:** Add operations may include objectGUID instead of letting the DC generate it.
- **Impact:** Needed by some migration and restore tools; a careless tool can create GUID collisions.
- **When admins change it:** During migrations or restores that must keep the original GUIDs.
- **Recommendation:** Enable only for the migration window, then set it back to 0.
- **Reference:** MS-ADTS 6.1.1.2.4.1.2

<a id="dsh-12"></a>

### Position 12 - fDontStandardizeSDs

**Risk when set:** LOW (for the riskiest value)

- **What it is:** Turns off security descriptor standardisation. Normally the DC stores ACEs in canonical order (explicit deny, explicit allow, inherited ...).
- **What it changes:** Security descriptors are stored exactly as the client wrote them.
- **Impact:** Non-canonical ACLs can grant or deny access in unexpected ways, and the ACL editor warns about them.
- **When admins change it:** Very rare applications that depend on a specific ACE order.
- **Recommendation:** Keep it off.
- **Reference:** MS-ADTS 6.1.1.2.4.1.2

<a id="dsh-13"></a>

### Position 13 - fAllowPasswordOperationsOverNonSecureConnection

**Risk when set:** HIGH (for the riskiest value)

- **What it is:** AD LDS only: allows password set and change over an unencrypted connection.
- **What it changes:** AD LDS accepts password operations on plain LDAP (port 389 without signing and sealing).
- **Impact:** HIGH risk in AD LDS: passwords travel in clear text. No effect in AD DS.
- **When admins change it:** Lab AD LDS instances without certificates.
- **Recommendation:** Keep it off; use LDAPS or an encrypted bind.
- **Reference:** MS-ADTS 6.1.1.2.4.1.2

<a id="dsh-14"></a>

### Position 14 - fDontPropagateOnNoChangeUpdate

**Risk when set:** LOW (for the riskiest value)

- **What it is:** When an identical security descriptor is written again, skip the work item that re-propagates inherited ACEs to all child objects.
- **What it changes:** No-change writes to nTSecurityDescriptor no longer trigger the SD propagator.
- **Impact:** Less DC load when scripts rewrite the same ACL on large OUs.
- **When admins change it:** Environments where scripts or tools repeatedly rewrite identical ACLs and cause propagation storms.
- **Recommendation:** Usually safe; leave the default unless you see SD propagator load.
- **Reference:** MS-ADTS 6.1.1.2.4.1.2

<a id="dsh-15"></a>

### Position 15 - fComputeANRStats

**Risk when set:** OK

- **What it is:** Makes ANR searches use cardinality estimates, like all other searches, to choose the best index.
- **What it changes:** Only the query optimiser's plan for ANR searches.
- **Impact:** Can speed up slow ANR searches in large directories.
- **When admins change it:** Large directories with slow address-book searches, on Microsoft's advice.
- **Recommendation:** Leave the default.
- **Reference:** MS-ADTS 6.1.1.2.4.1.2

<a id="dsh-16"></a>

### Position 16 - dwAdminSDExMask

**Risk when set:** MEDIUM (for the riskiest value)

- **What it is:** dwAdminSDExMask: a hex digit that removes groups from AdminSDHolder protection. 1 = Account Operators, 2 = Server Operators, 4 = Print Operators, 8 = Backup Operators (add the numbers: 5 = Account + Print).
- **What it changes:** SDProp (every 60 minutes) stops stamping the AdminSDHolder ACL on members of the excluded groups, and stops turning off their inheritance.
- **Impact:** MEDIUM risk: members of these powerful groups lose their protection - delegated rights on their OU now apply to them, so a helpdesk with rights on the OU can take them over.
- **When admins change it:** Organisations that delegate management of these groups' members and fight with AdminSDHolder resetting the ACLs.
- **Recommendation:** Keep 0. Better: empty these operator groups (Microsoft recommends they stay empty) and delegate with custom groups.
- **Reference:** MS-ADTS 3.1.1.6.1

<a id="dsh-17"></a>

### Position 17 - fKVNOEmuW2K

**Risk when set:** LOW (for the riskiest value)

- **What it is:** Changes how the constructed attribute msDS-KeyVersionNumber (the Kerberos key version number, 'kvno') is calculated, to emulate Windows 2000 DCs.
- **What it changes:** The kvno value that clients read through LDAP.
- **Impact:** Only matters for old Kerberos interoperability, such as keytab-based services that expect Windows 2000 behaviour.
- **When admins change it:** Legacy UNIX / MIT Kerberos integrations, on vendor advice.
- **Recommendation:** Leave the default.
- **Reference:** MS-ADTS 6.1.1.2.4.1.2

<a id="dsh-18"></a>

### Position 18 - fLDAPBypassUpperBoundsOnLimits

**Risk when set:** MEDIUM (for the riskiest value)

- **What it is:** Windows Server 2008 and later DCs cap the LDAP query policy values (MaxPageSize, MaxValRange ...) at built-in upper limits. This switch removes the caps.
- **What it changes:** Policy values above the built-in limits are used instead of being ignored.
- **Impact:** MEDIUM risk: very large limits let a single client query use a lot of DC memory and CPU (denial of service).
- **When admins change it:** Rare applications that need result pages larger than the caps.
- **Recommendation:** Keep it off; fix the application to use paging.
- **Reference:** MS-ADTS 6.1.1.2.4.1.2

<a id="dsh-19"></a>

### Position 19 - fDisableAutoIndexingOnSchemaUpdate

**Risk when set:** OK

- **What it is:** Delays index creation after a change to searchFlags until an administrator triggers schemaUpdateNow, the DC restarts, or a delay passes.
- **What it changes:** When new indexes are built.
- **Impact:** Lets you build large indexes in a maintenance window instead of right after the schema change.
- **When admins change it:** Very large directories before schema changes that add indexes.
- **Recommendation:** Use only temporarily around planned schema work.
- **Reference:** MS-ADTS 6.1.1.2.4.1.2

<a id="dsh-20"></a>

### Position 20 - twentiethChar

- **What it is:** Check character for positions 11-20. It must be '2' when the string is 20 or more characters long.
- **What it changes:** Nothing by itself.
- **Impact:** A wrong value makes the write fail.
- **When admins change it:** Never by hand.
- **Recommendation:** Never edit it directly.
- **Reference:** MS-ADTS 6.1.1.2.4.1.2

<a id="dsh-21"></a>

### Position 21 - DoNotVerifyUPNAndOrSPNUniqueness

**Risk when set:** HIGH (for the riskiest value)

- **What it is:** Bit field that turns off the uniqueness checks added in Windows Server 2012 R2 (KB3070083) and 2016: 1 = UPN, 2 = SPN, 4 = SPN alias.
- **What it changes:** DCs accept duplicate userPrincipalName and/or servicePrincipalName values again.
- **Impact:** Duplicate SPNs break Kerberos (the KDC cannot pick the right account) and can let one account capture another service's tickets; duplicate UPNs break sign-in and cloud sync. SPN bits are HIGH risk.
- **When admins change it:** Temporarily, when an old application or migration writes duplicates and cannot be changed yet.
- **Recommendation:** Keep 0. Find existing duplicates with 'setspn -X -F' and remove them.
- **Reference:** MS-ADTS 3.1.1.5.1.3

<a id="dsh-22"></a>

### Position 22-23 - MinimumGetChangesRequestVersion

**Risk when set:** MEDIUM (for the riskiest value)

- **What it is:** Minimum version of the DRS GetNCChanges request message (two hex digits) that a DC will send or accept during replication.
- **What it changes:** DCs refuse replication requests in older message versions.
- **Impact:** Hardening option; a too-high value stops replication with DCs that use older message versions.
- **When admins change it:** Only on Microsoft guidance for a specific security fix.
- **Recommendation:** Leave 00.
- **Reference:** MS-DRSR 4.1.10.5.1

<a id="dsh-24"></a>

### Position 24-25 - MinimumGetChangesReplyVersion

**Risk when set:** MEDIUM (for the riskiest value)

- **What it is:** Minimum version of the DRS GetNCChanges reply message (two hex digits) that a DC will send or accept.
- **What it changes:** DCs refuse replication replies in older message versions.
- **Impact:** A too-high value stops replication with older DCs.
- **When admins change it:** Only on Microsoft guidance.
- **Recommendation:** Leave 00.
- **Reference:** MS-DRSR 4.1.10.5.20

<a id="dsh-26"></a>

### Position 26 - fLoadV1AddressBooksOnlySetting

**Risk when set:** OK

- **What it is:** Builds the MAPI address-book hierarchy from the V1 attributes only (ignores addressBookRoots2 and templateRoots2).
- **What it changes:** Which address lists Exchange / Outlook clients see.
- **Impact:** Only affects Exchange address book views.
- **When admins change it:** Exchange troubleshooting, on Microsoft advice.
- **Recommendation:** Leave the default.
- **Reference:** MS-ADTS 6.1.1.2.4.1.2

<a id="dsh-27"></a>

### Position 27 - fTreatTokenGroupsAsLDAPTransitiveAttribute

**Risk when set:** OK

- **What it is:** The constructed attributes tokenGroups and msds-tokenGroupNames* normally return at most MaxValRange values (1500 by default). With this switch they use the MaxValRangeTransitive policy instead.
- **What it changes:** How many group values an LDAP client can read in one go for a user's token groups.
- **Impact:** Applications that compute group membership see all groups of users who are in very many groups.
- **When admins change it:** Users whose transitive group count is above the limit and an application that reads tokenGroups gets incomplete results.
- **Recommendation:** Enable only if an application is affected.
- **Reference:** MS-ADTS 6.1.1.2.4.1.2

<a id="dsh-28"></a>

### Position 28 - AttributeAuthorizationOnLDAPAdd

**Risk when set:** MEDIUM (for the riskiest value)

- **What it is:** AttributeAuthorizationOnLDAPAdd - part of the November 2021 hardening for CVE-2021-42291 (KB5008383). Controls extra authorization checks when a non-admin user creates an object (for example a computer) with LDAP add and sets sensitive attributes.
- **What it changes:** The values select disabled, audit or enforced behaviour of the extra checks (see KB5008383 for the exact meaning of each value).
- **Impact:** Turning the checks off re-opens a path that let low-privileged users create computer accounts with dangerous attributes.
- **When admins change it:** Only temporarily, when an application breaks after the enforcement update and is being fixed.
- **Recommendation:** Keep the default (enforced). Do not weaken it permanently.
- **Reference:** MS-ADTS 3.1.1.5.2.1.1; KB5008383

<a id="dsh-29"></a>

### Position 29 - BlockOwnerImplicitRights

**Risk when set:** MEDIUM (for the riskiest value)

- **What it is:** BlockOwnerImplicitRights - the second part of the CVE-2021-42291 hardening. Limits the implicit rights (such as WRITE_DAC) that the owner of an object gets automatically.
- **What it changes:** Whether the creator/owner of an object (for example a user who joined a computer) keeps implicit rights to change its ACL.
- **Impact:** Weakening it lets object owners grant themselves more rights again.
- **When admins change it:** Only temporarily for broken applications, on Microsoft guidance.
- **Recommendation:** Keep the default.
- **Reference:** MS-ADTS 3.1.1.5.3.1; KB5008383

<a id="dsh-30"></a>

### Position 30 - thirtiethChar

- **What it is:** Check character for positions 21-30. It must be '3' when the string is 30 or more characters long.
- **What it changes:** Nothing by itself.
- **Impact:** A wrong value makes the write fail.
- **When admins change it:** Never by hand.
- **Recommendation:** Never edit it directly.
- **Reference:** MS-ADTS 6.1.1.2.4.1.2

<a id="dsh-31"></a>

### Position 31 - DisableConfidentialAttributeEncryptionRequirements

**Risk when set:** HIGH (for the riskiest value)

- **What it is:** Windows Server 2025: DCs only allow LDAP search, modify and add of confidential attributes (searchFlags fCONFIDENTIAL, for example legacy LAPS ms-Mcs-AdmPwd or BitLocker recovery data) over an encrypted connection. This bit field turns the requirement off: 1 = search, 2 = modify, 4 = add.
- **What it changes:** Unencrypted LDAP clients can read or write confidential attributes again; DCs log events 3076-3078 at start-up.
- **Impact:** HIGH risk: secrets such as local administrator passwords can travel over the network without encryption.
- **When admins change it:** Temporarily, for old LDAP clients that cannot encrypt (for example ldifde without /h) until they are fixed.
- **Recommendation:** Keep 0. Fix the client (use LDAP signing and sealing or LDAPS).
- **Reference:** MS-ADTS 6.1.1.2.4.1.2; Windows Server 2025 confidential attributes

<a id="sec-uac"></a>

## userAccountControl - account behaviour flags

A 32-bit number in which each bit switches one account behaviour on or off. ADUC shows some of the bits as check boxes ('Password never expires', 'Account is disabled', 'Trust this computer for delegation' ...); the directory stores only the sum of the bits. Every account has exactly one account-type bit (NORMAL_ACCOUNT, WORKSTATION_TRUST_ACCOUNT, SERVER_TRUST_ACCOUNT or INTERDOMAIN_TRUST_ACCOUNT). Some bits are not really stored here: lockout and 'password expired' are computed (read msDS-User-Account-Control-Computed), and 'user cannot change password' is an ACL. To find every account with one bit, use the bitwise matching rule: (userAccountControl:1.2.840.113556.1.4.803:=<bit value>).

| | |
|---|---|
| **Attribute** | userAccountControl on users, computers and trust accounts |
| **Read it** | `Get-ADUser <name> -Properties userAccountControl,'msDS-User-Account-Control-Computed'` |
| **Change it** | Set-ADAccountControl (one parameter per bit), Set-ADUser, or ADUC. Writing the number directly is possible but easy to get wrong. |

| Hex | Decimal | Flag | Risk | Meaning |
|---|---|---|---|---|
| `0x1` | 1 | [SCRIPT](#uac-script) | OK | A logon script runs (legacy flag). |
| `0x2` | 2 | [ACCOUNTDISABLE](#uac-accountdisable) | INFO | The account is disabled. |
| `0x8` | 8 | [HOMEDIR_REQUIRED](#uac-homedir_required) | OK | A home folder is required. |
| `0x10` | 16 | [LOCKOUT](#uac-lockout) | INFO | Legacy lockout bit. |
| `0x20` | 32 | [PASSWD_NOTREQD](#uac-passwd_notreqd) | HIGH | The account may have an empty password; policy is not enforced when it is set. |
| `0x40` | 64 | [PASSWD_CANT_CHANGE](#uac-passwd_cant_change) | INFO | User cannot change password. |
| `0x80` | 128 | [ENCRYPTED_TEXT_PWD_ALLOWED](#uac-encrypted_text_pwd_allowed) | HIGH | Password is stored with reversible encryption. |
| `0x100` | 256 | [TEMP_DUPLICATE_ACCOUNT](#uac-temp_duplicate_account) | OK | Local account for a user from another domain (legacy). |
| `0x200` | 512 | [NORMAL_ACCOUNT](#uac-normal_account) | OK | A normal user account. |
| `0x800` | 2048 | [INTERDOMAIN_TRUST_ACCOUNT](#uac-interdomain_trust_account) | OK | Trust account for a domain that trusts this domain. |
| `0x1000` | 4096 | [WORKSTATION_TRUST_ACCOUNT](#uac-workstation_trust_account) | OK | Computer account of a member workstation or server. |
| `0x2000` | 8192 | [SERVER_TRUST_ACCOUNT](#uac-server_trust_account) | OK | Computer account of a writable domain controller. |
| `0x10000` | 65536 | [DONT_EXPIRE_PASSWORD](#uac-dont_expire_password) | MEDIUM | The password never expires. |
| `0x20000` | 131072 | [MNS_LOGON_ACCOUNT](#uac-mns_logon_account) | OK | Majority Node Set (cluster) logon account. |
| `0x40000` | 262144 | [SMARTCARD_REQUIRED](#uac-smartcard_required) | INFO | Interactive logon needs a smart card. |
| `0x80000` | 524288 | [TRUSTED_FOR_DELEGATION](#uac-trusted_for_delegation) | HIGH | Unconstrained Kerberos delegation. |
| `0x100000` | 1048576 | [NOT_DELEGATED](#uac-not_delegated) | OK | Account is sensitive and cannot be delegated (good for admins). |
| `0x200000` | 2097152 | [USE_DES_KEY_ONLY](#uac-use_des_key_only) | HIGH | Kerberos may use only DES keys. |
| `0x400000` | 4194304 | [DONT_REQ_PREAUTH](#uac-dont_req_preauth) | HIGH | Kerberos pre-authentication is not required. |
| `0x800000` | 8388608 | [PASSWORD_EXPIRED](#uac-password_expired) | INFO | The password has expired. |
| `0x1000000` | 16777216 | [TRUSTED_TO_AUTH_FOR_DELEGATION](#uac-trusted_to_auth_for_delegation) | MEDIUM | Constrained delegation with protocol transition (any authentication). |
| `0x4000000` | 67108864 | [PARTIAL_SECRETS_ACCOUNT](#uac-partial_secrets_account) | OK | Computer account of a read-only DC (RODC). |

<a id="uac-script"></a>

### SCRIPT (0x1 = 1)

**Risk when set:** OK

- **What it is:** Legacy flag meaning 'a logon script runs'.
- **What it changes:** Nothing today - the logon script comes from the scriptPath attribute or Group Policy.
- **Impact:** None.
- **When admins change it:** Never; some old tools set it.
- **Recommendation:** Ignore it; check scriptPath instead.
- **Find every object with it:** `(userAccountControl:1.2.840.113556.1.4.803:=1)`

<a id="uac-accountdisable"></a>

### ACCOUNTDISABLE (0x2 = 2)

**Risk when set:** INFO

- **What it is:** The account is disabled.
- **What it changes:** Nobody can log on with the account; existing Kerberos tickets keep working until they expire (up to 10 hours by default).
- **Impact:** Disabled accounts still hold group memberships, SPNs and delegation rights, and can be re-enabled by anyone with the right permission.
- **When admins change it:** Leavers, unused service accounts, accounts kept for audit.
- **Recommendation:** Disable, then remove privileged memberships and delete after the retention period.
- **Find every object with it:** `(userAccountControl:1.2.840.113556.1.4.803:=2)`

<a id="uac-homedir_required"></a>

### HOMEDIR_REQUIRED (0x8 = 8)

**Risk when set:** OK

- **What it is:** Legacy flag meaning 'a home directory is required'.
- **What it changes:** Nothing enforced today.
- **Impact:** None.
- **When admins change it:** Never.
- **Recommendation:** Ignore it.
- **Find every object with it:** `(userAccountControl:1.2.840.113556.1.4.803:=8)`

<a id="uac-lockout"></a>

### LOCKOUT (0x10 = 16)

**Risk when set:** INFO

- **What it is:** Legacy lockout bit. Since Windows 2000 the real lockout state is computed from lockoutTime and the lockout policy.
- **What it changes:** Writing it has no effect; reading it from userAccountControl is unreliable.
- **Impact:** None, but tools that read this bit report wrong lockout states.
- **When admins change it:** Never.
- **Recommendation:** Read msDS-User-Account-Control-Computed or lockoutTime instead.
- **Find every object with it:** `(userAccountControl:1.2.840.113556.1.4.803:=16)`

<a id="uac-passwd_notreqd"></a>

### PASSWD_NOTREQD (0x20 = 32)

**Risk when set:** HIGH

- **What it is:** Password not required: the password policy is not checked when the password is set, so the account may have an empty password.
- **What it changes:** An administrator (or a tool) can set a blank password even if the policy needs 14 characters.
- **Impact:** HIGH risk: accounts with this flag may have an empty password and can be logged on to without one. Often left behind by provisioning tools and migrations.
- **When admins change it:** Some provisioning tools create accounts with it and forget to clear it; old migrations.
- **Recommendation:** Clear the flag (Set-ADAccountControl <name> -PasswordNotRequired $false) and make sure a strong password is set.
- **Find every object with it:** `(userAccountControl:1.2.840.113556.1.4.803:=32)`

<a id="uac-passwd_cant_change"></a>

### PASSWD_CANT_CHANGE (0x40 = 64)

**Risk when set:** INFO

- **What it is:** 'User cannot change password'. Not stored in userAccountControl: it is a Deny ACE for the 'Change Password' right for SELF and Everyone on the account.
- **What it changes:** The user cannot change their own password; admins can still reset it.
- **Impact:** Service accounts with this setting often also never change their password.
- **When admins change it:** Shared or service accounts whose password is managed by an admin.
- **Recommendation:** Prefer gMSA for services; set it through ADUC or Set-ADUser -CannotChangePassword.
- **Find every object with it:** `(userAccountControl:1.2.840.113556.1.4.803:=64)`

<a id="uac-encrypted_text_pwd_allowed"></a>

### ENCRYPTED_TEXT_PWD_ALLOWED (0x80 = 128)

**Risk when set:** HIGH

- **What it is:** Store password using reversible encryption.
- **What it changes:** At the next password change the DC also stores the password in a form that can be decrypted.
- **Impact:** HIGH risk: anyone who can replicate secrets (DCSync) or read a DC backup gets the clear-text password.
- **When admins change it:** Very old protocols that need the clear password on the DC (CHAP for RAS/IAS, Digest authentication in IIS).
- **Recommendation:** Clear the flag (Set-ADAccountControl <name> -AllowReversiblePasswordEncryption $false) and reset the password, because the stored copy stays until the next change.
- **Find every object with it:** `(userAccountControl:1.2.840.113556.1.4.803:=128)`

<a id="uac-temp_duplicate_account"></a>

### TEMP_DUPLICATE_ACCOUNT (0x100 = 256)

**Risk when set:** OK

- **What it is:** Windows NT 4 era 'local user account' for a user from another domain.
- **What it changes:** Nothing in modern domains.
- **Impact:** None.
- **When admins change it:** Never.
- **Recommendation:** Ignore it.
- **Find every object with it:** `(userAccountControl:1.2.840.113556.1.4.803:=256)`

<a id="uac-normal_account"></a>

### NORMAL_ACCOUNT (0x200 = 512)

**Risk when set:** OK

- **What it is:** Account type: a normal user account (512).
- **What it changes:** Marks the object as a user account that can log on interactively and over the network.
- **Impact:** Base value of almost every user (512 = enabled user, 514 = disabled user).
- **When admins change it:** Set automatically at creation.
- **Recommendation:** Do not change.
- **Find every object with it:** `(userAccountControl:1.2.840.113556.1.4.803:=512)`

<a id="uac-interdomain_trust_account"></a>

### INTERDOMAIN_TRUST_ACCOUNT (0x800 = 2048)

**Risk when set:** OK

- **What it is:** Account type: a trust account. For each trust, the trusted domain holds a user object called <TRUSTING-DOMAIN>$ with this flag.
- **What it changes:** Used by the DCs to authenticate the trust.
- **Impact:** Its password is the trust password; it is changed automatically.
- **When admins change it:** Created and changed by the trust itself.
- **Recommendation:** Do not touch it; manage the trust with netdom or the Domains and Trusts console.
- **Find every object with it:** `(userAccountControl:1.2.840.113556.1.4.803:=2048)`

<a id="uac-workstation_trust_account"></a>

### WORKSTATION_TRUST_ACCOUNT (0x1000 = 4096)

**Risk when set:** OK

- **What it is:** Account type: a computer account of a member workstation or server (4096).
- **What it changes:** The computer authenticates to the domain with this account.
- **Impact:** Normal value for joined computers (4096). Combined with other bits (delegation) it becomes interesting for attackers.
- **When admins change it:** Set at domain join.
- **Recommendation:** Do not change.
- **Find every object with it:** `(userAccountControl:1.2.840.113556.1.4.803:=4096)`

<a id="uac-server_trust_account"></a>

### SERVER_TRUST_ACCOUNT (0x2000 = 8192)

**Risk when set:** OK

- **What it is:** Account type: the computer account of a writable domain controller (8192).
- **What it changes:** Marks a DC; DCs replicate secrets and are trusted for delegation.
- **Impact:** Only real DCs should have it. Setting it on a normal computer is an attack technique (it makes the computer look like a DC).
- **When admins change it:** Set by DC promotion.
- **Recommendation:** Alert if a computer outside the Domain Controllers OU has this bit.
- **Find every object with it:** `(userAccountControl:1.2.840.113556.1.4.803:=8192)`

<a id="uac-dont_expire_password"></a>

### DONT_EXPIRE_PASSWORD (0x10000 = 65536)

**Risk when set:** MEDIUM

- **What it is:** Password never expires.
- **What it changes:** The maximum password age policy does not apply to the account.
- **Impact:** MEDIUM risk: old passwords stay valid for years, especially on service and admin accounts; a cracked or leaked password never becomes useless.
- **When admins change it:** Service accounts whose password change would break applications; break-glass accounts; organisations following NIST guidance with other controls.
- **Recommendation:** Use gMSA for services. For people, either keep expiry or use strong passwords with MFA and leaked-password checks. Review privileged accounts with this flag first.
- **Find every object with it:** `(userAccountControl:1.2.840.113556.1.4.803:=65536)`

<a id="uac-mns_logon_account"></a>

### MNS_LOGON_ACCOUNT (0x20000 = 131072)

**Risk when set:** OK

- **What it is:** Majority Node Set logon account (old Windows cluster feature).
- **What it changes:** Nothing in modern clusters.
- **Impact:** None.
- **When admins change it:** Never.
- **Recommendation:** Ignore it.
- **Find every object with it:** `(userAccountControl:1.2.840.113556.1.4.803:=131072)`

<a id="uac-smartcard_required"></a>

### SMARTCARD_REQUIRED (0x40000 = 262144)

**Risk when set:** INFO

- **What it is:** Smart card is required for interactive logon.
- **What it changes:** Interactive logon needs a smart card or Windows Hello for Business; when the flag is set, AD gives the account a random password.
- **Impact:** Stronger logon, but the hidden NT hash still exists and works for NTLM; at domain level 2016+ it can be rolled automatically (msDS-ExpirePasswordsOnSmartCardOnlyAccounts).
- **When admins change it:** Admin accounts and high-value users with smart cards.
- **Recommendation:** Good practice for admins; enable automatic hash rolling at domain level 2016+.
- **Find every object with it:** `(userAccountControl:1.2.840.113556.1.4.803:=262144)`

<a id="uac-trusted_for_delegation"></a>

### TRUSTED_FOR_DELEGATION (0x80000 = 524288)

**Risk when set:** HIGH

- **What it is:** Unconstrained Kerberos delegation ('Trust this computer for delegation to any service').
- **What it changes:** Every user who authenticates to a service on this account sends a copy of their TGT, which stays in the server's memory.
- **Impact:** HIGH risk on anything except DCs: whoever controls the server can reuse the TGT of every visitor - including Domain Admins - and can force DCs to connect (printer bug / coercion) to steal a DC's TGT.
- **When admins change it:** Old applications that needed delegation before constrained delegation existed. DCs have it by design.
- **Recommendation:** Move to constrained or resource-based delegation (Set-ADAccountControl <name> -TrustedForDelegation $false). Mark admins 'Account is sensitive and cannot be delegated' and add them to Protected Users.
- **Find every object with it:** `(userAccountControl:1.2.840.113556.1.4.803:=524288)`

<a id="uac-not_delegated"></a>

### NOT_DELEGATED (0x100000 = 1048576)

**Risk when set:** OK

- **What it is:** 'Account is sensitive and cannot be delegated'.
- **What it changes:** The KDC never issues forwardable tickets for this account, so no service can impersonate it with delegation.
- **Impact:** Protects admins against delegation abuse. Can break applications that really need to delegate this user.
- **When admins change it:** Admin and other high-value accounts.
- **Recommendation:** Set it on every privileged account (Set-ADAccountControl <name> -AccountNotDelegated $true), or add them to Protected Users.
- **Find every object with it:** `(userAccountControl:1.2.840.113556.1.4.803:=1048576)`

<a id="uac-use_des_key_only"></a>

### USE_DES_KEY_ONLY (0x200000 = 2097152)

**Risk when set:** HIGH

- **What it is:** Kerberos may use only DES keys for this account.
- **What it changes:** The KDC uses DES for tickets of this account.
- **Impact:** HIGH risk: DES is broken and disabled by default since Windows 7 / Server 2008 R2 - the account either fails Kerberos or forces weak crypto.
- **When admins change it:** Very old UNIX / MIT Kerberos interop from the early 2000s.
- **Recommendation:** Clear it (Set-ADAccountControl <name> -UseDESKeyOnly $false), reset the password and use AES.
- **Find every object with it:** `(userAccountControl:1.2.840.113556.1.4.803:=2097152)`

<a id="uac-dont_req_preauth"></a>

### DONT_REQ_PREAUTH (0x400000 = 4194304)

**Risk when set:** HIGH

- **What it is:** Kerberos pre-authentication is not required.
- **What it changes:** The KDC answers an AS-REQ for this account without proof that the client knows the password.
- **Impact:** HIGH risk: anyone can request a ticket for the account and crack its password offline ('AS-REP roasting') - no logon, no lockout.
- **When admins change it:** Very old Kerberos clients (some UNIX / Java) that cannot do pre-authentication.
- **Recommendation:** Clear it (Set-ADAccountControl <name> -DoesNotRequirePreAuth $false). If a client really needs it, give the account a long random password.
- **Find every object with it:** `(userAccountControl:1.2.840.113556.1.4.803:=4194304)`

<a id="uac-password_expired"></a>

### PASSWORD_EXPIRED (0x800000 = 8388608)

**Risk when set:** INFO

- **What it is:** The password has expired. A computed bit.
- **What it changes:** The user must change the password at the next logon.
- **Impact:** None by itself.
- **When admins change it:** Set by the system.
- **Recommendation:** Read it from msDS-User-Account-Control-Computed; to force a change set pwdLastSet to 0.
- **Find every object with it:** `(userAccountControl:1.2.840.113556.1.4.803:=8388608)`

<a id="uac-trusted_to_auth_for_delegation"></a>

### TRUSTED_TO_AUTH_FOR_DELEGATION (0x1000000 = 16777216)

**Risk when set:** MEDIUM

- **What it is:** Constrained delegation with protocol transition ('Use any authentication protocol').
- **What it changes:** The account can get a service ticket to itself for ANY user (S4U2Self) without that user's password, and pass it on to the services listed in msDS-AllowedToDelegateTo.
- **Impact:** MEDIUM risk: whoever controls the account can impersonate any user (including admins) to the target services. A target like a DC's CIFS or LDAP service means domain compromise.
- **When admins change it:** Web front-ends that authenticate users with forms or certificates and must reach a back-end with Kerberos.
- **Recommendation:** Keep the target list minimal; never target DC services; protect admins with NOT_DELEGATED / Protected Users. Use Set-ADAccountControl -TrustedToAuthForDelegation $false if not needed.
- **Find every object with it:** `(userAccountControl:1.2.840.113556.1.4.803:=16777216)`

<a id="uac-partial_secrets_account"></a>

### PARTIAL_SECRETS_ACCOUNT (0x4000000 = 67108864)

**Risk when set:** OK

- **What it is:** Account type flag of a read-only domain controller (RODC) computer account.
- **What it changes:** Marks an RODC; its secrets are limited by the Password Replication Policy.
- **Impact:** Only real RODCs should have it.
- **When admins change it:** Set by RODC promotion.
- **Recommendation:** Do not change.
- **Find every object with it:** `(userAccountControl:1.2.840.113556.1.4.803:=67108864)`

<a id="sec-enc"></a>

## msDS-SupportedEncryptionTypes - Kerberos encryption types

Tells the KDC which Kerberos encryption types an account can accept for its service tickets and session keys. Computers write their own value (from the 'Network security: Configure encryption types allowed for Kerberos' policy). For user service accounts the value is usually empty (0) and the KDC then uses its default (the DefaultDomainSupportedEncTypes registry value on the DC). Windows Server 2025 KDCs no longer issue RC4 TGTs, and Microsoft is phasing RC4 out - accounts that only support RC4 or DES will break.

| | |
|---|---|
| **Attribute** | msDS-SupportedEncryptionTypes on users, computers, gMSAs and trusts |
| **Read it** | `Get-ADObject <dn> -Properties 'msDS-SupportedEncryptionTypes'` |
| **Change it** | Set-ADUser / Set-ADComputer <name> -KerberosEncryptionType AES128,AES256, or Set-ADObject -Replace @{'msDS-SupportedEncryptionTypes'=24}. A password reset is needed so the AES keys exist. |

| Hex | Decimal | Flag | Risk | Meaning |
|---|---|---|---|---|
| `0x1` | 1 | [DES_CBC_CRC](#enc-des_cbc_crc) | HIGH | DES with CRC checksum. |
| `0x2` | 2 | [DES_CBC_MD5](#enc-des_cbc_md5) | HIGH | DES with MD5 checksum. |
| `0x4` | 4 | [RC4_HMAC](#enc-rc4_hmac) | MEDIUM | RC4 (key = NT hash). |
| `0x8` | 8 | [AES128_CTS_HMAC_SHA1_96](#enc-aes128_cts_hmac_sha1_96) | OK | AES 128-bit. |
| `0x10` | 16 | [AES256_CTS_HMAC_SHA1_96](#enc-aes256_cts_hmac_sha1_96) | OK | AES 256-bit. |
| `0x20` | 32 | [AES256_CTS_HMAC_SHA1_96_SK](#enc-aes256_cts_hmac_sha1_96_sk) | OK | Use an AES-256 session key even when the ticket uses RC4. |
| `0x10000` | 65536 | [FAST_SUPPORTED](#enc-fast_supported) | OK | Supports Kerberos armoring (FAST). |
| `0x20000` | 131072 | [COMPOUND_IDENTITY_SUPPORTED](#enc-compound_identity_supported) | OK | Supports compound identity (device claims). |
| `0x40000` | 262144 | [CLAIMS_SUPPORTED](#enc-claims_supported) | OK | Supports claims (Dynamic Access Control). |
| `0x80000` | 524288 | [RESOURCE_SID_COMPRESSION_DISABLED](#enc-resource_sid_compression_disabled) | OK | Resource SID compression is disabled. |

<a id="enc-des_cbc_crc"></a>

### DES_CBC_CRC (0x1 = 1)

**Risk when set:** HIGH

- **What it is:** DES encryption with a CRC checksum.
- **What it changes:** Allows DES tickets for the account.
- **Impact:** HIGH risk: DES can be broken; disabled by default since Windows 7 / 2008 R2.
- **When admins change it:** Legacy interop only.
- **Recommendation:** Remove it.
- **Find every object with it:** `(msDS-SupportedEncryptionTypes:1.2.840.113556.1.4.803:=1)`

<a id="enc-des_cbc_md5"></a>

### DES_CBC_MD5 (0x2 = 2)

**Risk when set:** HIGH

- **What it is:** DES encryption with an MD5 checksum.
- **What it changes:** Allows DES tickets for the account.
- **Impact:** HIGH risk: DES can be broken.
- **When admins change it:** Legacy interop only.
- **Recommendation:** Remove it.
- **Find every object with it:** `(msDS-SupportedEncryptionTypes:1.2.840.113556.1.4.803:=2)`

<a id="enc-rc4_hmac"></a>

### RC4_HMAC (0x4 = 4)

**Risk when set:** MEDIUM

- **What it is:** RC4-HMAC. The key is the account's NT hash.
- **What it changes:** Allows RC4 tickets and session keys.
- **Impact:** MEDIUM risk: RC4 service tickets are much faster to crack offline (Kerberoasting) and the key equals the NT hash. Microsoft is removing RC4 from Kerberos.
- **When admins change it:** Older systems and applications without AES support; keytabs created with RC4.
- **Recommendation:** Move to AES-only (value 24) after you confirm the clients support AES; reset the password so AES keys exist.
- **Find every object with it:** `(msDS-SupportedEncryptionTypes:1.2.840.113556.1.4.803:=4)`

<a id="enc-aes128_cts_hmac_sha1_96"></a>

### AES128_CTS_HMAC_SHA1_96 (0x8 = 8)

**Risk when set:** OK

- **What it is:** AES with a 128-bit key.
- **What it changes:** Allows AES-128.
- **Impact:** Secure.
- **When admins change it:** Default on modern systems.
- **Recommendation:** Keep it together with AES-256.
- **Find every object with it:** `(msDS-SupportedEncryptionTypes:1.2.840.113556.1.4.803:=8)`

<a id="enc-aes256_cts_hmac_sha1_96"></a>

### AES256_CTS_HMAC_SHA1_96 (0x10 = 16)

**Risk when set:** OK

- **What it is:** AES with a 256-bit key.
- **What it changes:** Allows AES-256.
- **Impact:** Secure; the preferred type.
- **When admins change it:** Default on modern systems.
- **Recommendation:** Keep it.
- **Find every object with it:** `(msDS-SupportedEncryptionTypes:1.2.840.113556.1.4.803:=16)`

<a id="enc-aes256_cts_hmac_sha1_96_sk"></a>

### AES256_CTS_HMAC_SHA1_96_SK (0x20 = 32)

**Risk when set:** OK

- **What it is:** Request AES-256 session keys even when the service ticket itself uses RC4 (added with the November 2022 Kerberos updates).
- **What it changes:** The session key is AES even if the ticket is RC4.
- **Impact:** Reduces the weakness of RC4 tickets during migration.
- **When admins change it:** Transition period for services that still need RC4 tickets.
- **Recommendation:** Useful while you remove RC4.
- **Find every object with it:** `(msDS-SupportedEncryptionTypes:1.2.840.113556.1.4.803:=32)`

<a id="enc-fast_supported"></a>

### FAST_SUPPORTED (0x10000 = 65536)

**Risk when set:** OK

- **What it is:** The account supports Kerberos armoring (FAST).
- **What it changes:** The KDC may use armored exchanges with this account.
- **Impact:** Protects pre-authentication data; needed for claims.
- **When admins change it:** Set by the system on supporting computers.
- **Recommendation:** No action.
- **Find every object with it:** `(msDS-SupportedEncryptionTypes:1.2.840.113556.1.4.803:=65536)`

<a id="enc-compound_identity_supported"></a>

### COMPOUND_IDENTITY_SUPPORTED (0x20000 = 131072)

**Risk when set:** OK

- **What it is:** The account supports compound identity (device claims in the ticket).
- **What it changes:** Tickets for this service can include the device's groups and claims.
- **Impact:** Used by Dynamic Access Control.
- **When admins change it:** Enabled by policy on resource servers.
- **Recommendation:** No action unless you use DAC.
- **Find every object with it:** `(msDS-SupportedEncryptionTypes:1.2.840.113556.1.4.803:=131072)`

<a id="enc-claims_supported"></a>

### CLAIMS_SUPPORTED (0x40000 = 262144)

**Risk when set:** OK

- **What it is:** The account supports claims.
- **What it changes:** Tickets can include user claims.
- **Impact:** Used by Dynamic Access Control.
- **When admins change it:** Enabled by policy.
- **Recommendation:** No action unless you use DAC.
- **Find every object with it:** `(msDS-SupportedEncryptionTypes:1.2.840.113556.1.4.803:=262144)`

<a id="enc-resource_sid_compression_disabled"></a>

### RESOURCE_SID_COMPRESSION_DISABLED (0x80000 = 524288)

**Risk when set:** OK

- **What it is:** Resource SID compression is turned off for tickets to this service.
- **What it changes:** The PAC lists every resource-group SID in full.
- **Impact:** Bigger tickets; needed by a few old services that cannot read compressed PACs.
- **When admins change it:** Compatibility issues with old services.
- **Recommendation:** Leave off unless a service needs it.
- **Find every object with it:** `(msDS-SupportedEncryptionTypes:1.2.840.113556.1.4.803:=524288)`

<a id="sec-trust"></a>

## trustAttributes - the security boundary of a trust

Each trust is stored as a trustedDomain object in the System container of both domains. trustAttributes defines what kind of trust it is (external, forest, within the forest) and which protections apply: SID filtering, selective authentication, TGT delegation and the encryption types of the trust keys. trustDirection (1 = inbound, 2 = outbound, 3 = both) and trustType are separate attributes.

| | |
|---|---|
| **Attribute** | trustAttributes on trustedDomain objects in CN=System |
| **Read it** | `Get-ADTrust -Filter * \| Select Name,Direction,TrustType,TrustAttributes,SIDFilteringQuarantined,SelectiveAuthentication` |
| **Change it** | netdom trust <trusting> /domain:<trusted> with /quarantine, /SelectiveAuth, /EnableTGTDelegation, /EnableSIDHistory; or the Domains and Trusts console. |

| Hex | Decimal | Flag | Risk | Meaning |
|---|---|---|---|---|
| `0x1` | 1 | [NON_TRANSITIVE](#trust-non_transitive) | OK | The trust is not transitive. |
| `0x2` | 2 | [UPLEVEL_ONLY](#trust-uplevel_only) | OK | Only Windows 2000 and later clients can use the trust. |
| `0x4` | 4 | [QUARANTINED_DOMAIN](#trust-quarantined_domain) | OK | SID filtering is enabled (good for external trusts). |
| `0x8` | 8 | [FOREST_TRANSITIVE](#trust-forest_transitive) | OK | Forest trust. |
| `0x10` | 16 | [CROSS_ORGANIZATION](#trust-cross_organization) | OK | Selective authentication is enabled. |
| `0x20` | 32 | [WITHIN_FOREST](#trust-within_forest) | OK | Parent-child or tree-root trust inside the same forest. |
| `0x40` | 64 | [TREAT_AS_EXTERNAL](#trust-treat_as_external) | MEDIUM | Forest trust treated as external: SID history is allowed across it. |
| `0x80` | 128 | [USES_RC4_ENCRYPTION](#trust-uses_rc4_encryption) | MEDIUM | Trust keys use RC4. |
| `0x100` | 256 | [USES_AES_KEYS](#trust-uses_aes_keys) | OK | Trust keys use AES. |
| `0x200` | 512 | [CROSS_ORGANIZATION_NO_TGT_DELEGATION](#trust-cross_organization_no_tgt_delegation) | OK | TGTs are not delegated across this trust. |
| `0x400` | 1024 | [PIM_TRUST](#trust-pim_trust) | INFO | Privileged Identity Management (bastion forest) trust. |
| `0x800` | 2048 | [CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION](#trust-cross_organization_enable_tgt_delegation) | MEDIUM | TGT delegation (unconstrained) is allowed across this trust. |

<a id="trust-non_transitive"></a>

### NON_TRANSITIVE (0x1 = 1)

**Risk when set:** OK

- **What it is:** The trust is not transitive.
- **What it changes:** Only the two domains trust each other; trusts behind them are not followed.
- **Impact:** Limits the reach of the trust.
- **When admins change it:** External trusts to a single domain.
- **Recommendation:** Prefer non-transitive trusts when only one domain is needed.
- **Find every object with it:** `(trustAttributes:1.2.840.113556.1.4.803:=1)`

<a id="trust-uplevel_only"></a>

### UPLEVEL_ONLY (0x2 = 2)

**Risk when set:** OK

- **What it is:** Only Windows 2000 and later clients can use the trust.
- **What it changes:** Blocks NT4-style clients.
- **Impact:** Minor.
- **When admins change it:** Rarely set.
- **Recommendation:** No action.
- **Find every object with it:** `(trustAttributes:1.2.840.113556.1.4.803:=2)`

<a id="trust-quarantined_domain"></a>

### QUARANTINED_DOMAIN (0x4 = 4)

**Risk when set:** OK

- **What it is:** SID filtering (quarantine) is on for an external trust.
- **What it changes:** SIDs from the trusted domain that do not belong to it (for example sIDHistory) are removed from tickets.
- **Impact:** Protects you against a compromised trusted domain injecting privileged SIDs. On by default for external trusts created on Windows Server 2003 and later.
- **When admins change it:** Turned off only during migrations that rely on sIDHistory.
- **Recommendation:** Keep it on for every external trust; turn it back on after migrations.
- **Find every object with it:** `(trustAttributes:1.2.840.113556.1.4.803:=4)`

<a id="trust-forest_transitive"></a>

### FOREST_TRANSITIVE (0x8 = 8)

**Risk when set:** OK

- **What it is:** A forest trust.
- **What it changes:** Trusts every domain in the other forest; name suffixes are routed.
- **Impact:** Wide reach - SID filtering for forest trusts is controlled separately (TREAT_AS_EXTERNAL).
- **When admins change it:** Mergers, partner forests, resource forests.
- **Recommendation:** Use selective authentication when only some resources are needed.
- **Find every object with it:** `(trustAttributes:1.2.840.113556.1.4.803:=8)`

<a id="trust-cross_organization"></a>

### CROSS_ORGANIZATION (0x10 = 16)

**Risk when set:** OK

- **What it is:** Selective authentication is on.
- **What it changes:** Users from the other side can authenticate only to computers where they have the 'Allowed to Authenticate' right.
- **Impact:** Strongly limits what the trusted side can reach.
- **When admins change it:** Partner and vendor trusts.
- **Recommendation:** Use it for trusts with other organisations.
- **Find every object with it:** `(trustAttributes:1.2.840.113556.1.4.803:=16)`

<a id="trust-within_forest"></a>

### WITHIN_FOREST (0x20 = 32)

**Risk when set:** OK

- **What it is:** A parent-child or tree-root trust inside the same forest.
- **What it changes:** Created automatically; cannot be removed while both domains exist.
- **Impact:** The forest is the security boundary - not the domain.
- **When admins change it:** Created with the domain.
- **Recommendation:** No action; remember all domains in a forest trust each other fully.
- **Find every object with it:** `(trustAttributes:1.2.840.113556.1.4.803:=32)`

<a id="trust-treat_as_external"></a>

### TREAT_AS_EXTERNAL (0x40 = 64)

**Risk when set:** MEDIUM

- **What it is:** A forest trust treated like an external trust for SID filtering.
- **What it changes:** SID history from the other forest is accepted (except built-in, well-known and privileged RIDs).
- **Impact:** MEDIUM risk: an attacker in the other forest can add SIDs of your groups through sIDHistory.
- **When admins change it:** Migrations between forests that use sIDHistory.
- **Recommendation:** Turn it off after the migration (netdom trust ... /EnableSIDHistory:No).
- **Find every object with it:** `(trustAttributes:1.2.840.113556.1.4.803:=64)`

<a id="trust-uses_rc4_encryption"></a>

### USES_RC4_ENCRYPTION (0x80 = 128)

**Risk when set:** MEDIUM

- **What it is:** The trust keys use RC4.
- **What it changes:** Inter-realm tickets across the trust use RC4.
- **Impact:** MEDIUM risk: weak crypto across the trust; RC4 is being removed from Kerberos.
- **When admins change it:** Trusts created with old defaults.
- **Recommendation:** Enable AES on both sides ('The other domain supports Kerberos AES Encryption').
- **Find every object with it:** `(trustAttributes:1.2.840.113556.1.4.803:=128)`

<a id="trust-uses_aes_keys"></a>

### USES_AES_KEYS (0x100 = 256)

**Risk when set:** OK

- **What it is:** The trust keys use AES.
- **What it changes:** Inter-realm tickets use AES.
- **Impact:** Secure.
- **When admins change it:** Modern default.
- **Recommendation:** Keep it.
- **Find every object with it:** `(trustAttributes:1.2.840.113556.1.4.803:=256)`

<a id="trust-cross_organization_no_tgt_delegation"></a>

### CROSS_ORGANIZATION_NO_TGT_DELEGATION (0x200 = 512)

**Risk when set:** OK

- **What it is:** TGTs are not delegated across the trust.
- **What it changes:** Unconstrained delegation in the other forest cannot receive your users' TGTs.
- **Impact:** Protects your users. Since the July 2019 updates, blocking TGT delegation across forest trusts is the default behaviour even without this flag.
- **When admins change it:** Older trusts; set by netdom /EnableTGTDelegation:No.
- **Recommendation:** Keep TGT delegation blocked.
- **Find every object with it:** `(trustAttributes:1.2.840.113556.1.4.803:=512)`

<a id="trust-pim_trust"></a>

### PIM_TRUST (0x400 = 1024)

**Risk when set:** INFO

- **What it is:** A Privileged Identity Management trust (bastion / red forest).
- **What it changes:** Shadow principals in the bastion forest can get time-limited group memberships in your forest.
- **Impact:** Powerful by design.
- **When admins change it:** Microsoft PAM / ESAE designs.
- **Recommendation:** Review who controls the bastion forest.
- **Find every object with it:** `(trustAttributes:1.2.840.113556.1.4.803:=1024)`

<a id="trust-cross_organization_enable_tgt_delegation"></a>

### CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION (0x800 = 2048)

**Risk when set:** MEDIUM

- **What it is:** TGT delegation across the trust is allowed.
- **What it changes:** Servers with unconstrained delegation in the other forest receive your users' TGTs.
- **Impact:** MEDIUM-HIGH risk: a compromised server in the other forest can impersonate your users, including admins.
- **When admins change it:** Legacy applications that need cross-forest unconstrained delegation.
- **Recommendation:** Turn it off (netdom trust ... /EnableTGTDelegation:No) and use resource-based delegation instead.
- **Find every object with it:** `(trustAttributes:1.2.840.113556.1.4.803:=2048)`

<a id="sec-sf"></a>

## searchFlags - how the directory treats a schema attribute

Each attribute in the schema has a searchFlags value. It decides whether the attribute is indexed, part of ANR, kept on deleted objects, confidential, audited, and whether it replicates to RODCs. Changing it is a schema change: it replicates to every DC in the forest and some changes (such as new indexes) cause work on every DC.

| | |
|---|---|
| **Attribute** | searchFlags on attributeSchema objects in the schema partition |
| **Read it** | `Get-ADObject -SearchBase (Get-ADRootDSE).schemaNamingContext -LDAPFilter '(lDAPDisplayName=<attr>)' -Properties searchFlags` |
| **Change it** | Schema Admins only. Change it on the schema master, in a lab first. |

| Hex | Decimal | Flag | Risk | Meaning |
|---|---|---|---|---|
| `0x1` | 1 | [fATTINDEX](#sf-fattindex) | OK | The attribute is indexed. |
| `0x2` | 2 | [fPDNTATTINDEX](#sf-fpdntattindex) | OK | Index per container (parent + value). |
| `0x4` | 4 | [fANR](#sf-fanr) | OK | Part of Ambiguous Name Resolution searches. |
| `0x8` | 8 | [fPRESERVEONDELETE](#sf-fpreserveondelete) | OK | Value is kept when the object becomes a tombstone. |
| `0x10` | 16 | [fCOPY](#sf-fcopy) | OK | Copied when a user is copied in the UI (hint only). |
| `0x20` | 32 | [fTUPLEINDEX](#sf-ftupleindex) | OK | Tuple index for medial (*abc*) searches. |
| `0x40` | 64 | [fSUBTREEATTINDEX](#sf-fsubtreeattindex) | OK | Subtree index for VLV searches. |
| `0x80` | 128 | [fCONFIDENTIAL](#sf-fconfidential) | INFO | Confidential: reading needs CONTROL_ACCESS. |
| `0x100` | 256 | [fNEVERVALUEAUDIT](#sf-fnevervalueaudit) | LOW | Value changes are never audited. |
| `0x200` | 512 | [fRODCFilteredAttribute](#sf-frodcfilteredattribute) | INFO | In the RODC filtered attribute set (not replicated to RODCs). |
| `0x400` | 1024 | [fEXTENDEDLINKTRACKING](#sf-fextendedlinktracking) | OK | Extra link tracking for this linked attribute. |
| `0x800` | 2048 | [fBASEONLY](#sf-fbaseonly) | OK | Returned only by base-scope searches. |
| `0x1000` | 4096 | [fPARTITIONSECRET](#sf-fpartitionsecret) | OK | Treated as a secret of the partition. |

<a id="sf-fattindex"></a>

### fATTINDEX (0x1 = 1)

**Risk when set:** OK

- **What it is:** The attribute is indexed.
- **What it changes:** DCs build and maintain an index for it.
- **Impact:** Fast searches on this attribute; a little more disk and write cost.
- **When admins change it:** Applications often search on a custom attribute.
- **Recommendation:** Index attributes that appear in frequent filters.

<a id="sf-fpdntattindex"></a>

### fPDNTATTINDEX (0x2 = 2)

**Risk when set:** OK

- **What it is:** Container index (parent + value).
- **What it changes:** Builds an index per container.
- **Impact:** Faster one-level searches.
- **When admins change it:** Rare.
- **Recommendation:** Leave as shipped.

<a id="sf-fanr"></a>

### fANR (0x4 = 4)

**Risk when set:** OK

- **What it is:** The attribute is part of Ambiguous Name Resolution.
- **What it changes:** anr= searches and address-book lookups also match this attribute.
- **Impact:** Better 'find' results; more work per ANR search. The attribute should also be indexed.
- **When admins change it:** Adding an employee ID or similar to the address book search.
- **Recommendation:** Add only indexed attributes.

<a id="sf-fpreserveondelete"></a>

### fPRESERVEONDELETE (0x8 = 8)

**Risk when set:** OK

- **What it is:** The value is kept when the object becomes a tombstone.
- **What it changes:** Tombstones keep this attribute.
- **Impact:** Needed to reanimate tombstones with useful data (without Recycle Bin).
- **When admins change it:** Rare custom needs.
- **Recommendation:** Prefer the Recycle Bin.

<a id="sf-fcopy"></a>

### fCOPY (0x10 = 16)

**Risk when set:** OK

- **What it is:** Hint that the attribute is copied when a user is copied in ADUC.
- **What it changes:** Only the 'Copy...' function of the UI.
- **Impact:** None on security.
- **When admins change it:** Making the UI copy department, office and similar.
- **Recommendation:** Optional convenience.

<a id="sf-ftupleindex"></a>

### fTUPLEINDEX (0x20 = 32)

**Risk when set:** OK

- **What it is:** Tuple index for medial searches such as (description=*admin*).
- **What it changes:** Builds a substring index.
- **Impact:** Fast 'contains' searches; a bigger index.
- **When admins change it:** Applications that search with wildcards in the middle.
- **Recommendation:** Use only where medial searches are frequent.

<a id="sf-fsubtreeattindex"></a>

### fSUBTREEATTINDEX (0x40 = 64)

**Risk when set:** OK

- **What it is:** Subtree index for Virtual List View (VLV) searches.
- **What it changes:** Builds a VLV index.
- **Impact:** Faster paged browsing in large containers.
- **When admins change it:** Address books with VLV.
- **Recommendation:** Leave as shipped.

<a id="sf-fconfidential"></a>

### fCONFIDENTIAL (0x80 = 128)

**Risk when set:** INFO

- **What it is:** Confidential attribute: reading it needs the CONTROL_ACCESS right as well as Read Property.
- **What it changes:** Normal users with 'Read all properties' can no longer read it; on Windows Server 2025 DCs it can only be read over an encrypted LDAP session.
- **Impact:** Protects secrets such as legacy LAPS passwords or BitLocker recovery keys.
- **When admins change it:** Custom attributes that hold sensitive data.
- **Recommendation:** Mark sensitive custom attributes confidential and grant CONTROL_ACCESS only where needed.

<a id="sf-fnevervalueaudit"></a>

### fNEVERVALUEAUDIT (0x100 = 256)

**Risk when set:** LOW

- **What it is:** Value changes of this attribute are never audited.
- **What it changes:** Directory Service Changes auditing (event 5136) skips this attribute.
- **Impact:** LOW risk: changes become invisible in the audit trail.
- **When admins change it:** Attributes that change very often and flood the Security log.
- **Recommendation:** Use only for noisy, non-security attributes.

<a id="sf-frodcfilteredattribute"></a>

### fRODCFilteredAttribute (0x200 = 512)

**Risk when set:** INFO

- **What it is:** Part of the RODC Filtered Attribute Set (FAS).
- **What it changes:** The attribute is not replicated to read-only DCs.
- **Impact:** Keeps sensitive custom data off branch-office RODCs.
- **When admins change it:** Applications that store secrets in custom attributes.
- **Recommendation:** Add secret-holding attributes to the FAS (needs forest level 2008).

<a id="sf-fextendedlinktracking"></a>

### fEXTENDEDLINKTRACKING (0x400 = 1024)

**Risk when set:** OK

- **What it is:** Extra tracking for a linked attribute.
- **What it changes:** Internal link tracking.
- **Impact:** Internal.
- **When admins change it:** Set by Microsoft on specific attributes.
- **Recommendation:** Leave as shipped.

<a id="sf-fbaseonly"></a>

### fBASEONLY (0x800 = 2048)

**Risk when set:** OK

- **What it is:** The attribute is returned only in base-scope searches.
- **What it changes:** Subtree and one-level searches do not return it.
- **Impact:** Used for expensive constructed attributes.
- **When admins change it:** Set by Microsoft.
- **Recommendation:** Leave as shipped.

<a id="sf-fpartitionsecret"></a>

### fPARTITIONSECRET (0x1000 = 4096)

**Risk when set:** OK

- **What it is:** The attribute is a secret of its partition.
- **What it changes:** Treated like other secrets during replication.
- **Impact:** Internal security handling.
- **When admins change it:** Set by Microsoft.
- **Recommendation:** Leave as shipped.

<a id="sec-sys"></a>

## systemFlags - how the system protects an object or attribute

systemFlags tells the DC how to treat an object or schema attribute: whether it replicates, is constructed, goes to the Global Catalog, and whether the object may be moved, renamed or deleted. Most bits are set by Microsoft on built-in objects and should not be changed. LDAP returns the value as a signed 32-bit number, so FLAG_DISALLOW_DELETE appears as a negative value. The low bits have another meaning on crossRef objects in CN=Partitions.

| | |
|---|---|
| **Attribute** | systemFlags on schema and configuration objects |
| **Read it** | `Get-ADObject <dn> -Properties systemFlags` |
| **Change it** | Normally never changed. Some bits can only be set when the object is created. |

| Hex | Decimal | Flag | Risk | Meaning |
|---|---|---|---|---|
| `0x1` | 1 | [FLAG_ATTR_NOT_REPLICATED](#sys-flag_attr_not_replicated) | OK | Attribute is not replicated (each DC has its own value). |
| `0x2` | 2 | [FLAG_ATTR_REQ_PARTIAL_SET_MEMBER](#sys-flag_attr_req_partial_set_member) | OK | Attribute is forced into the Global Catalog (PAS). |
| `0x4` | 4 | [FLAG_ATTR_IS_CONSTRUCTED](#sys-flag_attr_is_constructed) | OK | Constructed attribute: computed on read, not stored. |
| `0x8` | 8 | [FLAG_ATTR_IS_OPERATIONAL](#sys-flag_attr_is_operational) | OK | Operational attribute: returned only when asked for by name. |
| `0x10` | 16 | [FLAG_SCHEMA_BASE_OBJECT](#sys-flag_schema_base_object) | OK | Part of the base schema shipped with Windows. |
| `0x20` | 32 | [FLAG_ATTR_IS_RDN](#sys-flag_attr_is_rdn) | OK | Can be used as an RDN attribute. |
| `0x2000000` | 33554432 | [FLAG_DISALLOW_MOVE_ON_DELETE](#sys-flag_disallow_move_on_delete) | OK | Not moved to Deleted Objects when deleted. |
| `0x4000000` | 67108864 | [FLAG_DOMAIN_DISALLOW_MOVE](#sys-flag_domain_disallow_move) | OK | Cannot be moved inside the domain. |
| `0x8000000` | 134217728 | [FLAG_DOMAIN_DISALLOW_RENAME](#sys-flag_domain_disallow_rename) | OK | Cannot be renamed inside the domain. |
| `0x10000000` | 268435456 | [FLAG_CONFIG_ALLOW_LIMITED_MOVE](#sys-flag_config_allow_limited_move) | OK | Limited move allowed in the configuration partition. |
| `0x20000000` | 536870912 | [FLAG_CONFIG_ALLOW_MOVE](#sys-flag_config_allow_move) | OK | Can be moved in the configuration partition. |
| `0x40000000` | 1073741824 | [FLAG_CONFIG_ALLOW_RENAME](#sys-flag_config_allow_rename) | OK | Can be renamed in the configuration partition. |
| `0x80000000` | 2147483648 | [FLAG_DISALLOW_DELETE](#sys-flag_disallow_delete) | INFO | System object: cannot be deleted. |

<a id="sys-flag_attr_not_replicated"></a>

### FLAG_ATTR_NOT_REPLICATED (0x1 = 1)

**Risk when set:** OK

- **What it is:** The attribute is not replicated: each DC keeps its own value (for example lastLogon, badPwdCount).
- **What it changes:** Values differ per DC.
- **Impact:** You must ask every DC to get the real value.
- **When admins change it:** Set by Microsoft.
- **Recommendation:** Query all DCs for these attributes.

<a id="sys-flag_attr_req_partial_set_member"></a>

### FLAG_ATTR_REQ_PARTIAL_SET_MEMBER (0x2 = 2)

**Risk when set:** OK

- **What it is:** The attribute is forced into the Global Catalog's partial attribute set.
- **What it changes:** GCs always hold it.
- **Impact:** Available forest-wide through port 3268.
- **When admins change it:** Set by Microsoft.
- **Recommendation:** Leave as shipped.

<a id="sys-flag_attr_is_constructed"></a>

### FLAG_ATTR_IS_CONSTRUCTED (0x4 = 4)

**Risk when set:** OK

- **What it is:** Constructed attribute: computed when read, not stored (for example msDS-ReplAttributeMetaData, tokenGroups).
- **What it changes:** Cannot be written; may only be returned for base searches.
- **Impact:** Can be expensive to read.
- **When admins change it:** Set by Microsoft.
- **Recommendation:** Read them only for specific objects.

<a id="sys-flag_attr_is_operational"></a>

### FLAG_ATTR_IS_OPERATIONAL (0x8 = 8)

**Risk when set:** OK

- **What it is:** Operational attribute: returned only when the client asks for it by name.
- **What it changes:** Not part of '*' results.
- **Impact:** Ask for it explicitly.
- **When admins change it:** Set by Microsoft.
- **Recommendation:** No action.

<a id="sys-flag_schema_base_object"></a>

### FLAG_SCHEMA_BASE_OBJECT (0x10 = 16)

**Risk when set:** OK

- **What it is:** Part of the base schema shipped with Windows.
- **What it changes:** Base schema objects cannot be defunct or changed in some ways.
- **Impact:** Protects the schema.
- **When admins change it:** Set by Microsoft.
- **Recommendation:** No action.

<a id="sys-flag_attr_is_rdn"></a>

### FLAG_ATTR_IS_RDN (0x20 = 32)

**Risk when set:** OK

- **What it is:** The attribute can be used as a naming (RDN) attribute.
- **What it changes:** Allows it as the 'CN=' part of names for new classes.
- **Impact:** Schema design only.
- **When admins change it:** Schema extensions.
- **Recommendation:** Leave as shipped.

<a id="sys-flag_disallow_move_on_delete"></a>

### FLAG_DISALLOW_MOVE_ON_DELETE (0x2000000 = 33554432)

**Risk when set:** OK

- **What it is:** When deleted, the object is not moved to the Deleted Objects container.
- **What it changes:** Its tombstone stays where it was.
- **Impact:** Internal.
- **When admins change it:** Set by Microsoft.
- **Recommendation:** Leave as shipped.

<a id="sys-flag_domain_disallow_move"></a>

### FLAG_DOMAIN_DISALLOW_MOVE (0x4000000 = 67108864)

**Risk when set:** OK

- **What it is:** The object cannot be moved inside the domain partition.
- **What it changes:** Moves fail.
- **Impact:** Protects built-in containers.
- **When admins change it:** Set by Microsoft.
- **Recommendation:** Leave as shipped.

<a id="sys-flag_domain_disallow_rename"></a>

### FLAG_DOMAIN_DISALLOW_RENAME (0x8000000 = 134217728)

**Risk when set:** OK

- **What it is:** The object cannot be renamed inside the domain partition.
- **What it changes:** Renames fail.
- **Impact:** Protects built-in containers.
- **When admins change it:** Set by Microsoft.
- **Recommendation:** Leave as shipped.

<a id="sys-flag_config_allow_limited_move"></a>

### FLAG_CONFIG_ALLOW_LIMITED_MOVE (0x10000000 = 268435456)

**Risk when set:** OK

- **What it is:** Limited moves are allowed in the configuration partition.
- **What it changes:** Allows moves within the same parent type (for example servers between sites).
- **Impact:** Internal.
- **When admins change it:** Set by Microsoft.
- **Recommendation:** Leave as shipped.

<a id="sys-flag_config_allow_move"></a>

### FLAG_CONFIG_ALLOW_MOVE (0x20000000 = 536870912)

**Risk when set:** OK

- **What it is:** The object can be moved in the configuration partition.
- **What it changes:** Moves are allowed.
- **Impact:** Internal.
- **When admins change it:** Set by Microsoft.
- **Recommendation:** Leave as shipped.

<a id="sys-flag_config_allow_rename"></a>

### FLAG_CONFIG_ALLOW_RENAME (0x40000000 = 1073741824)

**Risk when set:** OK

- **What it is:** The object can be renamed in the configuration partition.
- **What it changes:** Renames are allowed.
- **Impact:** Internal.
- **When admins change it:** Set by Microsoft.
- **Recommendation:** Leave as shipped.

<a id="sys-flag_disallow_delete"></a>

### FLAG_DISALLOW_DELETE (0x80000000 = 2147483648)

**Risk when set:** INFO

- **What it is:** System-critical object: it cannot be deleted.
- **What it changes:** Delete operations fail.
- **Impact:** Protects objects such as built-in containers and schema objects.
- **When admins change it:** Set by Microsoft.
- **Recommendation:** Leave as shipped.

<a id="sec-time"></a>

## AD time values

Most AD timestamps are FILETIME values: 64-bit counts of 100-nanosecond intervals since 1 January 1601 UTC. 0 usually means 'never' or 'not set', and 9223372036854775807 means 'never' for accountExpires. Policy durations (maxPwdAge, lockoutDuration ...) are stored as negative numbers of the same unit. whenCreated and whenChanged use LDAP Generalized Time (yyyyMMddHHmmss.0Z). Some time attributes are not replicated, so every DC has its own value.

| | |
|---|---|
| **Attribute** | pwdLastSet, accountExpires, lastLogon, lastLogonTimestamp, lockoutTime, maxPwdAge and others |
| **Read it** | `w32tm /ntte <value>   or   [DateTime]::FromFileTimeUtc(<value>)` |
| **Change it** | Most are written by the system; admins change pwdLastSet, accountExpires and lockoutTime through the normal tools. |

<a id="time-pwdlastset"></a>

### pwdLastSet

- **What it is:** When the password was last set.
- **What it changes:** Drives password expiry: expiry = pwdLastSet + maxPwdAge (or the fine-grained policy).
- **Impact:** 0 means 'user must change password at next logon'. Writing -1 sets it to 'now' - this makes an old password look new without changing it.
- **When admins change it:** Forcing a password change (0); extending a password's life (0 then -1) - which hides old passwords from audits.
- **Recommendation:** Use 0 to force a change; avoid the -1 trick; audit accounts with very old pwdLastSet values.

<a id="time-accountexpires"></a>

### accountExpires

- **What it is:** When the account stops working.
- **What it changes:** After this time logon fails.
- **Impact:** 0 and 9223372036854775807 both mean 'never expires'.
- **When admins change it:** Contractors and temporary accounts.
- **Recommendation:** Set an end date on every temporary account.

<a id="time-lastlogon"></a>

### lastLogon

- **What it is:** Last logon on ONE DC. Not replicated.
- **What it changes:** Updated only on the DC that handled the logon.
- **Impact:** One DC's value can be very old even if the user logs on daily elsewhere.
- **When admins change it:** Written by the system.
- **Recommendation:** Query every DC and take the highest value, or use lastLogonTimestamp for rough reports.

<a id="time-lastlogontimestamp"></a>

### lastLogonTimestamp

- **What it is:** Replicated last logon, updated only when the stored value is older than msDS-LogonTimeSyncInterval (default 14 days) minus a random 0-5 days.
- **What it changes:** Gives a forest-wide value with little replication traffic.
- **Impact:** Can be up to about 14 days behind the real last logon.
- **When admins change it:** Admins can shorten the interval (more replication).
- **Recommendation:** Good for 'stale account' reports with a margin of 14+ days.

<a id="time-badpasswordtime"></a>

### badPasswordTime

- **What it is:** Last wrong password on ONE DC. Not replicated.
- **What it changes:** Used with badPwdCount for lockout.
- **Impact:** Each DC has its own value.
- **When admins change it:** Written by the system.
- **Recommendation:** Check the PDC emulator, which receives the wrong passwords.

<a id="time-lockouttime"></a>

### lockoutTime

- **What it is:** When the account was locked out.
- **What it changes:** Non-zero (within the lockout duration) means locked; writing 0 unlocks.
- **Impact:** Unlock tools write 0 here.
- **When admins change it:** Unlocking accounts.
- **Recommendation:** Unlock with Unlock-ADAccount.

<a id="time-maxpwdage"></a>

### maxPwdAge

- **What it is:** Maximum password age of the domain policy (negative interval on the domain object).
- **What it changes:** When passwords expire.
- **Impact:** -9223372036854775808 means passwords never expire.
- **When admins change it:** Password policy changes.
- **Recommendation:** Change it with the Default Domain Policy or Set-ADDefaultDomainPasswordPolicy.

<a id="time-minpwdage"></a>

### minPwdAge

- **What it is:** Minimum password age.
- **What it changes:** How soon a user can change the password again.
- **Impact:** Prevents cycling through the history quickly.
- **When admins change it:** Policy design.
- **Recommendation:** Usually 1 day.

<a id="time-lockoutduration"></a>

### lockoutDuration

- **What it is:** How long an account stays locked out (negative interval).
- **What it changes:** Time until automatic unlock.
- **Impact:** Longer locks stop guessing but cost helpdesk calls.
- **When admins change it:** Policy design.
- **Recommendation:** Choose with the lockout threshold.

<a id="time-lockoutobservationwindow"></a>

### lockOutObservationWindow

- **What it is:** Time after which the bad password counter resets (negative interval).
- **What it changes:** Counting window for bad passwords.
- **Impact:** Short windows allow more guesses per hour.
- **When admins change it:** Policy design.
- **Recommendation:** Usually 15-30 minutes.

<a id="time-whencreated"></a>

### whenCreated

- **What it is:** When the object was created (Generalized Time). Replicated.
- **What it changes:** -
- **Impact:** Creation time.
- **When admins change it:** Written by the system.
- **Recommendation:** Use with replication metadata to see who created it.

<a id="time-whenchanged"></a>

### whenChanged

- **What it is:** When the object last changed on THIS DC (Generalized Time). Not replicated.
- **What it changes:** -
- **Impact:** Differs between DCs; it is the local arrival time.
- **When admins change it:** Written by the system.
- **Recommendation:** Use replication metadata for the real originating time.

<a id="sec-repl"></a><a id="repl"></a>

## Replication metadata (Replication Time Machine)

Every time an attribute is written, the DC that accepts the write (the originating DC) stamps it with four values: a version number (1 for the first write, +1 for every later write), the originating time, the originating DC's invocation ID and the originating USN (that DC's own change counter). Every other DC that receives the change keeps the same stamp and adds its own local USN. When two DCs change the same attribute before they replicate, the higher version wins; if the versions are equal the later time wins; if the times are also equal the higher invocation ID wins. Linked attributes such as member, manager or msDS-AllowedToActOnBehalfOfOtherIdentity use Linked Value Replication (forest level 2003 and later): every single value has its own stamp, a creation time and, when removed, a deletion time. A removed value stays visible in the metadata until the tombstone lifetime ends. Values added before Linked Value Replication was enabled are 'legacy' values without their own stamp. The stamp tells you where and when a change was made; it does not record who made it - for that you need the Security log of the originating DC.

| | |
|---|---|
| **Attribute** | msDS-ReplAttributeMetaData, msDS-ReplValueMetaData |
| **Read it** | `repadmin /showobjmeta <dc> "<dn>"   or   Get-ADReplicationAttributeMetadata -Object "<dn>" -Server <dc> -ShowAllLinkedValues` |
| **Change it** | Constructed (read-only). Written by the DC itself with every change; nobody can edit it. |

<a id="sec-exp"></a>

## Attribute exposure - who can read which attribute

Whether an account can read an attribute is decided by the permissions (the DACL) on the object, most of them inherited from the OUs above it and from the default permissions every new object gets from its class (defaultSecurityDescriptor). A permission can name one attribute, a property set (a group of attributes such as Personal Information), or 'all properties'. Most attributes are readable by every user: a new domain gives Authenticated Users read access to the common property sets, and gives Pre-Windows 2000 Compatible Access (which contains Authenticated Users by default) 'read all properties' on users, groups and inetOrgPerson objects. Attributes marked confidential (searchFlags bit 0x80, Windows Server 2003 SP1 and later) are the exception: reading them also needs the control access right on the attribute or 'all extended rights'. LAPS and BitLocker attributes are confidential, so the real risk is someone granting 'all extended rights' or full control on an OU to a broad group. ADLens reads every attribute of the schema and the permissions of the domain, keeps the entries of broad groups (Everyone, Authenticated Users, Domain Users, Domain Computers, Pre-Windows 2000 Compatible Access, Anonymous) and works out who can read what. It also counts, without reading the values, on how many objects the scanning account can read each sensitive attribute.

| | |
|---|---|
| **Attribute** | every attributeSchema object; nTSecurityDescriptor of the domain, OUs and containers; defaultSecurityDescriptor |
| **Read it** | `ADLens.exe exposure --all     or     dsacls "OU=Workstations,DC=contoso,DC=com"` |
| **Change it** | Permissions: Active Directory Users and Computers > Advanced Features > object > Security. Confidential bit: Schema Admins (searchFlags). |

Sensitive attributes ADLens watches (values are never read; ADLens only counts how many objects hold one). The risk below is the rating when the attribute is **populated and readable by a broad group**; see *How exposure is rated* for the two-stage rating:

| Attribute | Area | Risk if populated and readable by broad groups | Why |
|---|---|---|---|
| `ms-Mcs-AdmPwd` | LAPS (legacy) | HIGH | Legacy Microsoft LAPS stores each computer's local Administrator password here in clear text. Whoever can read it is local admin on that computer. |
| `msLAPS-Password` | Windows LAPS | HIGH | Windows LAPS stores the local Administrator password here in clear text when password encryption is off. |
| `msLAPS-EncryptedPassword` | Windows LAPS | MEDIUM | Encrypted Windows LAPS password. Only the principals in the encryption policy can decrypt it, but readers can collect the encrypted blobs. |
| `msLAPS-EncryptedDSRMPassword` | Windows LAPS | HIGH | Encrypted DSRM (Directory Services Restore Mode) password of a domain controller. |
| `msFVE-RecoveryPassword` | BitLocker | HIGH | BitLocker recovery password. Anyone who reads it can unlock the disk of that computer, offline. |
| `msFVE-KeyPackage` | BitLocker | HIGH | BitLocker key package that can recover data from a damaged disk. |
| `msTPM-OwnerInformation` | TPM | MEDIUM | TPM owner authorisation (stored by older Windows versions). It allows TPM management and can help attack BitLocker. |
| `msTPM-InformationForComputer` | TPM | LOW | Link to the TPM owner information object of a computer. |
| `userPassword` | Passwords | HIGH | In AD DS userPassword is an ordinary attribute (unless dSHeuristics position 9 is set). Applications sometimes store real passwords in it. |
| `unixUserPassword` | Passwords | HIGH | Password hash written by old Services for UNIX / NIS tools. |
| `msSFU30Password` | Passwords | HIGH | Password hash written by Services for UNIX 3.0. |
| `ms-PKI-AccountCredentials` | Credential roaming | MEDIUM | Encrypted private keys and certificates of the user (credential roaming). |
| `ms-PKI-DPAPIMasterKeys` | Credential roaming | MEDIUM | The user's encrypted DPAPI master keys (credential roaming). |
| `ms-PKI-RoamingTimeStamp` | Credential roaming | LOW | Time stamps of credential roaming. |
| `msDS-ManagedPassword` | gMSA | HIGH | The current password of a group managed service account. Only the principals in msDS-GroupMSAMembership can read it. |
| `msDS-KeyCredentialLink` | Windows Hello / keys | LOW | Public keys used for key trust (Windows Hello for Business). Reading is low risk; WRITE access to it is a takeover path (shadow credentials). |
| `msDS-ReplAttributeMetaData` | Replication metadata | INFO | When and on which DC every attribute last changed, including password changes (unicodePwd row). Useful for forensics and for attackers' reconnaissance. |
| `msDS-ReplValueMetaData` | Replication metadata | INFO | Per-value history of linked attributes: who was added to or removed from a group, when and on which DC. |

<a id="exp-rating"></a>

### How exposure is rated (condition + validated impact)

- **What it is:** How ADLens rates an exposed sensitive attribute, in two stages. Stage 1, the condition: the permissions let a broad group read it. Stage 2, the validated impact: ADLens counts how many objects hold a value the scanning account can see (presence filter, values never requested).
- **What it changes:** HIGH needs both: a secret that is populated and readable by a broad group. Readable but empty is LOW (configuration review). Readable but not provable from this account is 'manual validation required' (MEDIUM for a HIGH secret, otherwise LOW).
- **Impact:** Scan as a normal account: then an empty count proves that nothing is disclosed, and a non-zero count proves the leak. An admin account sees every value, so it can only prove 'populated' or 'empty'.
- **When admins change it:** Every exposure scan; and when a finding needs to be explained to a reviewer.
- **Recommendation:** Treat 'Populated' findings first, then 'Manual validation required', then the LOW configuration reviews.

<a id="exp-sensitive"></a>

### Sensitive attributes readable by broad groups

- **What it is:** An attribute that holds a secret or something close to it: LAPS and BitLocker recovery passwords, gMSA passwords, TPM owner information, passwords written to userPassword/unixUserPassword, encrypted credential-roaming keys.
- **What it changes:** Whoever can read it gets the secret: local admin on a computer (LAPS), the key to an encrypted disk (BitLocker), a service account logon (gMSA).
- **Impact:** One wrong permission on an OU - typically 'All extended rights' or full control given to Domain Users or Authenticated Users - exposes every computer below it.
- **When admins change it:** Help-desk delegation done with the Delegation Wizard or a quick 'full control' to fix a problem; LAPS read rights given to a large group.
- **Recommendation:** Grant read (and control access for confidential attributes) only to the small group that needs it, on the OUs where it is needed. Review with dsacls or ADLens.exe exposure --attr <name>.

<a id="exp-dcsync"></a>

### Replication rights (DCSync)

- **What it is:** DCSync: asking a DC to replicate secrets. It needs DS-Replication-Get-Changes {1131f6aa-9c07-11d1-f79f-00c04fc2dcd2} and DS-Replication-Get-Changes-All {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2} on the domain head (or all extended rights / full control there).
- **What it changes:** The holder can read every password hash, including krbtgt's, from any DC without logging on to it.
- **Impact:** ADLens resolves the replication GUIDs on the domain head explicitly and lists every holder outside the defaults (Domain Controllers, Enterprise DCs, RODCs, Administrators, Domain/Enterprise Admins). GenericRead and other extended rights are never treated as DCSync.
- **When admins change it:** Directory sync accounts (Entra Connect), some backup and identity products; attackers add it for persistence.
- **Recommendation:** Keep the list to the documented sync account. Remove anything else after checking its owner.

<a id="exp-confidential"></a>

### Custom attributes that may hold secrets (confidential bit)

- **What it is:** searchFlags bit 0x80 (CONFIDENTIAL). On a confidential attribute, read property alone is not enough: the reader also needs control access on the attribute or 'all extended rights'.
- **What it changes:** Accounts with 'read all properties' (including Pre-Windows 2000 Compatible Access) stop seeing the attribute.
- **Impact:** The simplest protection for a custom attribute that stores something secret. Base-schema attributes cannot be made confidential.
- **When admins change it:** When an application adds an attribute for passwords, PINs, keys or tokens.
- **Recommendation:** Set the bit on custom attributes that hold secrets (Schema Admins, test first) and grant control access only to the application's account.

<a id="exp-prewin2000"></a>

### Pre-Windows 2000 Compatible Access

- **What it is:** Pre-Windows 2000 Compatible Access is a built-in group that has 'read all properties' on users, groups and inetOrgPerson objects (and list rights on the domain). By default it contains Authenticated Users; on old upgraded domains it can also contain Everyone or Anonymous Logon.
- **What it changes:** Every member can read nearly everything about every user and group, including replication metadata (when each attribute and password last changed, group membership history).
- **Impact:** With Authenticated Users inside, every account - including a phished user or a compromised workstation - can map the directory. With Anonymous Logon or Everyone, people who never logged on can too (if anonymous LDAP is allowed).
- **When admins change it:** Domains that once supported Windows NT 4.0 servers or RAS, and some old NAS and RADIUS appliances that query AD anonymously.
- **Recommendation:** Remove Anonymous Logon and Everyone now. Remove Authenticated Users after testing old applications; give them read access in another way if needed.

<a id="exp-description"></a>

### Passwords in description / info

- **What it is:** description and info (notes) are free-text attributes that every user can read.
- **What it changes:** Nothing - but people write passwords there ("temp password Welcome1", "svc pwd ...").
- **Impact:** Any user can read those passwords with a simple LDAP query; attackers search for them first.
- **When admins change it:** Help desks and scripts that record the initial password of a new account.
- **Recommendation:** Remove the text and reset the password. Use a password manager or LAPS instead.

<a id="exp-audit"></a>

### Audit Directory Service Changes

- **What it is:** Advanced Audit Policy > DS Access > Audit Directory Service Changes (and Account Management > User / Security Group Management) on the domain controllers.
- **What it changes:** The originating DC writes event 5136 (attribute changed, with old and new value) and 4720-4767 (user and group changes) with the account that made the change.
- **Impact:** Replication metadata says where and when; only these events say who. Without them, the 'who did it' question has no answer.
- **When admins change it:** Usually enabled in the Default Domain Controllers Policy or a security baseline GPO; often missing in older domains.
- **Recommendation:** Enable them in a GPO linked to the Domain Controllers OU, and add a SACL (Everyone, Write all properties) on the OUs you want 5136 for. Forward the events to a SIEM - attackers clear local logs.

<a id="sec-scan"></a>

## Risk Scan checks

`ADLens.exe scan` (or the **Risk Scan** tab) runs these read-only checks. Every LDAP check is a paged subtree search of the domain partition.

| Risk | Area | Check | LDAP filter | Reference |
|---|---|---|---|---|
| HIGH | Accounts | Users that do not require Kerberos pre-authentication (AS-REP roastable) | `(&(sAMAccountType=805306368)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(userAccountControl:1.2.840.113556.1.4.803:=4194304))` | [uac.DONT_REQ_PREAUTH](#uac-dont_req_preauth) |
| HIGH | Accounts | Accounts that may have an empty password (PASSWD_NOTREQD) | `(&(\|(sAMAccountType=805306368)(sAMAccountType=805306369))(!(userAccountControl:1.2.840.113556.1.4.803:=2))(userAccountControl:1.2.840.113556.1.4.803:=32))` | [uac.PASSWD_NOTREQD](#uac-passwd_notreqd) |
| HIGH | Accounts | Accounts that store the password with reversible encryption | `(&(sAMAccountType=805306368)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(userAccountControl:1.2.840.113556.1.4.803:=128))` | [uac.ENCRYPTED_TEXT_PWD_ALLOWED](#uac-encrypted_text_pwd_allowed) |
| HIGH | Kerberos | Accounts restricted to DES Kerberos keys | `(&(\|(sAMAccountType=805306368)(sAMAccountType=805306369))(!(userAccountControl:1.2.840.113556.1.4.803:=2))(userAccountControl:1.2.840.113556.1.4.803:=2097152))` | [uac.USE_DES_KEY_ONLY](#uac-use_des_key_only) |
| HIGH | Kerberos | Accounts that allow DES encryption types | `(&(!(userAccountControl:1.2.840.113556.1.4.803:=2))(msDS-SupportedEncryptionTypes:1.2.840.113556.1.4.804:=3))` | [enc.DES_CBC_MD5](#enc-des_cbc_md5) |
| MEDIUM | Kerberos | Accounts that allow RC4 but no AES | `(&(!(userAccountControl:1.2.840.113556.1.4.803:=2))(msDS-SupportedEncryptionTypes:1.2.840.113556.1.4.803:=4)(!(msDS-SupportedEncryptionTypes:1.2.840.113556.1.4.804:=24)))` | [enc.RC4_HMAC](#enc-rc4_hmac) |
| HIGH | Delegation | Non-DC accounts trusted for unconstrained delegation | `(&(!(userAccountControl:1.2.840.113556.1.4.803:=2))(userAccountControl:1.2.840.113556.1.4.803:=524288)(!(userAccountControl:1.2.840.113556.1.4.803:=8192)))` | [uac.TRUSTED_FOR_DELEGATION](#uac-trusted_for_delegation) |
| MEDIUM | Delegation | Accounts with constrained delegation and protocol transition | `(&(!(userAccountControl:1.2.840.113556.1.4.803:=2))(userAccountControl:1.2.840.113556.1.4.803:=16777216))` | [uac.TRUSTED_TO_AUTH_FOR_DELEGATION](#uac-trusted_to_auth_for_delegation) |
| LOW | Delegation | Accounts with constrained delegation targets (review the targets) | `(&(!(userAccountControl:1.2.840.113556.1.4.803:=2))(msDS-AllowedToDelegateTo=*)(!(userAccountControl:1.2.840.113556.1.4.803:=16777216)))` | - |
| MEDIUM | Delegation | Objects with resource-based constrained delegation (RBCD) configured | `(msDS-AllowedToActOnBehalfOfOtherIdentity=*)` | - |
| HIGH | Kerberos | Privileged users with SPNs (Kerberoastable admins) | `(&(sAMAccountType=805306368)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(servicePrincipalName=*)(adminCount=1)(!(sAMAccountName=krbtgt)))` | [enc.RC4_HMAC](#enc-rc4_hmac) |
| MEDIUM | Kerberos | User accounts with SPNs (Kerberoastable) | `(&(sAMAccountType=805306368)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(servicePrincipalName=*)(!(adminCount=1))(!(sAMAccountName=krbtgt)))` | [enc.RC4_HMAC](#enc-rc4_hmac) |
| HIGH | Privileged | Privileged accounts whose password never expires | `(&(sAMAccountType=805306368)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(adminCount=1)(userAccountControl:1.2.840.113556.1.4.803:=65536))` | [uac.DONT_EXPIRE_PASSWORD](#uac-dont_expire_password) |
| MEDIUM | Accounts | Enabled users whose password never expires | `(&(sAMAccountType=805306368)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(!(adminCount=1))(userAccountControl:1.2.840.113556.1.4.803:=65536))` | [uac.DONT_EXPIRE_PASSWORD](#uac-dont_expire_password) |
| MEDIUM | Privileged | Privileged accounts that can be delegated | `(&(sAMAccountType=805306368)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(adminCount=1)(!(userAccountControl:1.2.840.113556.1.4.803:=1048576))(!(sAMAccountName=krbtgt)))` | [uac.NOT_DELEGATED](#uac-not_delegated) |
| MEDIUM | Accounts | Objects with sIDHistory | `(sIDHistory=*)` | [trust.TREAT_AS_EXTERNAL](#trust-treat_as_external) |
| HIGH | Accounts | Accounts with a value in userPassword / unixUserPassword | `(\|(userPassword=*)(unixUserPassword=*))` | [dsh.9](#dsh-9) |
| HIGH | Accounts | Computer accounts marked as DC outside the Domain Controllers OU | `(&(sAMAccountType=805306369)(userAccountControl:1.2.840.113556.1.4.803:=8192))` | [uac.SERVER_TRUST_ACCOUNT](#uac-server_trust_account) |
| MEDIUM | Computers | Enabled computers with an unsupported operating system | `(&(sAMAccountType=805306369)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(\|(operatingSystem=*XP*)(operatingSystem=*Vista*)(operatingSystem=*Windows 7*)(operatingSystem=*Windows 8*)(operatingSystem=*2000*)(operatingSystem=*2003*)(operatingSystem=*2008*)(operatingSystem=*2012*)))` | - |
| LOW | Hygiene | Enabled users not logged on for 180+ days | `(&(sAMAccountType=805306368)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(lastLogonTimestamp<={FILETIME-180}))` | [time.lastLogonTimestamp](#time-lastlogontimestamp) |
| LOW | Hygiene | Enabled users whose password is older than 1 year | `(&(sAMAccountType=805306368)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(pwdLastSet>=1)(pwdLastSet<={FILETIME-365}))` | [time.pwdLastSet](#time-pwdlastset) |

Checks from the domain policy, the krbtgt account, the trusts and the forest settings:

| Risk | Check |
|---|---|
| MEDIUM | `ms-DS-MachineAccountQuota` above 0 (any user can create computer accounts) |
| MEDIUM | Account lockout threshold 0 |
| LOW / MEDIUM | Minimum password length below 14 / below 8 |
| MEDIUM | krbtgt password older than 180 days |
| MEDIUM | AD Recycle Bin not enabled |
| LOW | Tombstone lifetime below 180 days |
| LOW | Domain functional level below Windows Server 2016 |
| per switch | Any dSHeuristics switch with a MEDIUM or HIGH value ([dSHeuristics](#sec-dsh)) |
| HIGH | External trust without SID filtering ([QUARANTINED_DOMAIN](#trust-quarantined_domain)) |
| MEDIUM | Forest trust accepting SID history ([TREAT_AS_EXTERNAL](#trust-treat_as_external)) |
| HIGH | TGT delegation enabled across a trust ([CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION](#trust-cross_organization_enable_tgt_delegation)) |
| MEDIUM | Trust using RC4 only ([USES_RC4_ENCRYPTION](#trust-uses_rc4_encryption)) |
| INFO | Outbound trust without selective authentication ([CROSS_ORGANIZATION](#trust-cross_organization)) |
| HIGH / MEDIUM | Sensitive attribute readable by a broad group ([attribute exposure](#exp-sensitive)) |
| MEDIUM / LOW | Custom attribute that may hold secrets, not confidential ([confidential bit](#exp-confidential)) |
| MEDIUM / HIGH | Authenticated Users / Everyone / Anonymous in Pre-Windows 2000 Compatible Access ([details](#exp-prewin2000)) |
| MEDIUM | description or info that looks like a password ([details](#exp-description)) |
| HIGH | gMSA password retrievable by a broad group ([details](#exp-sensitive)) |
| MEDIUM | Audit Directory Service Changes not enabled in the DC GPOs ([details](#exp-audit)) |

---

Copyright (c) 2026 Jinish Kunjilikkattil. Released under the MIT License. See LICENSE for details.  
ADInternals Lens by Jinish Kunjilikkattil - https://adinternalshub.com/

*Generated by ADLens.exe 1.2.0. Sources: [MS-ADTS] (dSHeuristics, flag tables), [MS-KILE] (encryption types), Microsoft Learn and KB articles named in each entry.*
