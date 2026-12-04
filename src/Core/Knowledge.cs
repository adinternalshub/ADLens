// ADLens - Knowledge.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
// The knowledge base behind the explain panels, the Risk Scan recommendations and docs/REFERENCE.md.
// One entry per switch, flag and time attribute: what it is, what it changes, impact, when it is changed, recommendation.
using System;
using System.Collections.Generic;

namespace ADLens.Core
{
    public sealed class KbEntry
    {
        public string Key { get; set; }          // e.g. "uac.DONT_REQ_PREAUTH", "dsh.7", "time.pwdLastSet"
        public string What { get; set; }
        public string Changes { get; set; }
        public string Impact { get; set; }
        public string WhenChanged { get; set; }
        public string Recommendation { get; set; }
        public string Anchor { get { return Key.Replace('.', '-').ToLowerInvariant(); } }
    }

    public sealed class KbIntro
    {
        public string Key { get; set; }          // "uac", "enc", "sf", "sys", "trust", "dsh", "time", "repl"
        public string Title { get; set; }
        public string Attribute { get; set; }
        public string Body { get; set; }
        public string Read { get; set; }
        public string Write { get; set; }
    }

    public static class Knowledge
    {
        private static readonly Dictionary<string, KbEntry> Map = new Dictionary<string, KbEntry>(StringComparer.OrdinalIgnoreCase);
        public static readonly List<KbIntro> Intros = new List<KbIntro>();

        public static KbEntry Get(string key) { KbEntry e; return key != null && Map.TryGetValue(key, out e) ? e : null; }
        public static KbEntry ForFlag(string setId, string name) { return Get(Prefix(setId) + "." + name); }
        public static KbEntry ForSwitch(int position) { return Get("dsh." + position); }
        public static KbIntro Intro(string key) { return Intros.Find(i => Text.Same(i.Key, key)); }

        public static string Prefix(string setId)
        {
            switch (setId) { case "uac": return "uac"; case "enctypes": return "enc"; case "searchflags": return "sf"; case "systemflags": return "sys"; case "trust": return "trust"; default: return setId; }
        }

        /// <summary>Plain-text block for the explain panels.</summary>
        public static string Format(KbEntry e)
        {
            if (e == null) return "";
            return "What it is: " + e.What + "\nWhat it changes: " + e.Changes + "\nImpact: " + e.Impact +
                   "\nWhen admins change it: " + e.WhenChanged + "\nRecommendation: " + e.Recommendation;
        }

        private static void K(string key, string what, string changes, string impact, string when, string rec)
        {
            Map[key] = new KbEntry { Key = key, What = what, Changes = changes, Impact = impact, WhenChanged = when, Recommendation = rec };
        }

        private static void I(string key, string title, string attribute, string body, string read, string write)
        {
            Intros.Add(new KbIntro { Key = key, Title = title, Attribute = attribute, Body = body, Read = read, Write = write });
        }

        static Knowledge()
        {
            Repl(); Dsh(); Uac(); Enc(); Sf(); Sys(); Trust(); Time(); Exp();
        }

        // =============================================================================================== replication
        private static void Repl()
        {
            I("repl", "Replication metadata (Replication Time Machine)", "msDS-ReplAttributeMetaData, msDS-ReplValueMetaData",
              "Every time an attribute is written, the DC that accepts the write (the originating DC) stamps it with four values: a version number " +
              "(1 for the first write, +1 for every later write), the originating time, the originating DC's invocation ID and the originating USN " +
              "(that DC's own change counter). Every other DC that receives the change keeps the same stamp and adds its own local USN. " +
              "When two DCs change the same attribute before they replicate, the higher version wins; if the versions are equal the later time wins; " +
              "if the times are also equal the higher invocation ID wins. Linked attributes such as member, manager or msDS-AllowedToActOnBehalfOfOtherIdentity " +
              "use Linked Value Replication (forest level 2003 and later): every single value has its own stamp, a creation time and, when removed, a deletion time. " +
              "A removed value stays visible in the metadata until the tombstone lifetime ends. Values added before Linked Value Replication was enabled are 'legacy' " +
              "values without their own stamp. The stamp tells you where and when a change was made; it does not record who made it - for that you need the " +
              "Security log of the originating DC.",
              "repadmin /showobjmeta <dc> \"<dn>\"   or   Get-ADReplicationAttributeMetadata -Object \"<dn>\" -Server <dc> -ShowAllLinkedValues",
              "Constructed (read-only). Written by the DC itself with every change; nobody can edit it.");
        }

        // =============================================================================================== attribute exposure
        private static void Exp()
        {
            I("exp", "Attribute exposure - who can read which attribute", "every attributeSchema object; nTSecurityDescriptor of the domain, OUs and containers; defaultSecurityDescriptor",
              "Whether an account can read an attribute is decided by the permissions (the DACL) on the object, most of them inherited from the OUs above it and from the " +
              "default permissions every new object gets from its class (defaultSecurityDescriptor). A permission can name one attribute, a property set (a group of " +
              "attributes such as Personal Information), or 'all properties'. Most attributes are readable by every user: a new domain gives Authenticated Users read access " +
              "to the common property sets, and gives Pre-Windows 2000 Compatible Access (which contains Authenticated Users by default) 'read all properties' on users, groups " +
              "and inetOrgPerson objects. Attributes marked confidential (searchFlags bit 0x80, Windows Server 2003 SP1 and later) are the exception: reading them also needs the " +
              "control access right on the attribute or 'all extended rights'. LAPS and BitLocker attributes are confidential, so the real risk is someone granting 'all extended " +
              "rights' or full control on an OU to a broad group. ADLens reads every attribute of the schema and the permissions of the domain, keeps the entries of broad groups " +
              "(Everyone, Authenticated Users, Domain Users, Domain Computers, Pre-Windows 2000 Compatible Access, Anonymous) and works out who can read what. It also counts, without " +
              "reading the values, on how many objects the scanning account can read each sensitive attribute.",
              "ADLens.exe exposure --all     or     dsacls \"OU=Workstations,DC=contoso,DC=com\"",
              "Permissions: Active Directory Users and Computers > Advanced Features > object > Security. Confidential bit: Schema Admins (searchFlags).");
            K("exp.sensitive", "An attribute that holds a secret or something close to it: LAPS and BitLocker recovery passwords, gMSA passwords, TPM owner information, passwords written to userPassword/unixUserPassword, encrypted credential-roaming keys.",
              "Whoever can read it gets the secret: local admin on a computer (LAPS), the key to an encrypted disk (BitLocker), a service account logon (gMSA).",
              "One wrong permission on an OU - typically 'All extended rights' or full control given to Domain Users or Authenticated Users - exposes every computer below it.",
              "Help-desk delegation done with the Delegation Wizard or a quick 'full control' to fix a problem; LAPS read rights given to a large group.",
              "Grant read (and control access for confidential attributes) only to the small group that needs it, on the OUs where it is needed. Review with dsacls or ADLens.exe exposure --attr <name>.");
            K("exp.confidential", "searchFlags bit 0x80 (CONFIDENTIAL). On a confidential attribute, read property alone is not enough: the reader also needs control access on the attribute or 'all extended rights'.",
              "Accounts with 'read all properties' (including Pre-Windows 2000 Compatible Access) stop seeing the attribute.",
              "The simplest protection for a custom attribute that stores something secret. Base-schema attributes cannot be made confidential.",
              "When an application adds an attribute for passwords, PINs, keys or tokens.",
              "Set the bit on custom attributes that hold secrets (Schema Admins, test first) and grant control access only to the application's account.");
            K("exp.prewin2000", "Pre-Windows 2000 Compatible Access is a built-in group that has 'read all properties' on users, groups and inetOrgPerson objects (and list rights on the domain). By default it contains Authenticated Users; on old upgraded domains it can also contain Everyone or Anonymous Logon.",
              "Every member can read nearly everything about every user and group, including replication metadata (when each attribute and password last changed, group membership history).",
              "With Authenticated Users inside, every account - including a phished user or a compromised workstation - can map the directory. With Anonymous Logon or Everyone, people who never logged on can too (if anonymous LDAP is allowed).",
              "Domains that once supported Windows NT 4.0 servers or RAS, and some old NAS and RADIUS appliances that query AD anonymously.",
              "Remove Anonymous Logon and Everyone now. Remove Authenticated Users after testing old applications; give them read access in another way if needed.");
            K("exp.rating", "How ADLens rates an exposed sensitive attribute, in two stages. Stage 1, the condition: the permissions let a broad group read it. Stage 2, the validated impact: ADLens counts how many objects hold a value the scanning account can see (presence filter, values never requested).",
              "HIGH needs both: a secret that is populated and readable by a broad group. Readable but empty is LOW (configuration review). Readable but not provable from this account is 'manual validation required' (MEDIUM for a HIGH secret, otherwise LOW).",
              "Scan as a normal account: then an empty count proves that nothing is disclosed, and a non-zero count proves the leak. An admin account sees every value, so it can only prove 'populated' or 'empty'.",
              "Every exposure scan; and when a finding needs to be explained to a reviewer.",
              "Treat 'Populated' findings first, then 'Manual validation required', then the LOW configuration reviews.");
            K("exp.dcsync", "DCSync: asking a DC to replicate secrets. It needs DS-Replication-Get-Changes {1131f6aa-9c07-11d1-f79f-00c04fc2dcd2} and DS-Replication-Get-Changes-All {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2} on the domain head (or all extended rights / full control there).",
              "The holder can read every password hash, including krbtgt's, from any DC without logging on to it.",
              "ADLens resolves the replication GUIDs on the domain head explicitly and lists every holder outside the defaults (Domain Controllers, Enterprise DCs, RODCs, Administrators, Domain/Enterprise Admins). GenericRead and other extended rights are never treated as DCSync.",
              "Directory sync accounts (Entra Connect), some backup and identity products; attackers add it for persistence.",
              "Keep the list to the documented sync account. Remove anything else after checking its owner.");
            K("exp.description", "description and info (notes) are free-text attributes that every user can read.",
              "Nothing - but people write passwords there (\"temp password Welcome1\", \"svc pwd ...\").",
              "Any user can read those passwords with a simple LDAP query; attackers search for them first.",
              "Help desks and scripts that record the initial password of a new account.",
              "Remove the text and reset the password. Use a password manager or LAPS instead.");
            K("exp.audit", "Advanced Audit Policy > DS Access > Audit Directory Service Changes (and Account Management > User / Security Group Management) on the domain controllers.",
              "The originating DC writes event 5136 (attribute changed, with old and new value) and 4720-4767 (user and group changes) with the account that made the change.",
              "Replication metadata says where and when; only these events say who. Without them, the 'who did it' question has no answer.",
              "Usually enabled in the Default Domain Controllers Policy or a security baseline GPO; often missing in older domains.",
              "Enable them in a GPO linked to the Domain Controllers OU, and add a SACL (Everyone, Write all properties) on the OUs you want 5136 for. Forward the events to a SIEM - attackers clear local logs.");
        }

        // =============================================================================================== dSHeuristics
        private static void Dsh()
        {
            I("dsh", "dSHeuristics - the forest's hidden switches", "dSHeuristics on CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,<forest root>",
              "dSHeuristics is a single Unicode string. Each character position is an independent switch for the whole forest: every DC in every domain " +
              "reads it, and a change replicates through the configuration partition and takes effect without a restart. By default the attribute does not " +
              "exist and every switch is '0'. The order of the characters is fixed; to set position 7 you must also write positions 1 to 6. Every 10th " +
              "character is a check character that must equal the position divided by ten ('1' at position 10, '2' at 20, '3' at 30); DCs reject a value " +
              "with a wrong check character. When you change one switch, keep every other character exactly as it is. The positions are documented in " +
              "[MS-ADTS] 6.1.1.2.4.1.2.",
              "Get-ADObject \"CN=Directory Service,CN=Windows NT,CN=Services,$((Get-ADRootDSE).configurationNamingContext)\" -Properties dSHeuristics",
              "Enterprise Admins only. Use 'ADLens.exe switch plan' to build the full new string with its rollback, test in a lab, then run Set-ADObject.");

            K("dsh.1", "Ambiguous Name Resolution (ANR) normally splits a search like 'John Smith' into givenName=John* AND sn=Smith*. Setting this character to 1 turns off that 'First Last' split.",
              "ANR searches (Outlook address book, 'Find Users' dialog, LDAP filters with anr=) no longer try the first-name / last-name combination.",
              "Fewer and more predictable ANR results. Users who type 'First Last' may get no match.",
              "Organisations where names are always typed 'Last First', or where ANR returns too many ambiguous matches.",
              "Leave the default unless the address book team asks for it.");
            K("dsh.2", "Same as position 1, but turns off the 'Last First' split (sn=John* AND givenName=Smith*).",
              "ANR no longer tries the last-name / first-name combination.",
              "Searches typed 'Last First' may no longer match.", "Organisations where names are always typed 'First Last'.", "Leave the default.");
            K("dsh.3", "List Object mode. When it is 1, DCs evaluate the LIST_OBJECT (LO) right, so an object can be hidden from users who have List Contents on the parent but no LO on the object.",
              "Every search does an extra access check per object; delegated ACLs can now hide individual objects.",
              "Allows real object hiding (for example in multi-tenant or hosting directories) but costs search performance and makes ACL design harder. A wrong ACL can hide objects that applications need.",
              "Hosting and multi-tenant designs that must hide one tenant's objects from another.",
              "Keep it off unless you have a designed and tested object-hiding model.");
            K("dsh.4", "'Nickname snap' for MAPI clients: if an ANR string exactly matches the MAPI nickname of exactly one object, that object is returned and the rest of ANR is skipped.",
              "MAPI (Exchange address book) ANR resolution only; LDAP is not affected.", "Faster, exact address-book resolution by alias.", "Exchange environments that want alias-first resolution.", "Leave the default.");
            K("dsh.5", "Makes every LDAP modify behave as if the client sent the 'permissive modify' control.",
              "Adding a value that already exists, or deleting a value that does not exist, no longer returns an error.",
              "Old scripts stop failing on duplicates, but real mistakes are also hidden.", "Legacy applications that expect permissive modify and cannot send the control.",
              "Keep it off; modern tools send the control themselves when they need it.");
            K("dsh.6", "Controls whether LDAP error messages include DSIDs - internal codes such as 'DSID-0C090D3E' that point to the place in the DC's code where the error happened.",
              "0: always shown. 1: hidden for name errors (where different DSIDs could reveal that a hidden object exists). 2 or higher: never shown.",
              "Hiding DSIDs leaks less information but makes troubleshooting with Microsoft harder.", "Together with List Object mode, so that error codes cannot reveal hidden objects.",
              "Leave 0, or use 1 if you use List Object mode.");
            K("dsh.7", "Allows anonymous (unauthenticated) LDAP operations beyond reading rootDSE and binding. Only the value '2' allows them; since Windows Server 2003 they are blocked by default.",
              "Anonymous clients can search and read whatever the ACLs grant to ANONYMOUS LOGON (and to Everyone, if the 'Pre-Windows 2000 Compatible Access' group contains Anonymous).",
              "HIGH risk: anyone on the network can enumerate users, groups and computers without an account - the classic first step of an attack.",
              "Very old printers, scanners, UNIX or Java applications that only know anonymous bind.",
              "Keep it blocked. Give legacy systems a service account. If it is '2', find the client (LDAP Interface Events, event 2889/1644) and fix it.");
            K("dsh.8", "Allows anonymous calls to the NSPI interface - the RPC address book interface used by older Exchange and Outlook clients.",
              "Unauthenticated clients can bind to NSPI and browse the address book.", "HIGH risk: anonymous address-book enumeration.", "Very old Exchange / MAPI integrations.", "Keep it off.");
            K("dsh.9", "fUserPwdSupport. In AD DS, userPassword is normally an ordinary attribute. With '1' a write to userPassword sets the real account password, like unicodePwd (an encrypted connection is required).",
              "LDAP clients can change passwords through userPassword.",
              "Useful for non-Windows LDAP applications. The bigger risk is the opposite case: with the default, some applications store passwords in userPassword as ordinary readable text. The Risk Scan reports accounts that have userPassword set.",
              "Integrating LDAP applications that only know the userPassword attribute.",
              "Leave the default and make sure no account stores a password in userPassword.");
            K("dsh.10", "Check character for the first ten positions. It must be '1' when the string is 10 or more characters long.", "Nothing by itself; DCs use it to reject a badly built string.",
              "A wrong value makes the whole write fail (constraint violation).", "Never by hand - ADLens sets it automatically in a change plan.", "Never edit it directly.");
            K("dsh.11", "Allows a client to supply its own objectGUID when it creates an object (AD DS only).",
              "Add operations may include objectGUID instead of letting the DC generate it.", "Needed by some migration and restore tools; a careless tool can create GUID collisions.",
              "During migrations or restores that must keep the original GUIDs.", "Enable only for the migration window, then set it back to 0.");
            K("dsh.12", "Turns off security descriptor standardisation. Normally the DC stores ACEs in canonical order (explicit deny, explicit allow, inherited ...).",
              "Security descriptors are stored exactly as the client wrote them.", "Non-canonical ACLs can grant or deny access in unexpected ways, and the ACL editor warns about them.",
              "Very rare applications that depend on a specific ACE order.", "Keep it off.");
            K("dsh.13", "AD LDS only: allows password set and change over an unencrypted connection.", "AD LDS accepts password operations on plain LDAP (port 389 without signing and sealing).",
              "HIGH risk in AD LDS: passwords travel in clear text. No effect in AD DS.", "Lab AD LDS instances without certificates.", "Keep it off; use LDAPS or an encrypted bind.");
            K("dsh.14", "When an identical security descriptor is written again, skip the work item that re-propagates inherited ACEs to all child objects.",
              "No-change writes to nTSecurityDescriptor no longer trigger the SD propagator.", "Less DC load when scripts rewrite the same ACL on large OUs.",
              "Environments where scripts or tools repeatedly rewrite identical ACLs and cause propagation storms.", "Usually safe; leave the default unless you see SD propagator load.");
            K("dsh.15", "Makes ANR searches use cardinality estimates, like all other searches, to choose the best index.", "Only the query optimiser's plan for ANR searches.",
              "Can speed up slow ANR searches in large directories.", "Large directories with slow address-book searches, on Microsoft's advice.", "Leave the default.");
            K("dsh.16", "dwAdminSDExMask: a hex digit that removes groups from AdminSDHolder protection. 1 = Account Operators, 2 = Server Operators, 4 = Print Operators, 8 = Backup Operators (add the numbers: 5 = Account + Print).",
              "SDProp (every 60 minutes) stops stamping the AdminSDHolder ACL on members of the excluded groups, and stops turning off their inheritance.",
              "MEDIUM risk: members of these powerful groups lose their protection - delegated rights on their OU now apply to them, so a helpdesk with rights on the OU can take them over.",
              "Organisations that delegate management of these groups' members and fight with AdminSDHolder resetting the ACLs.",
              "Keep 0. Better: empty these operator groups (Microsoft recommends they stay empty) and delegate with custom groups.");
            K("dsh.17", "Changes how the constructed attribute msDS-KeyVersionNumber (the Kerberos key version number, 'kvno') is calculated, to emulate Windows 2000 DCs.",
              "The kvno value that clients read through LDAP.", "Only matters for old Kerberos interoperability, such as keytab-based services that expect Windows 2000 behaviour.",
              "Legacy UNIX / MIT Kerberos integrations, on vendor advice.", "Leave the default.");
            K("dsh.18", "Windows Server 2008 and later DCs cap the LDAP query policy values (MaxPageSize, MaxValRange ...) at built-in upper limits. This switch removes the caps.",
              "Policy values above the built-in limits are used instead of being ignored.", "MEDIUM risk: very large limits let a single client query use a lot of DC memory and CPU (denial of service).",
              "Rare applications that need result pages larger than the caps.", "Keep it off; fix the application to use paging.");
            K("dsh.19", "Delays index creation after a change to searchFlags until an administrator triggers schemaUpdateNow, the DC restarts, or a delay passes.",
              "When new indexes are built.", "Lets you build large indexes in a maintenance window instead of right after the schema change.",
              "Very large directories before schema changes that add indexes.", "Use only temporarily around planned schema work.");
            K("dsh.20", "Check character for positions 11-20. It must be '2' when the string is 20 or more characters long.", "Nothing by itself.", "A wrong value makes the write fail.", "Never by hand.", "Never edit it directly.");
            K("dsh.21", "Bit field that turns off the uniqueness checks added in Windows Server 2012 R2 (KB3070083) and 2016: 1 = UPN, 2 = SPN, 4 = SPN alias.",
              "DCs accept duplicate userPrincipalName and/or servicePrincipalName values again.",
              "Duplicate SPNs break Kerberos (the KDC cannot pick the right account) and can let one account capture another service's tickets; duplicate UPNs break sign-in and cloud sync. SPN bits are HIGH risk.",
              "Temporarily, when an old application or migration writes duplicates and cannot be changed yet.",
              "Keep 0. Find existing duplicates with 'setspn -X -F' and remove them.");
            K("dsh.22", "Minimum version of the DRS GetNCChanges request message (two hex digits) that a DC will send or accept during replication.",
              "DCs refuse replication requests in older message versions.", "Hardening option; a too-high value stops replication with DCs that use older message versions.",
              "Only on Microsoft guidance for a specific security fix.", "Leave 00.");
            K("dsh.24", "Minimum version of the DRS GetNCChanges reply message (two hex digits) that a DC will send or accept.",
              "DCs refuse replication replies in older message versions.", "A too-high value stops replication with older DCs.", "Only on Microsoft guidance.", "Leave 00.");
            K("dsh.26", "Builds the MAPI address-book hierarchy from the V1 attributes only (ignores addressBookRoots2 and templateRoots2).", "Which address lists Exchange / Outlook clients see.",
              "Only affects Exchange address book views.", "Exchange troubleshooting, on Microsoft advice.", "Leave the default.");
            K("dsh.27", "The constructed attributes tokenGroups and msds-tokenGroupNames* normally return at most MaxValRange values (1500 by default). With this switch they use the MaxValRangeTransitive policy instead.",
              "How many group values an LDAP client can read in one go for a user's token groups.", "Applications that compute group membership see all groups of users who are in very many groups.",
              "Users whose transitive group count is above the limit and an application that reads tokenGroups gets incomplete results.", "Enable only if an application is affected.");
            K("dsh.28", "AttributeAuthorizationOnLDAPAdd - part of the November 2021 hardening for CVE-2021-42291 (KB5008383). Controls extra authorization checks when a non-admin user creates an object (for example a computer) with LDAP add and sets sensitive attributes.",
              "The values select disabled, audit or enforced behaviour of the extra checks (see KB5008383 for the exact meaning of each value).",
              "Turning the checks off re-opens a path that let low-privileged users create computer accounts with dangerous attributes.",
              "Only temporarily, when an application breaks after the enforcement update and is being fixed.", "Keep the default (enforced). Do not weaken it permanently.");
            K("dsh.29", "BlockOwnerImplicitRights - the second part of the CVE-2021-42291 hardening. Limits the implicit rights (such as WRITE_DAC) that the owner of an object gets automatically.",
              "Whether the creator/owner of an object (for example a user who joined a computer) keeps implicit rights to change its ACL.",
              "Weakening it lets object owners grant themselves more rights again.", "Only temporarily for broken applications, on Microsoft guidance.", "Keep the default.");
            K("dsh.30", "Check character for positions 21-30. It must be '3' when the string is 30 or more characters long.", "Nothing by itself.", "A wrong value makes the write fail.", "Never by hand.", "Never edit it directly.");
            K("dsh.31", "Windows Server 2025: DCs only allow LDAP search, modify and add of confidential attributes (searchFlags fCONFIDENTIAL, for example legacy LAPS ms-Mcs-AdmPwd or BitLocker recovery data) over an encrypted connection. This bit field turns the requirement off: 1 = search, 2 = modify, 4 = add.",
              "Unencrypted LDAP clients can read or write confidential attributes again; DCs log events 3076-3078 at start-up.",
              "HIGH risk: secrets such as local administrator passwords can travel over the network without encryption.",
              "Temporarily, for old LDAP clients that cannot encrypt (for example ldifde without /h) until they are fixed.",
              "Keep 0. Fix the client (use LDAP signing and sealing or LDAPS).");
        }

        // =============================================================================================== userAccountControl
        private static void Uac()
        {
            I("uac", "userAccountControl - account behaviour flags", "userAccountControl on users, computers and trust accounts",
              "A 32-bit number in which each bit switches one account behaviour on or off. ADUC shows some of the bits as check boxes ('Password never expires', " +
              "'Account is disabled', 'Trust this computer for delegation' ...); the directory stores only the sum of the bits. Every account has exactly one account-type " +
              "bit (NORMAL_ACCOUNT, WORKSTATION_TRUST_ACCOUNT, SERVER_TRUST_ACCOUNT or INTERDOMAIN_TRUST_ACCOUNT). Some bits are not really stored here: lockout and " +
              "'password expired' are computed (read msDS-User-Account-Control-Computed), and 'user cannot change password' is an ACL. To find every account with one bit, " +
              "use the bitwise matching rule: (userAccountControl:1.2.840.113556.1.4.803:=<bit value>).",
              "Get-ADUser <name> -Properties userAccountControl,'msDS-User-Account-Control-Computed'",
              "Set-ADAccountControl (one parameter per bit), Set-ADUser, or ADUC. Writing the number directly is possible but easy to get wrong.");
            K("uac.SCRIPT", "Legacy flag meaning 'a logon script runs'.", "Nothing today - the logon script comes from the scriptPath attribute or Group Policy.", "None.", "Never; some old tools set it.", "Ignore it; check scriptPath instead.");
            K("uac.ACCOUNTDISABLE", "The account is disabled.", "Nobody can log on with the account; existing Kerberos tickets keep working until they expire (up to 10 hours by default).",
              "Disabled accounts still hold group memberships, SPNs and delegation rights, and can be re-enabled by anyone with the right permission.",
              "Leavers, unused service accounts, accounts kept for audit.", "Disable, then remove privileged memberships and delete after the retention period.");
            K("uac.HOMEDIR_REQUIRED", "Legacy flag meaning 'a home directory is required'.", "Nothing enforced today.", "None.", "Never.", "Ignore it.");
            K("uac.LOCKOUT", "Legacy lockout bit. Since Windows 2000 the real lockout state is computed from lockoutTime and the lockout policy.",
              "Writing it has no effect; reading it from userAccountControl is unreliable.", "None, but tools that read this bit report wrong lockout states.",
              "Never.", "Read msDS-User-Account-Control-Computed or lockoutTime instead.");
            K("uac.PASSWD_NOTREQD", "Password not required: the password policy is not checked when the password is set, so the account may have an empty password.",
              "An administrator (or a tool) can set a blank password even if the policy needs 14 characters.",
              "HIGH risk: accounts with this flag may have an empty password and can be logged on to without one. Often left behind by provisioning tools and migrations.",
              "Some provisioning tools create accounts with it and forget to clear it; old migrations.",
              "Clear the flag (Set-ADAccountControl <name> -PasswordNotRequired $false) and make sure a strong password is set.");
            K("uac.PASSWD_CANT_CHANGE", "'User cannot change password'. Not stored in userAccountControl: it is a Deny ACE for the 'Change Password' right for SELF and Everyone on the account.",
              "The user cannot change their own password; admins can still reset it.", "Service accounts with this setting often also never change their password.",
              "Shared or service accounts whose password is managed by an admin.", "Prefer gMSA for services; set it through ADUC or Set-ADUser -CannotChangePassword.");
            K("uac.ENCRYPTED_TEXT_PWD_ALLOWED", "Store password using reversible encryption.",
              "At the next password change the DC also stores the password in a form that can be decrypted.",
              "HIGH risk: anyone who can replicate secrets (DCSync) or read a DC backup gets the clear-text password.",
              "Very old protocols that need the clear password on the DC (CHAP for RAS/IAS, Digest authentication in IIS).",
              "Clear the flag (Set-ADAccountControl <name> -AllowReversiblePasswordEncryption $false) and reset the password, because the stored copy stays until the next change.");
            K("uac.TEMP_DUPLICATE_ACCOUNT", "Windows NT 4 era 'local user account' for a user from another domain.", "Nothing in modern domains.", "None.", "Never.", "Ignore it.");
            K("uac.NORMAL_ACCOUNT", "Account type: a normal user account (512).", "Marks the object as a user account that can log on interactively and over the network.", "Base value of almost every user (512 = enabled user, 514 = disabled user).", "Set automatically at creation.", "Do not change.");
            K("uac.INTERDOMAIN_TRUST_ACCOUNT", "Account type: a trust account. For each trust, the trusted domain holds a user object called <TRUSTING-DOMAIN>$ with this flag.",
              "Used by the DCs to authenticate the trust.", "Its password is the trust password; it is changed automatically.", "Created and changed by the trust itself.", "Do not touch it; manage the trust with netdom or the Domains and Trusts console.");
            K("uac.WORKSTATION_TRUST_ACCOUNT", "Account type: a computer account of a member workstation or server (4096).", "The computer authenticates to the domain with this account.",
              "Normal value for joined computers (4096). Combined with other bits (delegation) it becomes interesting for attackers.", "Set at domain join.", "Do not change.");
            K("uac.SERVER_TRUST_ACCOUNT", "Account type: the computer account of a writable domain controller (8192).", "Marks a DC; DCs replicate secrets and are trusted for delegation.",
              "Only real DCs should have it. Setting it on a normal computer is an attack technique (it makes the computer look like a DC).", "Set by DC promotion.",
              "Alert if a computer outside the Domain Controllers OU has this bit.");
            K("uac.DONT_EXPIRE_PASSWORD", "Password never expires.", "The maximum password age policy does not apply to the account.",
              "MEDIUM risk: old passwords stay valid for years, especially on service and admin accounts; a cracked or leaked password never becomes useless.",
              "Service accounts whose password change would break applications; break-glass accounts; organisations following NIST guidance with other controls.",
              "Use gMSA for services. For people, either keep expiry or use strong passwords with MFA and leaked-password checks. Review privileged accounts with this flag first.");
            K("uac.MNS_LOGON_ACCOUNT", "Majority Node Set logon account (old Windows cluster feature).", "Nothing in modern clusters.", "None.", "Never.", "Ignore it.");
            K("uac.SMARTCARD_REQUIRED", "Smart card is required for interactive logon.",
              "Interactive logon needs a smart card or Windows Hello for Business; when the flag is set, AD gives the account a random password.",
              "Stronger logon, but the hidden NT hash still exists and works for NTLM; at domain level 2016+ it can be rolled automatically (msDS-ExpirePasswordsOnSmartCardOnlyAccounts).",
              "Admin accounts and high-value users with smart cards.", "Good practice for admins; enable automatic hash rolling at domain level 2016+.");
            K("uac.TRUSTED_FOR_DELEGATION", "Unconstrained Kerberos delegation ('Trust this computer for delegation to any service').",
              "Every user who authenticates to a service on this account sends a copy of their TGT, which stays in the server's memory.",
              "HIGH risk on anything except DCs: whoever controls the server can reuse the TGT of every visitor - including Domain Admins - and can force DCs to connect (printer bug / coercion) to steal a DC's TGT.",
              "Old applications that needed delegation before constrained delegation existed. DCs have it by design.",
              "Move to constrained or resource-based delegation (Set-ADAccountControl <name> -TrustedForDelegation $false). Mark admins 'Account is sensitive and cannot be delegated' and add them to Protected Users.");
            K("uac.NOT_DELEGATED", "'Account is sensitive and cannot be delegated'.", "The KDC never issues forwardable tickets for this account, so no service can impersonate it with delegation.",
              "Protects admins against delegation abuse. Can break applications that really need to delegate this user.", "Admin and other high-value accounts.",
              "Set it on every privileged account (Set-ADAccountControl <name> -AccountNotDelegated $true), or add them to Protected Users.");
            K("uac.USE_DES_KEY_ONLY", "Kerberos may use only DES keys for this account.", "The KDC uses DES for tickets of this account.",
              "HIGH risk: DES is broken and disabled by default since Windows 7 / Server 2008 R2 - the account either fails Kerberos or forces weak crypto.",
              "Very old UNIX / MIT Kerberos interop from the early 2000s.", "Clear it (Set-ADAccountControl <name> -UseDESKeyOnly $false), reset the password and use AES.");
            K("uac.DONT_REQ_PREAUTH", "Kerberos pre-authentication is not required.",
              "The KDC answers an AS-REQ for this account without proof that the client knows the password.",
              "HIGH risk: anyone can request a ticket for the account and crack its password offline ('AS-REP roasting') - no logon, no lockout.",
              "Very old Kerberos clients (some UNIX / Java) that cannot do pre-authentication.",
              "Clear it (Set-ADAccountControl <name> -DoesNotRequirePreAuth $false). If a client really needs it, give the account a long random password.");
            K("uac.PASSWORD_EXPIRED", "The password has expired. A computed bit.", "The user must change the password at the next logon.", "None by itself.", "Set by the system.",
              "Read it from msDS-User-Account-Control-Computed; to force a change set pwdLastSet to 0.");
            K("uac.TRUSTED_TO_AUTH_FOR_DELEGATION", "Constrained delegation with protocol transition ('Use any authentication protocol').",
              "The account can get a service ticket to itself for ANY user (S4U2Self) without that user's password, and pass it on to the services listed in msDS-AllowedToDelegateTo.",
              "MEDIUM risk: whoever controls the account can impersonate any user (including admins) to the target services. A target like a DC's CIFS or LDAP service means domain compromise.",
              "Web front-ends that authenticate users with forms or certificates and must reach a back-end with Kerberos.",
              "Keep the target list minimal; never target DC services; protect admins with NOT_DELEGATED / Protected Users. Use Set-ADAccountControl -TrustedToAuthForDelegation $false if not needed.");
            K("uac.PARTIAL_SECRETS_ACCOUNT", "Account type flag of a read-only domain controller (RODC) computer account.", "Marks an RODC; its secrets are limited by the Password Replication Policy.",
              "Only real RODCs should have it.", "Set by RODC promotion.", "Do not change.");
        }

        // =============================================================================================== encryption types
        private static void Enc()
        {
            I("enc", "msDS-SupportedEncryptionTypes - Kerberos encryption types", "msDS-SupportedEncryptionTypes on users, computers, gMSAs and trusts",
              "Tells the KDC which Kerberos encryption types an account can accept for its service tickets and session keys. Computers write their own value " +
              "(from the 'Network security: Configure encryption types allowed for Kerberos' policy). For user service accounts the value is usually empty (0) " +
              "and the KDC then uses its default (the DefaultDomainSupportedEncTypes registry value on the DC). Windows Server 2025 KDCs no longer issue RC4 TGTs, " +
              "and Microsoft is phasing RC4 out - accounts that only support RC4 or DES will break.",
              "Get-ADObject <dn> -Properties 'msDS-SupportedEncryptionTypes'",
              "Set-ADUser / Set-ADComputer <name> -KerberosEncryptionType AES128,AES256, or Set-ADObject -Replace @{'msDS-SupportedEncryptionTypes'=24}. A password reset is needed so the AES keys exist.");
            K("enc.DES_CBC_CRC", "DES encryption with a CRC checksum.", "Allows DES tickets for the account.", "HIGH risk: DES can be broken; disabled by default since Windows 7 / 2008 R2.", "Legacy interop only.", "Remove it.");
            K("enc.DES_CBC_MD5", "DES encryption with an MD5 checksum.", "Allows DES tickets for the account.", "HIGH risk: DES can be broken.", "Legacy interop only.", "Remove it.");
            K("enc.RC4_HMAC", "RC4-HMAC. The key is the account's NT hash.", "Allows RC4 tickets and session keys.",
              "MEDIUM risk: RC4 service tickets are much faster to crack offline (Kerberoasting) and the key equals the NT hash. Microsoft is removing RC4 from Kerberos.",
              "Older systems and applications without AES support; keytabs created with RC4.", "Move to AES-only (value 24) after you confirm the clients support AES; reset the password so AES keys exist.");
            K("enc.AES128_CTS_HMAC_SHA1_96", "AES with a 128-bit key.", "Allows AES-128.", "Secure.", "Default on modern systems.", "Keep it together with AES-256.");
            K("enc.AES256_CTS_HMAC_SHA1_96", "AES with a 256-bit key.", "Allows AES-256.", "Secure; the preferred type.", "Default on modern systems.", "Keep it.");
            K("enc.AES256_CTS_HMAC_SHA1_96_SK", "Request AES-256 session keys even when the service ticket itself uses RC4 (added with the November 2022 Kerberos updates).",
              "The session key is AES even if the ticket is RC4.", "Reduces the weakness of RC4 tickets during migration.", "Transition period for services that still need RC4 tickets.", "Useful while you remove RC4.");
            K("enc.FAST_SUPPORTED", "The account supports Kerberos armoring (FAST).", "The KDC may use armored exchanges with this account.", "Protects pre-authentication data; needed for claims.", "Set by the system on supporting computers.", "No action.");
            K("enc.COMPOUND_IDENTITY_SUPPORTED", "The account supports compound identity (device claims in the ticket).", "Tickets for this service can include the device's groups and claims.", "Used by Dynamic Access Control.", "Enabled by policy on resource servers.", "No action unless you use DAC.");
            K("enc.CLAIMS_SUPPORTED", "The account supports claims.", "Tickets can include user claims.", "Used by Dynamic Access Control.", "Enabled by policy.", "No action unless you use DAC.");
            K("enc.RESOURCE_SID_COMPRESSION_DISABLED", "Resource SID compression is turned off for tickets to this service.", "The PAC lists every resource-group SID in full.", "Bigger tickets; needed by a few old services that cannot read compressed PACs.", "Compatibility issues with old services.", "Leave off unless a service needs it.");
        }

        // =============================================================================================== searchFlags
        private static void Sf()
        {
            I("sf", "searchFlags - how the directory treats a schema attribute", "searchFlags on attributeSchema objects in the schema partition",
              "Each attribute in the schema has a searchFlags value. It decides whether the attribute is indexed, part of ANR, kept on deleted objects, " +
              "confidential, audited, and whether it replicates to RODCs. Changing it is a schema change: it replicates to every DC in the forest and some changes " +
              "(such as new indexes) cause work on every DC.",
              "Get-ADObject -SearchBase (Get-ADRootDSE).schemaNamingContext -LDAPFilter '(lDAPDisplayName=<attr>)' -Properties searchFlags",
              "Schema Admins only. Change it on the schema master, in a lab first.");
            K("sf.fATTINDEX", "The attribute is indexed.", "DCs build and maintain an index for it.", "Fast searches on this attribute; a little more disk and write cost.", "Applications often search on a custom attribute.", "Index attributes that appear in frequent filters.");
            K("sf.fPDNTATTINDEX", "Container index (parent + value).", "Builds an index per container.", "Faster one-level searches.", "Rare.", "Leave as shipped.");
            K("sf.fANR", "The attribute is part of Ambiguous Name Resolution.", "anr= searches and address-book lookups also match this attribute.", "Better 'find' results; more work per ANR search. The attribute should also be indexed.", "Adding an employee ID or similar to the address book search.", "Add only indexed attributes.");
            K("sf.fPRESERVEONDELETE", "The value is kept when the object becomes a tombstone.", "Tombstones keep this attribute.", "Needed to reanimate tombstones with useful data (without Recycle Bin).", "Rare custom needs.", "Prefer the Recycle Bin.");
            K("sf.fCOPY", "Hint that the attribute is copied when a user is copied in ADUC.", "Only the 'Copy...' function of the UI.", "None on security.", "Making the UI copy department, office and similar.", "Optional convenience.");
            K("sf.fTUPLEINDEX", "Tuple index for medial searches such as (description=*admin*).", "Builds a substring index.", "Fast 'contains' searches; a bigger index.", "Applications that search with wildcards in the middle.", "Use only where medial searches are frequent.");
            K("sf.fSUBTREEATTINDEX", "Subtree index for Virtual List View (VLV) searches.", "Builds a VLV index.", "Faster paged browsing in large containers.", "Address books with VLV.", "Leave as shipped.");
            K("sf.fCONFIDENTIAL", "Confidential attribute: reading it needs the CONTROL_ACCESS right as well as Read Property.",
              "Normal users with 'Read all properties' can no longer read it; on Windows Server 2025 DCs it can only be read over an encrypted LDAP session.",
              "Protects secrets such as legacy LAPS passwords or BitLocker recovery keys.", "Custom attributes that hold sensitive data.", "Mark sensitive custom attributes confidential and grant CONTROL_ACCESS only where needed.");
            K("sf.fNEVERVALUEAUDIT", "Value changes of this attribute are never audited.", "Directory Service Changes auditing (event 5136) skips this attribute.",
              "LOW risk: changes become invisible in the audit trail.", "Attributes that change very often and flood the Security log.", "Use only for noisy, non-security attributes.");
            K("sf.fRODCFilteredAttribute", "Part of the RODC Filtered Attribute Set (FAS).", "The attribute is not replicated to read-only DCs.", "Keeps sensitive custom data off branch-office RODCs.", "Applications that store secrets in custom attributes.", "Add secret-holding attributes to the FAS (needs forest level 2008).");
            K("sf.fEXTENDEDLINKTRACKING", "Extra tracking for a linked attribute.", "Internal link tracking.", "Internal.", "Set by Microsoft on specific attributes.", "Leave as shipped.");
            K("sf.fBASEONLY", "The attribute is returned only in base-scope searches.", "Subtree and one-level searches do not return it.", "Used for expensive constructed attributes.", "Set by Microsoft.", "Leave as shipped.");
            K("sf.fPARTITIONSECRET", "The attribute is a secret of its partition.", "Treated like other secrets during replication.", "Internal security handling.", "Set by Microsoft.", "Leave as shipped.");
        }

        // =============================================================================================== systemFlags
        private static void Sys()
        {
            I("sys", "systemFlags - how the system protects an object or attribute", "systemFlags on schema and configuration objects",
              "systemFlags tells the DC how to treat an object or schema attribute: whether it replicates, is constructed, goes to the Global Catalog, and whether the object " +
              "may be moved, renamed or deleted. Most bits are set by Microsoft on built-in objects and should not be changed. LDAP returns the value as a signed 32-bit number, " +
              "so FLAG_DISALLOW_DELETE appears as a negative value. The low bits have another meaning on crossRef objects in CN=Partitions.",
              "Get-ADObject <dn> -Properties systemFlags", "Normally never changed. Some bits can only be set when the object is created.");
            K("sys.FLAG_ATTR_NOT_REPLICATED", "The attribute is not replicated: each DC keeps its own value (for example lastLogon, badPwdCount).", "Values differ per DC.", "You must ask every DC to get the real value.", "Set by Microsoft.", "Query all DCs for these attributes.");
            K("sys.FLAG_ATTR_REQ_PARTIAL_SET_MEMBER", "The attribute is forced into the Global Catalog's partial attribute set.", "GCs always hold it.", "Available forest-wide through port 3268.", "Set by Microsoft.", "Leave as shipped.");
            K("sys.FLAG_ATTR_IS_CONSTRUCTED", "Constructed attribute: computed when read, not stored (for example msDS-ReplAttributeMetaData, tokenGroups).", "Cannot be written; may only be returned for base searches.", "Can be expensive to read.", "Set by Microsoft.", "Read them only for specific objects.");
            K("sys.FLAG_ATTR_IS_OPERATIONAL", "Operational attribute: returned only when the client asks for it by name.", "Not part of '*' results.", "Ask for it explicitly.", "Set by Microsoft.", "No action.");
            K("sys.FLAG_SCHEMA_BASE_OBJECT", "Part of the base schema shipped with Windows.", "Base schema objects cannot be defunct or changed in some ways.", "Protects the schema.", "Set by Microsoft.", "No action.");
            K("sys.FLAG_ATTR_IS_RDN", "The attribute can be used as a naming (RDN) attribute.", "Allows it as the 'CN=' part of names for new classes.", "Schema design only.", "Schema extensions.", "Leave as shipped.");
            K("sys.FLAG_DISALLOW_MOVE_ON_DELETE", "When deleted, the object is not moved to the Deleted Objects container.", "Its tombstone stays where it was.", "Internal.", "Set by Microsoft.", "Leave as shipped.");
            K("sys.FLAG_DOMAIN_DISALLOW_MOVE", "The object cannot be moved inside the domain partition.", "Moves fail.", "Protects built-in containers.", "Set by Microsoft.", "Leave as shipped.");
            K("sys.FLAG_DOMAIN_DISALLOW_RENAME", "The object cannot be renamed inside the domain partition.", "Renames fail.", "Protects built-in containers.", "Set by Microsoft.", "Leave as shipped.");
            K("sys.FLAG_CONFIG_ALLOW_LIMITED_MOVE", "Limited moves are allowed in the configuration partition.", "Allows moves within the same parent type (for example servers between sites).", "Internal.", "Set by Microsoft.", "Leave as shipped.");
            K("sys.FLAG_CONFIG_ALLOW_MOVE", "The object can be moved in the configuration partition.", "Moves are allowed.", "Internal.", "Set by Microsoft.", "Leave as shipped.");
            K("sys.FLAG_CONFIG_ALLOW_RENAME", "The object can be renamed in the configuration partition.", "Renames are allowed.", "Internal.", "Set by Microsoft.", "Leave as shipped.");
            K("sys.FLAG_DISALLOW_DELETE", "System-critical object: it cannot be deleted.", "Delete operations fail.", "Protects objects such as built-in containers and schema objects.", "Set by Microsoft.", "Leave as shipped.");
        }

        // =============================================================================================== trustAttributes
        private static void Trust()
        {
            I("trust", "trustAttributes - the security boundary of a trust", "trustAttributes on trustedDomain objects in CN=System",
              "Each trust is stored as a trustedDomain object in the System container of both domains. trustAttributes defines what kind of trust it is " +
              "(external, forest, within the forest) and which protections apply: SID filtering, selective authentication, TGT delegation and the encryption types " +
              "of the trust keys. trustDirection (1 = inbound, 2 = outbound, 3 = both) and trustType are separate attributes.",
              "Get-ADTrust -Filter * | Select Name,Direction,TrustType,TrustAttributes,SIDFilteringQuarantined,SelectiveAuthentication",
              "netdom trust <trusting> /domain:<trusted> with /quarantine, /SelectiveAuth, /EnableTGTDelegation, /EnableSIDHistory; or the Domains and Trusts console.");
            K("trust.NON_TRANSITIVE", "The trust is not transitive.", "Only the two domains trust each other; trusts behind them are not followed.", "Limits the reach of the trust.", "External trusts to a single domain.", "Prefer non-transitive trusts when only one domain is needed.");
            K("trust.UPLEVEL_ONLY", "Only Windows 2000 and later clients can use the trust.", "Blocks NT4-style clients.", "Minor.", "Rarely set.", "No action.");
            K("trust.QUARANTINED_DOMAIN", "SID filtering (quarantine) is on for an external trust.", "SIDs from the trusted domain that do not belong to it (for example sIDHistory) are removed from tickets.",
              "Protects you against a compromised trusted domain injecting privileged SIDs. On by default for external trusts created on Windows Server 2003 and later.",
              "Turned off only during migrations that rely on sIDHistory.", "Keep it on for every external trust; turn it back on after migrations.");
            K("trust.FOREST_TRANSITIVE", "A forest trust.", "Trusts every domain in the other forest; name suffixes are routed.", "Wide reach - SID filtering for forest trusts is controlled separately (TREAT_AS_EXTERNAL).", "Mergers, partner forests, resource forests.", "Use selective authentication when only some resources are needed.");
            K("trust.CROSS_ORGANIZATION", "Selective authentication is on.", "Users from the other side can authenticate only to computers where they have the 'Allowed to Authenticate' right.",
              "Strongly limits what the trusted side can reach.", "Partner and vendor trusts.", "Use it for trusts with other organisations.");
            K("trust.WITHIN_FOREST", "A parent-child or tree-root trust inside the same forest.", "Created automatically; cannot be removed while both domains exist.", "The forest is the security boundary - not the domain.", "Created with the domain.", "No action; remember all domains in a forest trust each other fully.");
            K("trust.TREAT_AS_EXTERNAL", "A forest trust treated like an external trust for SID filtering.", "SID history from the other forest is accepted (except built-in, well-known and privileged RIDs).",
              "MEDIUM risk: an attacker in the other forest can add SIDs of your groups through sIDHistory.", "Migrations between forests that use sIDHistory.", "Turn it off after the migration (netdom trust ... /EnableSIDHistory:No).");
            K("trust.USES_RC4_ENCRYPTION", "The trust keys use RC4.", "Inter-realm tickets across the trust use RC4.", "MEDIUM risk: weak crypto across the trust; RC4 is being removed from Kerberos.", "Trusts created with old defaults.", "Enable AES on both sides ('The other domain supports Kerberos AES Encryption').");
            K("trust.USES_AES_KEYS", "The trust keys use AES.", "Inter-realm tickets use AES.", "Secure.", "Modern default.", "Keep it.");
            K("trust.CROSS_ORGANIZATION_NO_TGT_DELEGATION", "TGTs are not delegated across the trust.", "Unconstrained delegation in the other forest cannot receive your users' TGTs.", "Protects your users. Since the July 2019 updates, blocking TGT delegation across forest trusts is the default behaviour even without this flag.", "Older trusts; set by netdom /EnableTGTDelegation:No.", "Keep TGT delegation blocked.");
            K("trust.PIM_TRUST", "A Privileged Identity Management trust (bastion / red forest).", "Shadow principals in the bastion forest can get time-limited group memberships in your forest.", "Powerful by design.", "Microsoft PAM / ESAE designs.", "Review who controls the bastion forest.");
            K("trust.CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION", "TGT delegation across the trust is allowed.",
              "Servers with unconstrained delegation in the other forest receive your users' TGTs.", "MEDIUM-HIGH risk: a compromised server in the other forest can impersonate your users, including admins.",
              "Legacy applications that need cross-forest unconstrained delegation.", "Turn it off (netdom trust ... /EnableTGTDelegation:No) and use resource-based delegation instead.");
        }

        // =============================================================================================== time attributes
        private static void Time()
        {
            I("time", "AD time values", "pwdLastSet, accountExpires, lastLogon, lastLogonTimestamp, lockoutTime, maxPwdAge and others",
              "Most AD timestamps are FILETIME values: 64-bit counts of 100-nanosecond intervals since 1 January 1601 UTC. 0 usually means 'never' or 'not set', and " +
              "9223372036854775807 means 'never' for accountExpires. Policy durations (maxPwdAge, lockoutDuration ...) are stored as negative numbers of the same unit. " +
              "whenCreated and whenChanged use LDAP Generalized Time (yyyyMMddHHmmss.0Z). Some time attributes are not replicated, so every DC has its own value.",
              "w32tm /ntte <value>   or   [DateTime]::FromFileTimeUtc(<value>)", "Most are written by the system; admins change pwdLastSet, accountExpires and lockoutTime through the normal tools.");
            K("time.pwdLastSet", "When the password was last set.", "Drives password expiry: expiry = pwdLastSet + maxPwdAge (or the fine-grained policy).",
              "0 means 'user must change password at next logon'. Writing -1 sets it to 'now' - this makes an old password look new without changing it.",
              "Forcing a password change (0); extending a password's life (0 then -1) - which hides old passwords from audits.", "Use 0 to force a change; avoid the -1 trick; audit accounts with very old pwdLastSet values.");
            K("time.accountExpires", "When the account stops working.", "After this time logon fails.", "0 and 9223372036854775807 both mean 'never expires'.", "Contractors and temporary accounts.", "Set an end date on every temporary account.");
            K("time.lastLogon", "Last logon on ONE DC. Not replicated.", "Updated only on the DC that handled the logon.", "One DC's value can be very old even if the user logs on daily elsewhere.", "Written by the system.", "Query every DC and take the highest value, or use lastLogonTimestamp for rough reports.");
            K("time.lastLogonTimestamp", "Replicated last logon, updated only when the stored value is older than msDS-LogonTimeSyncInterval (default 14 days) minus a random 0-5 days.",
              "Gives a forest-wide value with little replication traffic.", "Can be up to about 14 days behind the real last logon.", "Admins can shorten the interval (more replication).", "Good for 'stale account' reports with a margin of 14+ days.");
            K("time.badPasswordTime", "Last wrong password on ONE DC. Not replicated.", "Used with badPwdCount for lockout.", "Each DC has its own value.", "Written by the system.", "Check the PDC emulator, which receives the wrong passwords.");
            K("time.lockoutTime", "When the account was locked out.", "Non-zero (within the lockout duration) means locked; writing 0 unlocks.", "Unlock tools write 0 here.", "Unlocking accounts.", "Unlock with Unlock-ADAccount.");
            K("time.maxPwdAge", "Maximum password age of the domain policy (negative interval on the domain object).", "When passwords expire.", "-9223372036854775808 means passwords never expire.", "Password policy changes.", "Change it with the Default Domain Policy or Set-ADDefaultDomainPasswordPolicy.");
            K("time.minPwdAge", "Minimum password age.", "How soon a user can change the password again.", "Prevents cycling through the history quickly.", "Policy design.", "Usually 1 day.");
            K("time.lockoutDuration", "How long an account stays locked out (negative interval).", "Time until automatic unlock.", "Longer locks stop guessing but cost helpdesk calls.", "Policy design.", "Choose with the lockout threshold.");
            K("time.lockOutObservationWindow", "Time after which the bad password counter resets (negative interval).", "Counting window for bad passwords.", "Short windows allow more guesses per hour.", "Policy design.", "Usually 15-30 minutes.");
            K("time.whenCreated", "When the object was created (Generalized Time). Replicated.", "-", "Creation time.", "Written by the system.", "Use with replication metadata to see who created it.");
            K("time.whenChanged", "When the object last changed on THIS DC (Generalized Time). Not replicated.", "-", "Differs between DCs; it is the local arrival time.", "Written by the system.", "Use replication metadata for the real originating time.");
        }
    }
}
