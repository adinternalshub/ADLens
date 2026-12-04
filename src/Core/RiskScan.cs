// ADLens - RiskScan.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
// Risk Scan: read-only checks for risky account flags, encryption types, delegation, trusts and forest settings.
// The rules (LDAP filters) live here; ADLens.Live runs them with paged searches; Evaluate() turns the data into findings.
using System;
using System.Collections.Generic;
using System.Linq;

namespace ADLens.Core
{
    public sealed class ScanObject
    {
        public string Name { get; set; }
        public string Dn { get; set; }
        public string Detail { get; set; }
    }

    public sealed class TrustInfo
    {
        public string Partner { get; set; }
        public int Direction { get; set; }     // 1 inbound, 2 outbound, 3 both
        public int Type { get; set; }          // 1 downlevel, 2 uplevel (AD), 3 MIT
        public long Attributes { get; set; }
        public string Dn { get; set; }
    }

    public sealed class DomainPolicy
    {
        public int? MachineAccountQuota { get; set; }
        public int? MinPwdLength { get; set; }
        public int? LockoutThreshold { get; set; }
        public int? PwdHistoryLength { get; set; }
        public long? MaxPwdAge { get; set; }
        public DateTime? KrbtgtPwdLastSet { get; set; }
    }

    /// <summary>Everything a scan collected. Saved and loaded as a JSON snapshot.</summary>
    public sealed class ScanData
    {
        public ScanData() { Hits = new Dictionary<string, List<ScanObject>>(); Trusts = new List<TrustInfo>(); Policy = new DomainPolicy(); CollectedUtc = DateTime.UtcNow; }
        public string Tool { get; set; }
        public string Domain { get; set; }
        public string Dc { get; set; }
        public string ScannedBy { get; set; }
        public DateTime CollectedUtc { get; set; }
        public Dictionary<string, List<ScanObject>> Hits { get; set; }
        public List<TrustInfo> Trusts { get; set; }
        public DomainPolicy Policy { get; set; }
        public ForestSnapshot Forest { get; set; }
        public int MaxPerRule { get; set; }
        public ExposureData Exposure { get; set; }   // attribute exposure (1.1); null in older snapshots
        public List<string> Notes { get; set; }      // checks that did not finish (time limit, busy DC, offline); 1.2+
        public int Threads { get; set; }             // parallel connections used; 1.2+
    }

    /// <summary>One LDAP-based check.</summary>
    public sealed class RiskRule
    {
        public string Id; public string Area; public string Title; public Risk Risk; public string Filter;
        public string DetailAttribute; public string KbKey; public string Why; public string Recommendation; public string Fix;
        public Func<ScanObject, bool> Keep;   // optional client-side filter after the LDAP search
    }

    public sealed class Finding
    {
        public string RuleId { get; set; }
        public string Area { get; set; }
        public string Title { get; set; }
        public Risk Risk { get; set; }
        public int Count { get; set; }
        public bool Truncated { get; set; }
        public List<ScanObject> Objects { get; set; }
        public string Why { get; set; }
        public string Recommendation { get; set; }
        public string Fix { get; set; }
        public string KbKey { get; set; }
        public string ReferenceUrl { get { return KbKey == null ? null : ADLens.Branding.Project + "/blob/main/docs/REFERENCE.md#" + KbKey.Replace('.', '-').ToLowerInvariant(); } }
    }

    public static class RiskScan
    {
        private const string User = "(sAMAccountType=805306368)";
        private const string Computer = "(sAMAccountType=805306369)";
        private const string Enabled = "(!(userAccountControl:1.2.840.113556.1.4.803:=2))";
        private static string Bit(long b) { return "(userAccountControl:1.2.840.113556.1.4.803:=" + b + ")"; }
        private static string NoBit(long b) { return "(!" + Bit(b) + ")"; }
        public const string Old180 = "{FILETIME-180}";
        public const string Old365 = "{FILETIME-365}";

        private static RiskRule R(string id, string area, string title, Risk risk, string filter, string kb, string why, string rec, string fix, string detail = null, Func<ScanObject, bool> keep = null)
        {
            return new RiskRule { Id = id, Area = area, Title = title, Risk = risk, Filter = filter, KbKey = kb, Why = why, Recommendation = rec, Fix = fix, DetailAttribute = detail, Keep = keep };
        }

        /// <summary>Checks that need one LDAP search each (subtree of the domain partition, paged).</summary>
        public static readonly RiskRule[] LdapRules =
        {
            R("asrep", "Accounts", "Users that do not require Kerberos pre-authentication (AS-REP roastable)", Risk.High,
              "(&" + User + Enabled + Bit(4194304) + ")", "uac.DONT_REQ_PREAUTH",
              "Anyone on the network can request a ticket for these accounts and crack their passwords offline - no logon and no lockout.",
              "Turn pre-authentication back on. If a legacy client really needs it, give the account a long random password.",
              "Set-ADAccountControl -Identity '{name}' -DoesNotRequirePreAuth $false"),
            R("passwd-notreqd", "Accounts", "Accounts that may have an empty password (PASSWD_NOTREQD)", Risk.High,
              "(&(|" + User + Computer + ")" + Enabled + Bit(32) + ")", "uac.PASSWD_NOTREQD",
              "The password policy was not checked when the password was set, so these accounts may have a blank password.",
              "Clear the flag and make sure each account has a strong password.",
              "Set-ADAccountControl -Identity '{name}' -PasswordNotRequired $false"),
            R("reversible", "Accounts", "Accounts that store the password with reversible encryption", Risk.High,
              "(&" + User + Enabled + Bit(128) + ")", "uac.ENCRYPTED_TEXT_PWD_ALLOWED",
              "Anyone who can replicate secrets (DCSync) or read a DC backup gets these passwords in clear text.",
              "Clear the flag, then reset the password - the stored copy stays until the next change.",
              "Set-ADAccountControl -Identity '{name}' -AllowReversiblePasswordEncryption $false"),
            R("des-only", "Kerberos", "Accounts restricted to DES Kerberos keys", Risk.High,
              "(&(|" + User + Computer + ")" + Enabled + Bit(2097152) + ")", "uac.USE_DES_KEY_ONLY",
              "DES is broken and disabled by default; these accounts either fail Kerberos or force weak crypto.",
              "Clear the flag, reset the password so AES keys exist, and use AES.",
              "Set-ADAccountControl -Identity '{name}' -UseDESKeyOnly $false"),
            R("enc-des", "Kerberos", "Accounts that allow DES encryption types", Risk.High,
              "(&" + Enabled + "(msDS-SupportedEncryptionTypes:1.2.840.113556.1.4.804:=3))", "enc.DES_CBC_MD5",
              "msDS-SupportedEncryptionTypes still allows DES for these accounts.",
              "Allow only AES (value 24) after confirming the service supports it.",
              "Set-ADObject -Identity '{dn}' -Replace @{'msDS-SupportedEncryptionTypes'=24}", "msDS-SupportedEncryptionTypes"),
            R("enc-rc4-only", "Kerberos", "Accounts that allow RC4 but no AES", Risk.Medium,
              "(&" + Enabled + "(msDS-SupportedEncryptionTypes:1.2.840.113556.1.4.803:=4)(!(msDS-SupportedEncryptionTypes:1.2.840.113556.1.4.804:=24)))", "enc.RC4_HMAC",
              "These accounts can only use RC4 - weak, fast to crack, and being removed from Kerberos by Microsoft. They will break when RC4 is turned off.",
              "Add AES (value 24 or 28 during migration) and reset the password so AES keys are created.",
              "Set-ADObject -Identity '{dn}' -Replace @{'msDS-SupportedEncryptionTypes'=24}", "msDS-SupportedEncryptionTypes"),
            R("unconstrained", "Delegation", "Non-DC accounts trusted for unconstrained delegation", Risk.High,
              "(&" + Enabled + Bit(524288) + NoBit(8192) + ")", "uac.TRUSTED_FOR_DELEGATION",
              "Every user who connects to these servers leaves a reusable TGT in memory. Whoever controls one of them can impersonate any visitor - including admins - and can coerce DCs to connect.",
              "Move to constrained or resource-based delegation; protect admins with 'Account is sensitive and cannot be delegated' and Protected Users.",
              "Set-ADAccountControl -Identity '{name}' -TrustedForDelegation $false"),
            R("protocol-transition", "Delegation", "Accounts with constrained delegation and protocol transition", Risk.Medium,
              "(&" + Enabled + Bit(16777216) + ")", "uac.TRUSTED_TO_AUTH_FOR_DELEGATION",
              "These accounts can impersonate ANY user, without the user's password, to the services in msDS-AllowedToDelegateTo.",
              "Keep the target list minimal, never target DC services, and remove protocol transition where it is not needed.",
              "Set-ADAccountControl -Identity '{name}' -TrustedToAuthForDelegation $false", "msDS-AllowedToDelegateTo"),
            R("constrained", "Delegation", "Accounts with constrained delegation targets (review the targets)", Risk.Low,
              "(&" + Enabled + "(msDS-AllowedToDelegateTo=*)" + NoBit(16777216) + ")", null,
              "These accounts can delegate users to the listed services. A target such as cifs/ or ldap/ on a DC is equivalent to domain admin rights for whoever controls the account.",
              "Review every target; remove targets on domain controllers and anything no longer used.",
              "Set-ADObject -Identity '{dn}' -Clear msDS-AllowedToDelegateTo   # after review", "msDS-AllowedToDelegateTo"),
            R("rbcd", "Delegation", "Objects with resource-based constrained delegation (RBCD) configured", Risk.Medium,
              "(msDS-AllowedToActOnBehalfOfOtherIdentity=*)", null,
              "Someone allowed other accounts to impersonate users to this computer. RBCD is a common attack path when attackers can create computer accounts (MachineAccountQuota) or write this attribute.",
              "Confirm every RBCD entry is intended; remove unknown ones; set MachineAccountQuota to 0.",
              "Set-ADComputer -Identity '{name}' -PrincipalsAllowedToDelegateToAccount $null   # after review"),
            R("kerberoast-priv", "Kerberos", "Privileged users with SPNs (Kerberoastable admins)", Risk.High,
              "(&" + User + Enabled + "(servicePrincipalName=*)(adminCount=1)(!(sAMAccountName=krbtgt)))", "enc.RC4_HMAC",
              "Any domain user can request service tickets for these accounts and crack the passwords offline. A cracked privileged service account means domain compromise.",
              "Remove admin rights from service accounts, use gMSA (120-character rotating passwords), or at least a 25+ character password and AES-only.",
              "Set-ADUser -Identity '{name}' -KerberosEncryptionType AES128,AES256   # plus a long new password or a gMSA", "servicePrincipalName"),
            R("kerberoast", "Kerberos", "User accounts with SPNs (Kerberoastable)", Risk.Medium,
              "(&" + User + Enabled + "(servicePrincipalName=*)(!(adminCount=1))(!(sAMAccountName=krbtgt)))", "enc.RC4_HMAC",
              "Any domain user can request service tickets for these accounts and try to crack their passwords offline.",
              "Use gMSA where possible; otherwise 25+ character passwords and AES-only encryption types.",
              "Set-ADUser -Identity '{name}' -KerberosEncryptionType AES128,AES256", "servicePrincipalName"),
            R("priv-never-expires", "Privileged", "Privileged accounts whose password never expires", Risk.High,
              "(&" + User + Enabled + "(adminCount=1)" + Bit(65536) + ")", "uac.DONT_EXPIRE_PASSWORD",
              "A leaked or cracked password of these accounts stays valid forever.",
              "Rotate these passwords; use expiry or managed passwords (gMSA, LAPS for local admins, a PAM vault for people).",
              "Set-ADUser -Identity '{name}' -PasswordNeverExpires $false"),
            R("never-expires", "Accounts", "Enabled users whose password never expires", Risk.Medium,
              "(&" + User + Enabled + "(!(adminCount=1))" + Bit(65536) + ")", "uac.DONT_EXPIRE_PASSWORD",
              "Old passwords stay valid for years.",
              "Use gMSA for services; for people use expiry, or strong passwords with MFA and leaked-password checks.",
              "Set-ADUser -Identity '{name}' -PasswordNeverExpires $false"),
            R("priv-delegable", "Privileged", "Privileged accounts that can be delegated", Risk.Medium,
              "(&" + User + Enabled + "(adminCount=1)" + NoBit(1048576) + "(!(sAMAccountName=krbtgt)))", "uac.NOT_DELEGATED",
              "Services trusted for delegation can impersonate these admins. (adminCount=1 can also be left over on former admins - check them too.)",
              "Set 'Account is sensitive and cannot be delegated' or add the admins to Protected Users.",
              "Set-ADAccountControl -Identity '{name}' -AccountNotDelegated $true"),
            R("sidhistory", "Accounts", "Objects with sIDHistory", Risk.Medium,
              "(sIDHistory=*)", "trust.TREAT_AS_EXTERNAL",
              "sIDHistory gives the account the rights of another (old) SID. Left over from migrations, or planted by attackers to hide privileged SIDs.",
              "Remove sIDHistory after migrations are finished; investigate any value pointing to a privileged SID.",
              "Set-ADUser -Identity '{name}' -Remove @{sIDHistory='<sid>'}   # after review"),
            R("userpassword", "Accounts", "Accounts with a value in userPassword / unixUserPassword", Risk.High,
              "(|(userPassword=*)(unixUserPassword=*))", "dsh.9",
              "In AD DS these attributes are ordinary attributes: applications sometimes store real passwords in them, readable by anyone with read access. (ADLens never reads the values.)",
              "Find which application wrote them, clear the values and reset the affected passwords.",
              "Set-ADUser -Identity '{name}' -Clear userPassword,unixUserPassword   # after review"),
            R("fake-dc", "Accounts", "Computer accounts marked as DC outside the Domain Controllers OU", Risk.High,
              "(&" + Computer + Bit(8192) + ")", "uac.SERVER_TRUST_ACCOUNT",
              "Only real domain controllers should have SERVER_TRUST_ACCOUNT. A normal computer with it can replicate secrets - a known persistence technique.",
              "Verify each object; if it is not a real DC, remove the flag and investigate how it was set.",
              "Get-ADComputer -Identity '{name}' -Properties userAccountControl, whenChanged   # investigate", null,
              o => o.Dn.IndexOf("OU=Domain Controllers,", StringComparison.OrdinalIgnoreCase) < 0),
            R("old-os", "Computers", "Enabled computers with an unsupported operating system", Risk.Medium,
              "(&" + Computer + Enabled + "(|(operatingSystem=*XP*)(operatingSystem=*Vista*)(operatingSystem=*Windows 7*)(operatingSystem=*Windows 8*)(operatingSystem=*2000*)(operatingSystem=*2003*)(operatingSystem=*2008*)(operatingSystem=*2012*)))", null,
              "These systems no longer get security updates and often force old protocols (NTLMv1, RC4, SMBv1).",
              "Upgrade or isolate them; disable the computer accounts that are no longer used.",
              "Disable-ADAccount -Identity '{name}'   # if no longer used", "operatingSystem"),
            R("stale-users", "Hygiene", "Enabled users not logged on for 180+ days", Risk.Low,
              "(&" + User + Enabled + "(lastLogonTimestamp<=" + Old180 + "))", "time.lastLogonTimestamp",
              "Unused but enabled accounts are easy targets: nobody notices when they are used.",
              "Confirm with the owners, then disable and later delete them.",
              "Disable-ADAccount -Identity '{name}'", "lastLogonTimestamp"),
            R("old-passwords", "Hygiene", "Enabled users whose password is older than 1 year", Risk.Low,
              "(&" + User + Enabled + "(pwdLastSet>=1)(pwdLastSet<=" + Old365 + "))", "time.pwdLastSet",
              "Old passwords are more likely to have leaked or been cracked.",
              "Force a password change or move service accounts to gMSA.",
              "Set-ADUser -Identity '{name}' -ChangePasswordAtLogon $true   # for people only", "pwdLastSet"),
        };

        public static string ResolveFilter(string filter, DateTime nowUtc)
        {
            return filter.Replace(Old180, nowUtc.AddDays(-180).ToFileTimeUtc().ToString())
                         .Replace(Old365, nowUtc.AddDays(-365).ToFileTimeUtc().ToString());
        }

        /// <summary>Turns collected data into findings, highest risk first.</summary>
        public static List<Finding> Evaluate(ScanData d)
        {
            var list = new List<Finding>();
            foreach (var rule in LdapRules)
            {
                List<ScanObject> hits;
                if (!d.Hits.TryGetValue(rule.Id, out hits) || hits == null) continue;
                var kept = rule.Keep == null ? hits : hits.Where(rule.Keep).ToList();
                if (kept.Count == 0) continue;
                list.Add(new Finding { RuleId = rule.Id, Area = rule.Area, Title = rule.Title, Risk = rule.Risk, Count = kept.Count,
                                       Truncated = d.MaxPerRule > 0 && hits.Count >= d.MaxPerRule, Objects = kept, Why = rule.Why,
                                       Recommendation = rule.Recommendation, Fix = rule.Fix, KbKey = rule.KbKey });
            }

            var p = d.Policy ?? new DomainPolicy();
            if (p.MachineAccountQuota != null && p.MachineAccountQuota > 0)
                list.Add(Single("maq", "Domain", "Any user can create computer accounts (ms-DS-MachineAccountQuota = " + p.MachineAccountQuota + ")", Risk.Medium, null,
                    "Every authenticated user can join up to " + p.MachineAccountQuota + " computers. Attackers use self-created computer accounts for RBCD and relay attacks.",
                    "Set the quota to 0 and delegate domain join to a dedicated group on the target OUs.",
                    "Set-ADDomain -Identity (Get-ADDomain) -Replace @{'ms-DS-MachineAccountQuota'=0}"));
            if (p.LockoutThreshold != null && p.LockoutThreshold == 0)
                list.Add(Single("lockout", "Domain", "No account lockout in the default domain password policy", Risk.Medium, "time.lockOutObservationWindow",
                    "With lockout threshold 0, attackers can guess passwords online without limit (password spraying).",
                    "Set a threshold (for example 10) with a 15-minute window, or use fine-grained policies and smart lockout in the cloud.",
                    "Set-ADDefaultDomainPasswordPolicy -Identity (Get-ADDomain) -LockoutThreshold 10 -LockoutObservationWindow 00:15:00 -LockoutDuration 00:15:00"));
            if (p.MinPwdLength != null && p.MinPwdLength < 14)
                list.Add(Single("minpwd", "Domain", "Minimum password length is " + p.MinPwdLength + " characters", p.MinPwdLength < 8 ? Risk.Medium : Risk.Low, null,
                    "Short passwords are easier to guess and crack.", "Use at least 14 characters (or fine-grained policies with longer minimums for admins).",
                    "Set-ADDefaultDomainPasswordPolicy -Identity (Get-ADDomain) -MinPasswordLength 14"));
            if (p.KrbtgtPwdLastSet != null && (d.CollectedUtc - p.KrbtgtPwdLastSet.Value).TotalDays > 180)
                list.Add(Single("krbtgt", "Domain", "krbtgt password is " + (int)(d.CollectedUtc - p.KrbtgtPwdLastSet.Value).TotalDays + " days old", Risk.Medium, "time.pwdLastSet",
                    "Anyone who ever stole the krbtgt key can forge tickets (Golden Ticket) until the password is changed twice.",
                    "Reset the krbtgt password twice, with full replication between the resets (Microsoft's New-KrbtgtKeys.ps1 helps). Plan it; do not rush.",
                    "# Use Microsoft's New-KrbtgtKeys.ps1 (simulation mode first)"));

            var f = d.Forest;
            if (f != null)
            {
                var rb = f.OptionalFeatures.FirstOrDefault(o => Text.Has(o.Name, "Recycle Bin"));
                if (rb != null && !rb.Enabled)
                    list.Add(Single("recyclebin", "Forest", "AD Recycle Bin is not enabled", Risk.Medium, null,
                        "Deleted objects lose most attributes and group memberships; restoring needs an authoritative restore from backup.",
                        "Enable the Recycle Bin (one-way, forest level 2008 R2+).",
                        "Enable-ADOptionalFeature -Identity 'Recycle Bin Feature' -Scope ForestOrConfigurationSet -Target (Get-ADForest).Name"));
                if (f.TombstoneLifetime != null && f.TombstoneLifetime < 180)
                    list.Add(Single("tombstone", "Forest", "Tombstone lifetime is " + f.TombstoneLifetime + " days", Risk.Low, "repl",
                        "A short tombstone lifetime shortens how long a DC can be offline and how old a usable backup can be.",
                        "Use 180 days (the default for forests created since Windows Server 2003 SP1).",
                        "Set-ADObject \"CN=Directory Service,CN=Windows NT,CN=Services,$((Get-ADRootDSE).configurationNamingContext)\" -Replace @{tombstoneLifetime=180}"));
                if (f.DomainFunctionality != null && f.DomainFunctionality < 7)
                    list.Add(Single("dfl", "Domain", "Domain functional level is " + ForestInterpreter.FunctionalLevelName(f.DomainFunctionality), Risk.Low, null,
                        "Older levels miss security features such as automatic NTLM secret rolling for smart-card accounts and Protected Users improvements.",
                        "Raise the level after all DCs run a supported Windows Server version.", "Set-ADDomainMode -Identity (Get-ADDomain) -DomainMode Windows2016Domain"));
                foreach (var nd in DsHeuristics.Decode(f.DsHeuristics).NonDefault.Where(x => x.Risk >= Risk.Medium))
                {
                    int pos = int.Parse(nd.Positions.Split('-')[0]);
                    var kb = Knowledge.ForSwitch(pos);
                    var plan = SafePlan(f.DsHeuristics, nd.Name);
                    list.Add(Single("dsh-" + pos, "Forest", "dSHeuristics position " + nd.Positions + " (" + nd.Name + ") = '" + nd.RawValue + "'", nd.Risk, "dsh." + pos,
                        nd.Meaning, kb != null ? kb.Recommendation : "Set it back to the default.", plan ?? "ADLens.exe switch plan pos" + pos + " 0"));
                }
            }

            foreach (var t in d.Trusts ?? new List<TrustInfo>())
            {
                long a = t.Attributes;
                bool forest = (a & 0x8) != 0, within = (a & 0x20) != 0;
                string dir = t.Direction == 3 ? "two-way" : t.Direction == 2 ? "outbound" : t.Direction == 1 ? "inbound" : "disabled";
                var obj = new List<ScanObject> { new ScanObject { Name = t.Partner, Dn = t.Dn, Detail = dir + ", trustAttributes 0x" + a.ToString("X") } };
                if (within || t.Type == 3) continue;
                if (!forest && (a & 0x4) == 0 && (t.Direction & 2) != 0)
                    list.Add(Single("trust-sidfilter-" + t.Partner, "Trusts", "SID filtering is off on the external trust with " + t.Partner, Risk.High, "trust.QUARANTINED_DOMAIN",
                        "SIDs from the other domain (for example in sIDHistory) are accepted in tickets, so a compromise there can become a compromise here.",
                        "Turn SID filtering (quarantine) on unless a migration still depends on sIDHistory.",
                        "netdom trust <your-domain> /domain:" + t.Partner + " /quarantine:yes", obj));
                if (forest && (a & 0x40) != 0)
                    list.Add(Single("trust-sidhistory-" + t.Partner, "Trusts", "Forest trust with " + t.Partner + " accepts SID history (TREAT_AS_EXTERNAL)", Risk.Medium, "trust.TREAT_AS_EXTERNAL",
                        "SID history from the other forest is accepted across the trust.", "Turn SID history off after migrations.",
                        "netdom trust <your-domain> /domain:" + t.Partner + " /EnableSIDHistory:No", obj));
                if ((a & 0x800) != 0)
                    list.Add(Single("trust-tgt-" + t.Partner, "Trusts", "TGT delegation is enabled across the trust with " + t.Partner, Risk.High, "trust.CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION",
                        "Servers with unconstrained delegation on the other side receive your users' TGTs.", "Disable TGT delegation and use resource-based delegation.",
                        "netdom trust <your-domain> /domain:" + t.Partner + " /EnableTGTDelegation:No", obj));
                if ((a & 0x80) != 0 && (a & 0x100) == 0)
                    list.Add(Single("trust-rc4-" + t.Partner, "Trusts", "The trust with " + t.Partner + " uses RC4 only", Risk.Medium, "trust.USES_RC4_ENCRYPTION",
                        "Inter-realm tickets use RC4, which Microsoft is removing from Kerberos.", "Enable AES on both sides of the trust.",
                        "# Domains and Trusts > trust properties > 'The other domain supports Kerberos AES Encryption' (both sides)", obj));
                if ((a & 0x10) == 0 && (t.Direction & 2) != 0)
                    list.Add(Single("trust-selective-" + t.Partner, "Trusts", "No selective authentication on the trust with " + t.Partner, Risk.Info, "trust.CROSS_ORGANIZATION",
                        "Every user of the other side can authenticate to every computer here (access is still limited by permissions).",
                        "For trusts with other organisations, consider selective authentication.",
                        "netdom trust <your-domain> /domain:" + t.Partner + " /SelectiveAuth:Yes", obj));
            }
            list.AddRange(ADLens.Core.Exposure.Findings(d.Exposure));
            if (d.Notes != null && d.Notes.Count > 0)
                list.Add(Single("scan-incomplete", "Scan", d.Notes.Count + " check(s) did not finish completely", Risk.Low, null,
                    "The DC stopped these searches (time limit, busy, or a dropped connection). Their results may be partial, so an empty result here does not prove a clean state.",
                    "Re-run during quieter hours, point the scan at a DC in your own site, or raise the limit with --timeout (seconds). Use --threads 1 if the DC is already under load.",
                    null, d.Notes.Select(n => new ScanObject { Name = n.Length > 80 ? n.Substring(0, 80) + "..." : n, Detail = n }).ToList()));
            return list.OrderByDescending(x => x.Risk).ThenByDescending(x => x.Count).ToList();
        }

        private static string SafePlan(string current, string name)
        {
            try { return DsHeuristics.Plan(current, name, DsHeuristics.Find(name).Length == 2 ? "00" : "0").ApplyCommand; } catch { return null; }
        }

        private static Finding Single(string id, string area, string title, Risk risk, string kb, string why, string rec, string fix, List<ScanObject> objects = null)
        {
            return new Finding { RuleId = id, Area = area, Title = title, Risk = risk, KbKey = kb, Why = why, Recommendation = rec, Fix = fix,
                                 Objects = objects ?? new List<ScanObject>(), Count = objects == null ? 1 : objects.Count };
        }

        public static string FixFor(Finding f, ScanObject o)
        {
            if (f.Fix == null) return null;
            return o == null ? f.Fix.Replace("{name}", "<name>").Replace("{dn}", "<distinguished name>") : f.Fix.Replace("{name}", o.Name ?? "").Replace("{dn}", o.Dn ?? "");
        }
    }
}
