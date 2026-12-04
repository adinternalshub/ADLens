// ADLens - Exposure.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
// Attribute Exposure: for every attribute in the schema, which broad groups (Everyone, Authenticated Users, Domain Users,
// Pre-Windows 2000 Compatible Access, Anonymous...) can read it, judged from the real permissions in the domain.
// ADLens never reads the values of sensitive attributes: it only counts how many objects the scanning account could read.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;

namespace ADLens.Core
{
    /// <summary>One attributeSchema object.</summary>
    public sealed class SchemaAttr
    {
        public string Name { get; set; }
        public string Guid { get; set; }          // schemaIDGUID, lower case
        public string PropertySet { get; set; }   // attributeSecurityGUID, lower case, or null
        public int SearchFlags { get; set; }
        public int SystemFlags { get; set; }
        public bool Confidential { get { return (SearchFlags & 0x80) != 0; } }
        public bool Constructed { get { return (SystemFlags & 0x4) != 0; } }
        public bool Custom { get { return (SystemFlags & 0x10) == 0; } }   // not part of the base schema Microsoft ships
    }

    /// <summary>One permission entry that lets a broad group read something.</summary>
    public sealed class ReadGrant
    {
        public string Where { get; set; }        // DN of the OU/container, or "default permissions of new 'user' objects"
        public string Principal { get; set; }
        public string Sid { get; set; }
        public string Kind { get; set; }         // "rp" read property, "ca" control access, "full"
        public string Target { get; set; }       // GUID of the attribute or property set; null = all
        public string AppliesTo { get; set; }    // object class name, or null for all objects
        public bool Deny { get; set; }
    }

    public sealed class EffectiveCount
    {
        public string Attribute { get; set; }
        public int Count { get; set; }
    }

    public sealed class AuditInfo
    {
        public bool Checked { get; set; }
        public bool DsChanges { get; set; }
        public bool GroupManagement { get; set; }
        public bool UserManagement { get; set; }
        public string Sources { get; set; }
        public string Note { get; set; }
    }

    /// <summary>Everything the exposure scan collected (part of the Risk Scan snapshot).</summary>
    public sealed class ExposureData
    {
        public ExposureData()
        {
            Attributes = new List<SchemaAttr>(); Grants = new List<ReadGrant>(); Effective = new List<EffectiveCount>();
            PreWin2000 = new List<string>(); PasswordLike = new List<ScanObject>(); Gmsa = new List<ScanObject>(); Notes = new List<string>();
            ClassNames = new Dictionary<string, string>(); Audit = new AuditInfo();
        }
        public string RunAs { get; set; }
        public bool? RunAsPrivileged { get; set; }   // null = unknown (another account was used)
        public List<SchemaAttr> Attributes { get; set; }
        public Dictionary<string, string> ClassNames { get; set; }
        public List<ReadGrant> Grants { get; set; }
        public int ContainersChecked { get; set; }
        public List<EffectiveCount> Effective { get; set; }
        public List<string> PreWin2000 { get; set; }       // display names of broad members
        public List<ScanObject> PasswordLike { get; set; } // description/info that look like passwords (values never shown)
        public List<ScanObject> Gmsa { get; set; }         // gMSAs whose password broad groups can retrieve
        public AuditInfo Audit { get; set; }
        public List<string> Notes { get; set; }
    }

    public sealed class SensitiveAttr
    {
        public string Name; public Risk Risk; public string Category; public string Why; public string Rec;
        public string[] Hosts;   // object classes that carry the attribute; null = any
        public bool NotByAcl;    // read access is not decided by the DACL (gMSA password)
    }

    /// <summary>One line of the exposure table.</summary>
    public sealed class ExposureRow
    {
        public SchemaAttr Attr { get; set; }
        public SensitiveAttr Sensitive { get; set; }
        public string PropertySetName { get; set; }
        public List<ReadGrant> ReadableBy { get; set; }
        public int? YourCount { get; set; }
        public Risk Risk { get; set; }
        public string Verdict { get; set; }
        public string ReadableText
        {
            get
            {
                if (ReadableBy == null || ReadableBy.Count == 0) return "";
                return string.Join(", ", ReadableBy.Select(g => g.Principal).Distinct());
            }
        }
    }

    public static class Exposure
    {
        public const int RP = 0x10, CA = 0x100, GenericAll = 0x10000000, GenericRead = unchecked((int)0x80000000), FullControl = 0xF01FF;

        public static readonly SensitiveAttr[] Catalog =
        {
            S("ms-Mcs-AdmPwd", Risk.High, "LAPS (legacy)", "Legacy Microsoft LAPS stores each computer's local Administrator password here in clear text. Whoever can read it is local admin on that computer.",
              "Grant read only to the help-desk/admin groups that need it (Set-AdmPwdReadPasswordPermission), and check for 'All extended rights' given to broad groups on computer OUs."),
            S("msLAPS-Password", Risk.High, "Windows LAPS", "Windows LAPS stores the local Administrator password here in clear text when password encryption is off.",
              "Turn on password encryption (msLAPS-EncryptedPassword) and limit read access (Set-LapsADReadPasswordPermission)."),
            S("msLAPS-EncryptedPassword", Risk.Medium, "Windows LAPS", "Encrypted Windows LAPS password. Only the principals in the encryption policy can decrypt it, but readers can collect the encrypted blobs.",
              "Limit read access to the groups in the LAPS 'authorized decryptor' policy."),
            S("msLAPS-EncryptedDSRMPassword", Risk.High, "Windows LAPS", "Encrypted DSRM (Directory Services Restore Mode) password of a domain controller.",
              "Only Domain Admins should be able to read it."),
            S("msFVE-RecoveryPassword", Risk.High, "BitLocker", "BitLocker recovery password. Anyone who reads it can unlock the disk of that computer, offline.",
              "Only the help-desk group that does recovery should read it; check permissions on the computer OUs and the msFVE-RecoveryInformation objects."),
            S("msFVE-KeyPackage", Risk.High, "BitLocker", "BitLocker key package that can recover data from a damaged disk.", "Same as msFVE-RecoveryPassword."),
            S("msTPM-OwnerInformation", Risk.Medium, "TPM", "TPM owner authorisation (stored by older Windows versions). It allows TPM management and can help attack BitLocker.",
              "Limit read access; newer Windows versions no longer store it."),
            S("msTPM-InformationForComputer", Risk.Low, "TPM", "Link to the TPM owner information object of a computer.", "Limit read access together with msTPM-OwnerInformation."),
            S("userPassword", Risk.High, "Passwords", "In AD DS userPassword is an ordinary attribute (unless dSHeuristics position 9 is set). Applications sometimes store real passwords in it.",
              "Clear the values, find the application that wrote them and reset the affected passwords."),
            S("unixUserPassword", Risk.High, "Passwords", "Password hash written by old Services for UNIX / NIS tools.", "Clear the values and reset the affected passwords."),
            S("msSFU30Password", Risk.High, "Passwords", "Password hash written by Services for UNIX 3.0.", "Clear the values and reset the affected passwords."),
            S("ms-PKI-AccountCredentials", Risk.Medium, "Credential roaming", "Encrypted private keys and certificates of the user (credential roaming).", "Readable only by the user and admins; check that broad groups cannot read it."),
            S("ms-PKI-DPAPIMasterKeys", Risk.Medium, "Credential roaming", "The user's encrypted DPAPI master keys (credential roaming).", "Readable only by the user and admins."),
            S("ms-PKI-RoamingTimeStamp", Risk.Low, "Credential roaming", "Time stamps of credential roaming.", "No action unless broad groups can also read the credentials."),
            S("msDS-ManagedPassword", Risk.High, "gMSA", "The current password of a group managed service account. Only the principals in msDS-GroupMSAMembership can read it.",
              "Keep the 'principals allowed to retrieve the password' list to the servers that run the service."),
            S("msDS-KeyCredentialLink", Risk.Low, "Windows Hello / keys", "Public keys used for key trust (Windows Hello for Business). Reading is low risk; WRITE access to it is a takeover path (shadow credentials).",
              "Review who can WRITE this attribute."),
            S("msDS-ReplAttributeMetaData", Risk.Info, "Replication metadata", "When and on which DC every attribute last changed, including password changes (unicodePwd row). Useful for forensics and for attackers' reconnaissance.",
              "By design. To limit it, remove Authenticated Users from Pre-Windows 2000 Compatible Access after testing."),
            S("msDS-ReplValueMetaData", Risk.Info, "Replication metadata", "Per-value history of linked attributes: who was added to or removed from a group, when and on which DC.",
              "By design. Same as msDS-ReplAttributeMetaData."),
        };

        private static SensitiveAttr S(string n, Risk r, string c, string why, string rec) { return new SensitiveAttr { Name = n, Risk = r, Category = c, Why = why, Rec = rec, Hosts = HostsOf(n), NotByAcl = n == "msDS-ManagedPassword" }; }

        private static string[] HostsOf(string n)
        {
            if (n.StartsWith("ms-Mcs-") || n.StartsWith("msLAPS-") || n == "msTPM-InformationForComputer") return new[] { "computer" };
            if (n.StartsWith("msFVE-")) return new[] { "msFVE-RecoveryInformation" };
            if (n == "msTPM-OwnerInformation") return new[] { "msTPM-InformationObject", "computer" };
            if (n.StartsWith("ms-PKI-")) return new[] { "user", "inetOrgPerson" };
            if (n == "msDS-ManagedPassword") return new[] { "msDS-GroupManagedServiceAccount" };
            if (n == "userPassword" || n == "unixUserPassword" || n == "msSFU30Password" || n == "msDS-KeyCredentialLink") return new[] { "user", "inetOrgPerson", "computer" };
            return null;
        }

        public static SensitiveAttr FindSensitive(string name) { return Catalog.FirstOrDefault(s => Text.Same(s.Name, name)); }

        /// <summary>Property sets (attributeSecurityGUID values) that permissions are usually granted on.</summary>
        public static readonly Dictionary<string, string> PropertySets = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { "59ba2f42-79a2-11d0-9020-00c04fc2d3cf", "General Information" },
            { "e48d0154-bcf8-11d1-8702-00c04fb96050", "Public Information" },
            { "77b5b886-944a-11d1-aebd-0000f80367c1", "Personal Information" },
            { "e45795b3-9455-11d1-aebd-0000f80367c1", "Web Information" },
            { "e45795b2-9455-11d1-aebd-0000f80367c1", "Phone and Mail Options" },
            { "4c164200-20c0-11d0-a768-00aa006e0529", "Account Restrictions" },
            { "5f202010-79a5-11d0-9020-00c04fc2d4cf", "Logon Information" },
            { "bc0ac240-79a9-11d0-9020-00c04fc2d4cf", "Group Membership" },
            { "c7407360-20bf-11d0-a768-00aa006e0529", "Domain Password and Lockout Policies" },
            { "72e39547-7b18-11d1-adef-00c04fd8d5cd", "DNS Host Name Attributes" },
            { "037088f8-0ae1-11d2-b422-00a0c968f939", "Remote Access Information" },
            { "91e647de-d96f-4b70-9557-d63ff4f3ccd8", "Private Information" },
            { "ffa6f046-ca4b-4feb-b40d-04dfee722543", "MS-TS-GatewayAccess" },
            { "5805bc62-bdc9-4428-a5e2-856a0f4c185e", "Terminal Server License Server" },
            { "6db69a1c-9422-11d1-aebd-0000f80367c1", "Terminal Server" },
        };

        public static readonly Dictionary<string, string> WellKnownClasses = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { "bf967aba-0de6-11d0-a285-00aa003049e2", "user" }, { "bf967a86-0de6-11d0-a285-00aa003049e2", "computer" },
            { "bf967a9c-0de6-11d0-a285-00aa003049e2", "group" }, { "4828cc14-1437-45bc-9b07-ad6f015e5f28", "inetOrgPerson" },
            { "bf967aa5-0de6-11d0-a285-00aa003049e2", "organizationalUnit" }, { "ea715d30-8f53-40d0-bd1e-6109186d782c", "msFVE-RecoveryInformation" },
            { "7b8b558a-93a5-4af7-adca-c017e67f1057", "msDS-GroupManagedServiceAccount" }, { "ce206244-5827-4a86-ba1c-1c0c386c1b64", "msDS-ManagedServiceAccount" },
            { "bf967a8b-0de6-11d0-a285-00aa003049e2", "container" },
        };

        /// <summary>Broad principals: groups that contain (almost) everybody. Returns a display name, or null if the SID is not broad.</summary>
        public static string BroadName(string sid)
        {
            if (string.IsNullOrEmpty(sid)) return null;
            switch (sid)
            {
                case "S-1-1-0": return "Everyone";
                case "S-1-5-7": return "Anonymous Logon";
                case "S-1-5-11": return "Authenticated Users";
                case "S-1-5-32-545": return "Users";
                case "S-1-5-32-554": return "Pre-Windows 2000 Compatible Access";
                case "S-1-5-4": return "Interactive";
                case "S-1-5-2": return "Network";
            }
            if (sid.StartsWith("S-1-5-21-") && sid.EndsWith("-513")) return "Domain Users";
            if (sid.StartsWith("S-1-5-21-") && sid.EndsWith("-515")) return "Domain Computers";
            return null;
        }

        public static string ClassName(ExposureData d, string guid)
        {
            if (string.IsNullOrEmpty(guid) || guid == Guid.Empty.ToString()) return null;
            string n;
            if (d != null && d.ClassNames != null && d.ClassNames.TryGetValue(guid, out n)) return n;
            if (WellKnownClasses.TryGetValue(guid, out n)) return n;
            return guid;
        }

        /// <summary>Reads the DACL of one security descriptor and keeps the read-related entries of broad principals.
        /// Inherited entries are skipped (they repeat an entry made higher up), except for default security descriptors.</summary>
        public static List<ReadGrant> GrantsFrom(RawSecurityDescriptor sd, string where, bool includeInherited, ExposureData d)
        {
            var list = new List<ReadGrant>();
            if (sd == null || sd.DiscretionaryAcl == null) return list;
            foreach (GenericAce ace in sd.DiscretionaryAcl)
            {
                if (!includeInherited && (ace.AceFlags & AceFlags.Inherited) != 0) continue;
                var known = ace as KnownAce;
                if (known == null) continue;
                string sid = known.SecurityIdentifier.Value, who = BroadName(sid);
                if (who == null) continue;
                bool deny = ace.AceType == AceType.AccessDenied || ace.AceType == AceType.AccessDeniedObject;
                bool allow = ace.AceType == AceType.AccessAllowed || ace.AceType == AceType.AccessAllowedObject;
                if (!deny && !allow) continue;
                int mask = known.AccessMask;
                string target = null, applies = null;
                var oa = ace as ObjectAce;
                if (oa != null)
                {
                    if ((oa.ObjectAceFlags & ObjectAceFlags.ObjectAceTypePresent) != 0) target = oa.ObjectAceType.ToString();
                    if ((oa.ObjectAceFlags & ObjectAceFlags.InheritedObjectAceTypePresent) != 0) applies = ClassName(d, oa.InheritedObjectAceType.ToString());
                }
                bool full = (mask & GenericAll) != 0 || (mask & FullControl) == FullControl;
                bool rp = full || (mask & RP) != 0 || (mask & GenericRead) != 0;
                bool ca = full || (mask & CA) != 0;
                if (full) list.Add(new ReadGrant { Where = where, Principal = who, Sid = sid, Kind = "full", Target = target, AppliesTo = applies, Deny = deny });
                else
                {
                    if (rp) list.Add(new ReadGrant { Where = where, Principal = who, Sid = sid, Kind = "rp", Target = target, AppliesTo = applies, Deny = deny });
                    if (ca) list.Add(new ReadGrant { Where = where, Principal = who, Sid = sid, Kind = "ca", Target = target, AppliesTo = applies, Deny = deny });
                }
            }
            return list;
        }

        /// <summary>The object class an entry applies to: its inherited object type, or the class of a default security descriptor.</summary>
        public static string ClassOf(ReadGrant g)
        {
            if (g.AppliesTo != null) return g.AppliesTo;
            const string P = "default permissions of new '";
            if (g.Where != null && g.Where.StartsWith(P)) { int e = g.Where.IndexOf('\'', P.Length); return e > P.Length ? g.Where.Substring(P.Length, e - P.Length) : null; }
            return null;
        }

        private static bool Covers(ReadGrant g, SchemaAttr a)
        {
            return g.Target == null || Text.Same(g.Target, a.Guid) || (a.PropertySet != null && Text.Same(g.Target, a.PropertySet));
        }

        /// <summary>Which broad principals can read attribute a, and where. A confidential attribute needs read property AND
        /// control access (on the attribute or 'all extended rights'). Deny entries for the same principal and place remove the grant.</summary>
        public static List<ReadGrant> ReadersOf(ExposureData d, SchemaAttr a)
        {
            var result = new List<ReadGrant>();
            var sens = FindSensitive(a.Name);
            if (sens != null && sens.NotByAcl) return result;
            foreach (var grp in d.Grants.GroupBy(g => g.Where + "|" + g.Sid + "|" + (g.AppliesTo ?? "")))
            {
                string cls = ClassOf(grp.First());
                if (cls != null && sens != null && sens.Hosts != null && !sens.Hosts.Contains(cls, StringComparer.OrdinalIgnoreCase)) continue;
                var allows = grp.Where(g => !g.Deny).ToList(); var denies = grp.Where(g => g.Deny).ToList();
                var rp = allows.FirstOrDefault(g => (g.Kind == "rp" || g.Kind == "full") && Covers(g, a));
                if (rp == null) continue;
                if (a.Confidential)
                {
                    var ca = allows.FirstOrDefault(g => (g.Kind == "ca" || g.Kind == "full") && (g.Target == null || Text.Same(g.Target, a.Guid)));
                    if (ca == null) continue;
                    if (rp.Kind != "full")
                        rp = ca.Kind == "full" ? ca : new ReadGrant { Where = rp.Where, Principal = rp.Principal, Sid = rp.Sid, Kind = "rp+ca", Target = rp.Target, AppliesTo = rp.AppliesTo };
                }
                if (denies.Any(g => (g.Kind == "rp" || g.Kind == "full") && Covers(g, a))) continue;
                result.Add(rp);
            }
            return result;
        }

        public static string Describe(ReadGrant g, ExposureData d)
        {
            if (g.Kind == "rp+ca") return (g.Target == null ? "read all properties" : "read property") + " + control access" + (g.AppliesTo == null ? "" : " on '" + g.AppliesTo + "' objects");
            string what = g.Kind == "full" ? "full control" : g.Kind == "ca" ? (g.Target == null ? "all extended rights" : "control access") :
                          g.Target == null ? "read all properties" : PropertySets.ContainsKey(g.Target) ? "read property set '" + PropertySets[g.Target] + "'" : "read property";
            return what + (g.AppliesTo == null ? "" : " on '" + g.AppliesTo + "' objects");
        }

        private static readonly string[] SecretWords = { "pass", "pwd", "secret", "token", "apikey", "privatekey", "pin" };

        public static bool LooksSecret(string name)
        {
            string n = (name ?? "").ToLowerInvariant().Replace("-", "");
            if (n == "pwdlastset" || n == "badpwdcount" || n == "badpasswordtime" || n.Contains("passwordexpir") || n.Contains("pwdproperties") ||
                n.Contains("pwdhistorylength") || n.Contains("pwdage") || n.Contains("minpwd") || n.Contains("maxpwd") || n.Contains("passwordsettings") ||
                n.Contains("expir") || n.Contains("pinned") || n.Contains("spinning") || n.Contains("shipping") || n.Contains("passport")) return false;
            return SecretWords.Any(w => n.Contains(w));
        }

        /// <summary>The exposure table. allRows=false keeps only attributes with something to say.</summary>
        public static List<ExposureRow> Rows(ExposureData d, bool allRows)
        {
            var rows = new List<ExposureRow>();
            if (d == null) return rows;
            foreach (var a in d.Attributes.OrderBy(x => x.Name, StringComparer.OrdinalIgnoreCase))
            {
                var s = FindSensitive(a.Name);
                var readers = ReadersOf(d, a);
                var eff = d.Effective.FirstOrDefault(e => Text.Same(e.Attribute, a.Name));
                string ps = a.PropertySet != null && PropertySets.ContainsKey(a.PropertySet) ? PropertySets[a.PropertySet] : null;
                var row = new ExposureRow { Attr = a, Sensitive = s, PropertySetName = ps, ReadableBy = readers, YourCount = eff == null ? (int?)null : eff.Count, Risk = Risk.None };
                bool broad = readers.Count > 0;
                if (s != null && broad && s.Risk >= Risk.Medium)
                { row.Risk = s.Risk; row.Verdict = "Sensitive and readable by " + row.ReadableText; }
                else if (s != null && broad)
                { row.Risk = s.Risk; row.Verdict = "Readable by " + row.ReadableText + " (by design)"; }
                else if (s != null)
                { row.Risk = Risk.None; row.Verdict = a.Confidential ? "Sensitive; confidential, no broad group can read it" : "Sensitive; no broad group can read it"; }
                else if (a.Custom && LooksSecret(a.Name) && !a.Confidential)
                { row.Risk = broad ? Risk.Medium : Risk.Low; row.Verdict = "Custom attribute whose name suggests a secret, not marked confidential" + (broad ? "; readable by " + row.ReadableText : ""); }
                else if (broad)
                { row.Risk = Risk.None; row.Verdict = "Readable by " + row.ReadableText; }
                else
                { row.Verdict = a.Confidential ? "Confidential" : "No broad read permission found"; }
                if (s != null && eff != null && eff.Count > 0 && s.Risk >= Risk.Medium && d.RunAsPrivileged == false)
                { row.Risk = Risk.High; row.Verdict = "You (" + d.RunAs + ", not an admin) could read " + eff.Count + " value(s). " + row.Verdict; }
                if (allRows || s != null || row.Risk > Risk.None) rows.Add(row);
            }
            return rows.OrderByDescending(r => r.Risk).ThenBy(r => r.Sensitive == null).ThenBy(r => r.Attr.Name, StringComparer.OrdinalIgnoreCase).ToList();
        }

        /// <summary>Findings that the Risk Scan shows next to its other checks.</summary>
        public static List<Finding> Findings(ExposureData d)
        {
            var list = new List<Finding>();
            if (d == null) return list;
            foreach (var r in Rows(d, false).Where(x => x.Sensitive != null && x.Risk >= Risk.Medium))
            {
                var objs = r.ReadableBy.Select(g => new ScanObject { Name = g.Principal, Dn = g.Where, Detail = Describe(g, d) }).ToList();
                if (r.YourCount != null && r.YourCount > 0)
                    objs.Insert(0, new ScanObject { Name = d.RunAs, Dn = "(effective test)", Detail = "could read " + r.YourCount + " value(s); ADLens did not read them" });
                list.Add(new Finding { RuleId = "exp-" + r.Attr.Name, Area = "Exposure", Title = r.Sensitive.Category + ": " + r.Attr.Name + " - " + r.Verdict, Risk = r.Risk,
                                       Count = objs.Count, Objects = objs, Why = r.Sensitive.Why, Recommendation = r.Sensitive.Rec, KbKey = "exp.sensitive",
                                       Fix = "dsacls \"" + (objs.Count > 0 && objs[objs.Count - 1].Dn.StartsWith("(") == false ? objs[objs.Count - 1].Dn : "<OU distinguished name>") + "\"   # review, then remove the entry for the broad group" });
            }
            foreach (var r in Rows(d, false).Where(x => x.Sensitive == null && x.Risk >= Risk.Low))
                list.Add(new Finding { RuleId = "exp-custom-" + r.Attr.Name, Area = "Exposure", Title = "Custom attribute '" + r.Attr.Name + "' may hold secrets and is not confidential", Risk = r.Risk,
                                       Count = 1, Objects = new List<ScanObject> { new ScanObject { Name = r.Attr.Name, Dn = "CN=Schema", Detail = r.Verdict } },
                                       Why = "Applications sometimes add attributes for passwords, PINs or keys. Without the confidential bit (searchFlags 0x80) every account with 'read all properties' can read them.",
                                       Recommendation = "Ask the application owner what is stored. If it is secret, set the confidential bit and grant control access only to the readers that need it.",
                                       KbKey = "exp.confidential", Fix = "Set-ADObject \"CN=" + r.Attr.Name + ",$((Get-ADRootDSE).schemaNamingContext)\" -Replace @{searchFlags=(<current> -bor 0x80)}   # Schema Admins, test first" });

            if (d.PreWin2000.Count > 0)
            {
                bool anon = d.PreWin2000.Any(n => n == "Anonymous Logon" || n == "Everyone");
                list.Add(new Finding { RuleId = "prewin2000", Area = "Exposure", Title = "Pre-Windows 2000 Compatible Access contains " + string.Join(", ", d.PreWin2000), Risk = anon ? Risk.High : Risk.Medium,
                    Count = d.PreWin2000.Count, Objects = d.PreWin2000.Select(n => new ScanObject { Name = n, Dn = "CN=Pre-Windows 2000 Compatible Access,CN=Builtin", Detail = "member" }).ToList(),
                    Why = "This group can read every property of all users, groups and inetOrgPerson objects (and more). With " + string.Join(" / ", d.PreWin2000) +
                          " inside, every account" + (anon ? " - even without logging on -" : "") + " can read them, including the replication metadata (when every attribute and password last changed, and the history of group membership).",
                    Recommendation = "Remove the broad members after testing old applications (NT4-era services, some NAS/RADIUS appliances). Anonymous Logon and Everyone should never be members.",
                    KbKey = "exp.prewin2000", Fix = "Remove-ADGroupMember -Identity 'Pre-Windows 2000 Compatible Access' -Members 'S-1-5-11'   # test first" });
            }
            if (d.PasswordLike.Count > 0)
                list.Add(new Finding { RuleId = "pwd-description", Area = "Exposure", Title = "Accounts whose description or info looks like it holds a password", Risk = Risk.Medium,
                    Count = d.PasswordLike.Count, Objects = d.PasswordLike, KbKey = "exp.description",
                    Why = "description and info are readable by every user. Help desks and scripts sometimes write passwords there. (ADLens matched words like 'pass' or 'pwd' and does not show the text.)",
                    Recommendation = "Open each account, remove any password from the text and reset that password.", Fix = "Get-ADUser -Identity '{name}' -Properties description,info   # review" });
            if (d.Gmsa.Count > 0)
                list.Add(new Finding { RuleId = "gmsa-broad", Area = "Exposure", Title = "gMSA passwords that broad groups can retrieve", Risk = Risk.High, Count = d.Gmsa.Count, Objects = d.Gmsa, KbKey = "exp.sensitive",
                    Why = "Every member of the listed group can read the managed password (msDS-ManagedPassword) and log on as the service account.",
                    Recommendation = "Allow only the computer accounts (or a small group of servers) that run the service.",
                    Fix = "Set-ADServiceAccount -Identity '{name}' -PrincipalsAllowedToRetrieveManagedPassword <servers>" });
            var au = d.Audit;
            if (au != null && au.Checked && !au.DsChanges)
                list.Add(new Finding { RuleId = "audit-dschanges", Area = "Exposure", Title = "'Audit Directory Service Changes' is not turned on by the GPOs that apply to domain controllers", Risk = Risk.Medium,
                    Count = 1, Objects = new List<ScanObject> { new ScanObject { Name = "Domain Controllers policy", Dn = au.Sources ?? "", Detail = au.Note } }, KbKey = "exp.audit",
                    Why = "Replication metadata tells you where and when an attribute changed, never who. Event 5136 on the originating DC answers 'who', but only if this audit subcategory is on (and the object has a SACL).",
                    Recommendation = "Enable Advanced Audit Policy > DS Access > Audit Directory Service Changes (Success) in a GPO linked to the Domain Controllers OU, plus Account Management (user and group).",
                    Fix = "auditpol /get /subcategory:\"Directory Service Changes\"   # run on a DC to see the effective setting" });
            return list;
        }
    }
}
