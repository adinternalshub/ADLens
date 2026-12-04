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
        public string Scope { get; set; }        // Exposure.ScopeSelf / ScopeBoth / ScopeChildren / ScopeObject (null in 1.1 snapshots)
        public bool Inherited { get; set; }      // the entry was inherited from a parent (only kept for default permissions)
    }

    /// <summary>A control-access (extended right) entry on the domain head, for any principal.</summary>
    public sealed class RightGrant
    {
        public string Principal { get; set; }
        public string Sid { get; set; }
        public string Right { get; set; }        // display name, e.g. "DS-Replication-Get-Changes-All"
        public string RightGuid { get; set; }    // null = all extended rights
        public bool Deny { get; set; }
        public string Scope { get; set; }
        public bool Broad { get; set; }
    }

    /// <summary>How many objects hold a value the scanning account could see. Values are never requested ("1.1").</summary>
    public sealed class EffectiveCount
    {
        public string Attribute { get; set; }
        public int Count { get; set; }
        public bool Capped { get; set; }         // counting stopped at the cap; there are at least Count values
        public string Status { get; set; }       // null = finished; otherwise why the count is incomplete (timeout, error)
    }

    /// <summary>Second stage of the rating: was the permission condition validated against real data?</summary>
    public enum Validation { None = 0, Populated = 1, NotPopulated = 2, Manual = 3 }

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
            ClassNames = new Dictionary<string, string>(); Audit = new AuditInfo(); DomainRights = new List<RightGrant>();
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
        public List<RightGrant> DomainRights { get; set; }  // extended rights on the domain head (replication rights resolved by GUID); 1.2+
        public string UserPwdSupport { get; set; }          // dSHeuristics position 9 (fUserPwdSupport), null = not read
        public string Domain { get; set; }
    }

    public sealed class SensitiveAttr
    {
        public string Name; public Risk Risk; public string Category; public string Why; public string Rec;
        public string[] Hosts;   // object classes that carry the attribute; null = any
        public bool NotByAcl;    // read access is not decided by the DACL (gMSA password)
        public string Caveat;    // what readability does NOT prove (shown next to the verdict)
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
        public string Condition { get; set; }          // stage 1: what the permissions allow
        public Validation Validation { get; set; }     // stage 2: what the data showed
        public string ValidationText { get; set; }
        public string ValidationLabel
        {
            get
            {
                switch (Validation)
                {
                    case Validation.Populated: return "Populated (" + (YourCount ?? 0) + (Capped ? "+" : "") + ")";
                    case Validation.NotPopulated: return "Not populated";
                    case Validation.Manual: return "Manual validation required";
                    default: return "";
                }
            }
        }
        public bool Capped { get; set; }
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
              "Clear the values, find the application that wrote them and reset the affected passwords.",
              "Readable does not mean an AD password is stored or disclosed. Windows keeps the real account password in unicodePwd, which nobody can read over LDAP. " +
              "userPassword only holds a value if an application or script wrote one, so the permission alone is a condition, not a leak."),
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

        private static SensitiveAttr S(string n, Risk r, string c, string why, string rec, string caveat = null)
        {
            return new SensitiveAttr { Name = n, Risk = r, Category = c, Why = why, Rec = rec, Hosts = HostsOf(n), NotByAcl = n == "msDS-ManagedPassword",
                                       Caveat = caveat };
        }

        /// <summary>objectCategory short names for the host classes, used to keep the population count on an index.</summary>
        public static string CategoryFilter(SensitiveAttr s)
        {
            if (s == null || s.Hosts == null) return null;
            var cats = new List<string>();
            foreach (var h in s.Hosts)
            {
                string c = Text.Same(h, "user") || Text.Same(h, "inetOrgPerson") ? "person" : h;
                if (!cats.Contains(c, StringComparer.OrdinalIgnoreCase)) cats.Add(c);
            }
            return cats.Count == 1 ? "(objectCategory=" + cats[0] + ")" : "(|" + string.Concat(cats.Select(c => "(objectCategory=" + c + ")")) + ")";
        }

        public const string ScopeSelf = "this object only", ScopeBoth = "this object and all descendants", ScopeChildren = "descendants only", ScopeObject = "the object itself";

        // ------------------------------------------------------------------------------------------------- extended rights
        public const string ReplGetChanges = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", ReplGetChangesAll = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
                            ReplFilteredSet = "89e95b76-444d-4c62-991a-0facbeda640c";

        /// <summary>Well-known extended rights (rightsGuid -> name). The reader adds the forest's own CN=Extended-Rights entries.</summary>
        public static readonly Dictionary<string, string> ExtendedRights = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { ReplGetChanges, "DS-Replication-Get-Changes" }, { ReplGetChangesAll, "DS-Replication-Get-Changes-All" },
            { ReplFilteredSet, "DS-Replication-Get-Changes-In-Filtered-Set" },
            { "1131f6ab-9c07-11d1-f79f-00c04fc2dcd2", "DS-Replication-Synchronize" }, { "1131f6ac-9c07-11d1-f79f-00c04fc2dcd2", "DS-Replication-Manage-Topology" },
            { "1131f6ae-9c07-11d1-f79f-00c04fc2dcd2", "Read-Only-Replication-Secret-Synchronization" }, { "f98340fb-7c5b-4cdb-a00b-2ebdfa115a96", "DS-Replication-Monitor-Topology" },
            { "ccc2dc7d-a6ad-4a7a-8846-c04e3cc53501", "Unexpire-Password" }, { "280f369c-67c7-438e-ae98-1d46f3c6f541", "Update-Password-Not-Required-Bit" },
            { "05c74c5e-4deb-43b4-bd9f-86664c2a7fd5", "Enable-Per-User-Reversibly-Encrypted-Password" },
            { "00299570-246d-11d0-a768-00aa006e0529", "User-Force-Change-Password" }, { "ab721a53-1e2f-11d0-9819-00aa0040529b", "User-Change-Password" },
            { "ab721a54-1e2f-11d0-9819-00aa0040529b", "Send-As" }, { "ab721a56-1e2f-11d0-9819-00aa0040529b", "Receive-As" },
            { "0e10c968-78fb-11d2-90d4-00c04f79dc55", "Certificate-Enrollment" }, { "a05b8cc2-17bc-4802-a710-e7c15ab866a2", "Certificate-AutoEnrollment" },
            { "3e0f7e18-2c7a-4c10-ba82-4d926db99a3e", "DS-Clone-Domain-Controller" }, { "e2a36dc9-ae17-47c3-b58b-be34c55ba633", "Create-Inbound-Forest-Trust" },
            { "4ecc03fe-ffc0-4947-b630-eb672a8a9dbc", "DS-Query-Self-Quota" }, { "91e647de-d96f-4b70-9557-d63ff4f3ccd8", "Private-Information" },
            { "ba33815a-4f93-4c76-87f3-57574bff8109", "Migrate-SID-History" }, { "084c93a2-620d-4879-a836-f0ae47de0e89", "DS-Read-Partition-Secrets" },
        };

        /// <summary>Principals that hold replication rights by default (Domain Controllers, Enterprise DCs, RODCs, Administrators, Domain/Enterprise Admins).</summary>
        public static bool ExpectedReplicator(string sid)
        {
            if (string.IsNullOrEmpty(sid)) return false;
            if (sid == "S-1-5-9" || sid == "S-1-5-32-544" || sid == "S-1-5-18") return true;
            return sid.StartsWith("S-1-5-21-") && (sid.EndsWith("-516") || sid.EndsWith("-498") || sid.EndsWith("-521") || sid.EndsWith("-512") || sid.EndsWith("-519"));
        }

        public static string ScopeOf(GenericAce ace, bool objectItself)
        {
            if (objectItself) return ScopeObject;
            var f = ace.AceFlags;
            if ((f & AceFlags.InheritOnly) != 0) return ScopeChildren;
            if ((f & (AceFlags.ContainerInherit | AceFlags.ObjectInherit)) != 0) return ScopeBoth;
            return ScopeSelf;
        }

        /// <summary>Every allow/deny entry with control access on the domain head (any principal). nameOf resolves SIDs; rightNames adds forest rights.</summary>
        public static List<RightGrant> ControlRightsFrom(RawSecurityDescriptor sd, Func<string, string> nameOf, IDictionary<string, string> rightNames)
        {
            var list = new List<RightGrant>();
            if (sd == null || sd.DiscretionaryAcl == null) return list;
            foreach (GenericAce ace in sd.DiscretionaryAcl)
            {
                var known = ace as KnownAce;
                if (known == null) continue;
                bool deny = ace.AceType == AceType.AccessDenied || ace.AceType == AceType.AccessDeniedObject;
                bool allow = ace.AceType == AceType.AccessAllowed || ace.AceType == AceType.AccessAllowedObject;
                if (!deny && !allow) continue;
                int mask = known.AccessMask;
                bool full = (mask & GenericAll) != 0 || (mask & FullControl) == FullControl;
                if (!full && (mask & CA) == 0) continue;
                string target = null;
                var oa = ace as ObjectAce;
                if (oa != null && (oa.ObjectAceFlags & ObjectAceFlags.ObjectAceTypePresent) != 0) target = oa.ObjectAceType.ToString();
                string sid = known.SecurityIdentifier.Value;
                string name = target == null ? (full ? "Full control (includes every extended right)" : "All extended rights (includes replication)") : RightName(target, rightNames);
                list.Add(new RightGrant { Sid = sid, Principal = BroadName(sid) ?? (nameOf == null ? null : nameOf(sid)) ?? sid, Right = name, RightGuid = target,
                                          Deny = deny, Scope = ScopeOf(ace, false), Broad = BroadName(sid) != null });
            }
            return list;
        }

        public static string RightName(string guid, IDictionary<string, string> rightNames)
        {
            string n;
            if (rightNames != null && rightNames.TryGetValue(guid, out n)) return n;
            if (ExtendedRights.TryGetValue(guid, out n)) return n;
            return guid;
        }

        /// <summary>Principals that can replicate secrets (DCSync): Get-Changes plus Get-Changes-All (or all extended rights / full control), not denied,
        /// on this object (not inherit-only). Only replication GUIDs count - read permissions and other extended rights never do.</summary>
        public static List<IGrouping<string, RightGrant>> DcSyncHolders(IEnumerable<RightGrant> rights)
        {
            var result = new List<IGrouping<string, RightGrant>>();
            foreach (var g in rights.Where(r => r.Scope != ScopeChildren).GroupBy(r => r.Sid))
            {
                Func<string, bool> has = guid => g.Any(r => !r.Deny && (r.RightGuid == null || Text.Same(r.RightGuid, guid))) &&
                                                 !g.Any(r => r.Deny && (r.RightGuid == null || Text.Same(r.RightGuid, guid)));
                if (has(ReplGetChanges) && has(ReplGetChangesAll)) result.Add(g);
            }
            return result;
        }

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
                string scope = ScopeOf(ace, includeInherited);
                bool inh = (ace.AceFlags & AceFlags.Inherited) != 0;
                if (full) list.Add(new ReadGrant { Where = where, Principal = who, Sid = sid, Kind = "full", Target = target, AppliesTo = applies, Deny = deny, Scope = scope, Inherited = inh });
                else
                {
                    if (rp) list.Add(new ReadGrant { Where = where, Principal = who, Sid = sid, Kind = "rp", Target = target, AppliesTo = applies, Deny = deny, Scope = scope, Inherited = inh });
                    if (ca) list.Add(new ReadGrant { Where = where, Principal = who, Sid = sid, Kind = "ca", Target = target, AppliesTo = applies, Deny = deny, Scope = scope, Inherited = inh });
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
            // An entry that applies to "this object only" on an OU or container never reaches the users and computers inside it
            // (a frequent false alarm: Authenticated Users 'Read' on the Domain Controllers OU), so it is listed but not counted here.
            foreach (var grp in d.Grants.Where(g => g.Scope != ScopeSelf).GroupBy(g => g.Where + "|" + g.Sid + "|" + (g.AppliesTo ?? "")))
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
                        rp = ca.Kind == "full" ? ca : new ReadGrant { Where = rp.Where, Principal = rp.Principal, Sid = rp.Sid, Kind = "rp+ca", Target = rp.Target, AppliesTo = rp.AppliesTo, Scope = rp.Scope, Inherited = rp.Inherited };
                }
                if (denies.Any(g => (g.Kind == "rp" || g.Kind == "full") && Covers(g, a))) continue;
                result.Add(rp);
            }
            return result;
        }

        /// <summary>Describe() plus where the entry applies: scope, inheritance and, for confidential attributes, the control-access requirement.</summary>
        public static string DescribeFull(ReadGrant g, ExposureData d)
        {
            var parts = new List<string> { Describe(g, d) };
            if (g.Scope != null) parts.Add(g.Scope);
            parts.Add(g.Inherited ? "inherited" : "explicit");
            if (g.Kind == "rp+ca") parts.Add("control access required (confidential)");
            if (g.Deny) parts.Add("DENY");
            return string.Join("; ", parts);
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

        private static readonly string[] Everybody = { "Everyone", "Authenticated Users", "Domain Users", "Users", "Network" };

        /// <summary>Would the scanning account itself be granted access through one of these broad entries? Then an empty count proves "no values".</summary>
        public static bool ScannerCovered(ExposureData d, IEnumerable<ReadGrant> readers)
        {
            if (d.RunAsPrivileged == true) return true;   // an admin sees every value, so 0 means none
            foreach (var g in readers)
            {
                if (Everybody.Contains(g.Principal)) return true;
                if (g.Principal == "Pre-Windows 2000 Compatible Access" && d.PreWin2000.Any(m => Everybody.Contains(m))) return true;
            }
            return false;
        }

        /// <summary>Stage 2 of the rating for one broad-readable sensitive attribute.</summary>
        public static Validation Validate(ExposureData d, SchemaAttr a, List<ReadGrant> readers, EffectiveCount eff, out string text)
        {
            string who = d.RunAs ?? "the scanning account";
            if (a.Constructed) { text = "The attribute is constructed by the DC, so it cannot be counted with a filter. Check it manually on a few objects."; return Validation.Manual; }
            if (eff == null) { text = "Population was not counted in this scan (snapshot from an older version, or the check was skipped)."; return Validation.Manual; }
            if (eff.Status != null) { text = "The population count did not finish (" + eff.Status + "). Re-run, or check manually with a presence filter."; return Validation.Manual; }
            if (eff.Count > 0)
            {
                text = eff.Count + (eff.Capped ? "+" : "") + " object(s) hold a value that " + who + (d.RunAsPrivileged == false ? " (a normal account)" : "") +
                       " could see. ADLens counted them and did not read the values.";
                return Validation.Populated;
            }
            if (ScannerCovered(d, readers))
            {
                text = "No object in " + (d.Domain ?? "the domain") + " holds a value that " + who + " could see, and that account is covered by the broad permission, " +
                       "so nothing is disclosed today. The condition stays: a value written later would be readable.";
                return Validation.NotPopulated;
            }
            text = "No value was visible to " + who + ", but that account is not a member of " + string.Join(", ", readers.Select(r => r.Principal).Distinct()) +
                   ", so an empty count does not prove the attribute is empty. Validate with an account in that group (presence filter, values not needed).";
            return Validation.Manual;
        }

        /// <summary>The exposure table. allRows=false keeps only attributes with something to say.
        /// Rating has two stages: the permission condition (who could read it) and the validated impact (does any object hold a value).
        /// HIGH needs both: a populated secret that a broad group can read.</summary>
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
                var row = new ExposureRow { Attr = a, Sensitive = s, PropertySetName = ps, ReadableBy = readers, YourCount = eff == null ? (int?)null : eff.Count,
                                            Capped = eff != null && eff.Capped, Risk = Risk.None };
                bool broad = readers.Count > 0;
                if (broad) row.Condition = "Readable by " + row.ReadableText;
                if (s != null && broad && s.Risk >= Risk.Low)
                {
                    string vt; row.Validation = Validate(d, a, readers, eff, out vt); row.ValidationText = vt;
                    switch (row.Validation)
                    {
                        case Validation.Populated:
                            row.Risk = s.Risk == Risk.Medium && d.RunAsPrivileged == false ? Risk.High : s.Risk;
                            row.Verdict = "Sensitive, readable by " + row.ReadableText + ", and " + (eff.Count + (eff.Capped ? "+" : "")) + " object(s) hold a value" +
                                          (d.RunAsPrivileged == false ? " that you (" + d.RunAs + ", not an admin) could read" : "") + " - values not read by ADLens";
                            break;
                        case Validation.NotPopulated:
                            row.Risk = Risk.Low;
                            row.Verdict = "Permission condition only: readable by " + row.ReadableText + ", but no object holds a value (nothing disclosed)";
                            break;
                        default:
                            row.Risk = s.Risk >= Risk.High ? Risk.Medium : Risk.Low;
                            row.Verdict = "Permission condition: readable by " + row.ReadableText + "; manual validation required";
                            break;
                    }
                }
                else if (s != null && broad)
                { row.Risk = s.Risk; row.Verdict = "Readable by " + row.ReadableText + " (by design)"; }
                else if (s != null)
                { row.Risk = Risk.None; row.Verdict = a.Confidential ? "Sensitive; confidential, no broad group can read it" : "Sensitive; no broad group can read it"; }
                else if (a.Custom && LooksSecret(a.Name) && !a.Confidential)
                {
                    row.Risk = broad ? Risk.Medium : Risk.Low;
                    row.Verdict = "Custom attribute whose name suggests a secret, not marked confidential" + (broad ? "; readable by " + row.ReadableText : "") + " - ask the owner what it holds";
                    row.Validation = Validation.Manual; row.ValidationText = "ADLens does not count custom attributes. Ask the application owner what is stored, or check a few objects.";
                }
                else if (broad)
                { row.Risk = Risk.None; row.Verdict = "Readable by " + row.ReadableText; }
                else
                { row.Verdict = a.Confidential ? "Confidential" : "No broad read permission found"; }
                if (allRows || s != null || row.Risk > Risk.None) rows.Add(row);
            }
            return rows.OrderByDescending(r => r.Risk).ThenBy(r => r.Sensitive == null).ThenBy(r => r.Attr.Name, StringComparer.OrdinalIgnoreCase).ToList();
        }

        /// <summary>The caveat shown with a sensitive attribute (userPassword also explains dSHeuristics position 9).</summary>
        public const string GenericCaveat = "The permission says these groups could read the attribute; it does not say that any object holds a value. ADLens counts populated objects without reading them.";

        /// <summary>What a readable verdict does not prove. The generic line is left out once stage 2 has proved a value exists.</summary>
        public static string CaveatFor(ExposureData d, SensitiveAttr s, Validation v = Validation.None)
        {
            if (s == null) return null;
            string c = s.Caveat ?? (v == Validation.Populated ? null : GenericCaveat);
            if (c == null) return null;
            if (Text.Same(s.Name, "userPassword") && d != null && d.UserPwdSupport != null)
                c += d.UserPwdSupport == "1" ? " In this forest dSHeuristics position 9 is 1: a write to userPassword sets the real password and is not kept as readable text."
                                             : " In this forest dSHeuristics position 9 is not set, so userPassword is an ordinary attribute: check who writes to it.";
            return c;
        }

        /// <summary>Findings that the Risk Scan shows next to its other checks.</summary>
        public static List<Finding> Findings(ExposureData d)
        {
            var list = new List<Finding>();
            if (d == null) return list;
            foreach (var r in Rows(d, false).Where(x => x.Sensitive != null && x.Risk >= Risk.Low && x.Validation != Validation.None))
            {
                var objs = new List<ScanObject> { new ScanObject { Name = "Validation: " + r.ValidationLabel, Dn = "(stage 2: does any object hold a value?)", Detail = r.ValidationText } };
                objs.AddRange(r.ReadableBy.Select(g => new ScanObject { Name = g.Principal, Dn = g.Where, Detail = DescribeFull(g, d) }));
                string why = (r.Sensitive.Why + " " + (CaveatFor(d, r.Sensitive, r.Validation) ?? "")).Trim();
                string rec = r.Validation == Validation.Populated ? r.Sensitive.Rec
                           : r.Validation == Validation.NotPopulated ? "Configuration review: nothing is exposed today. Remove the broad read entry when convenient, so that a value written later is not readable by everybody. " + r.Sensitive.Rec
                           : "Confirm whether any object holds a value (count with a presence filter, for example Get-ADObject -LDAPFilter '(" + r.Attr.Name + "=*)' -ResultSetSize 1, run as a member of the broad group). " + r.Sensitive.Rec;
                string where = r.ReadableBy.Select(g => g.Where).FirstOrDefault(w => w != null && !w.StartsWith("default permissions"));
                list.Add(new Finding { RuleId = "exp-" + r.Attr.Name, Area = "Exposure", Title = r.Sensitive.Category + ": " + r.Attr.Name + " readable by " + r.ReadableText +
                                               (r.Validation == Validation.Populated ? " and populated" : r.Validation == Validation.NotPopulated ? " (no values today)" : " (manual validation required)"), Risk = r.Risk,
                                       Count = objs.Count - 1, Objects = objs, Why = why, Recommendation = rec, KbKey = "exp.sensitive",
                                       Fix = "dsacls \"" + (where ?? "<OU distinguished name>") + "\"   # review, then remove the entry for the broad group" });
            }
            foreach (var r in Rows(d, false).Where(x => x.Sensitive == null && x.Risk >= Risk.Low))
                list.Add(new Finding { RuleId = "exp-custom-" + r.Attr.Name, Area = "Exposure", Title = "Custom attribute '" + r.Attr.Name + "' may hold secrets and is not confidential (manual validation required)", Risk = r.Risk,
                                       Count = 1, Objects = new List<ScanObject> { new ScanObject { Name = r.Attr.Name, Dn = "CN=Schema", Detail = r.Verdict } },
                                       Why = "Applications sometimes add attributes for passwords, PINs or keys. Without the confidential bit (searchFlags 0x80) every account with 'read all properties' can read them. The name is only a hint: ADLens does not read or count custom attributes.",
                                       Recommendation = "Ask the application owner what is stored. If it is secret, set the confidential bit and grant control access only to the readers that need it.",
                                       KbKey = "exp.confidential", Fix = "Set-ADObject \"CN=" + r.Attr.Name + ",$((Get-ADRootDSE).schemaNamingContext)\" -Replace @{searchFlags=(<current> -bor 0x80)}   # Schema Admins, test first" });

            if (d.PreWin2000.Count > 0)
            {
                bool anon = d.PreWin2000.Any(n => n == "Anonymous Logon" || n == "Everyone");
                list.Add(new Finding { RuleId = "prewin2000", Area = "Exposure", Title = (anon ? "" : "Configuration review: ") + "Pre-Windows 2000 Compatible Access contains " + string.Join(", ", d.PreWin2000), Risk = anon ? Risk.High : Risk.Medium,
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
            if (d.DomainRights != null && d.DomainRights.Count > 0)
            {
                foreach (var g in DcSyncHolders(d.DomainRights).Where(x => !ExpectedReplicator(x.Key)))
                {
                    var first = g.First();
                    list.Add(new Finding { RuleId = "dcsync-" + g.Key, Area = "Exposure", Title = "Replication rights (DCSync) on the domain for " + first.Principal, Risk = first.Broad ? Risk.High : Risk.Medium,
                        Count = 1, KbKey = "exp.dcsync",
                        Objects = g.Select(r => new ScanObject { Name = first.Principal, Dn = d.Domain ?? "domain head", Detail = r.Right + (r.RightGuid == null ? "" : " {" + r.RightGuid + "}") + "; " + r.Scope + (r.Deny ? "; DENY" : "") }).ToList(),
                        Why = "DS-Replication-Get-Changes {" + ReplGetChanges + "} together with DS-Replication-Get-Changes-All {" + ReplGetChangesAll + "} lets the holder ask a DC for every password hash (DCSync). " +
                              "ADLens resolves these GUIDs explicitly; read permissions and other extended rights are never treated as DCSync.",
                        Recommendation = first.Broad ? "Remove the entry now: a broad group must never hold replication rights." :
                                         "Confirm the business need. Expected holders are directory sync accounts (Entra Connect MSOL_/Sync_ accounts) and some backup or identity products; anything else should be removed.",
                        Fix = "dsacls \"" + (d.Domain ?? "<domain DN>") + "\" | findstr /i \"Replicating\"   # review; remove with dsacls /R only after confirming" });
                }
                var other = d.DomainRights.Where(r => r.Broad && !r.Deny && r.RightGuid != null && r.RightGuid != ReplGetChanges && r.RightGuid != ReplGetChangesAll && r.RightGuid != ReplFilteredSet).ToList();
                if (other.Count > 0)
                    list.Add(new Finding { RuleId = "domain-extrights", Area = "Exposure", Title = "Extended rights of broad groups on the domain head (not replication rights)", Risk = Risk.Info, Count = other.Count, KbKey = "exp.dcsync",
                        Objects = other.Select(r => new ScanObject { Name = r.Principal, Dn = d.Domain ?? "domain head", Detail = r.Right + " {" + r.RightGuid + "}; " + r.Scope }).ToList(),
                        Why = "Resolved by GUID so they are not confused with DCSync. Authenticated Users holds Unexpire-Password, Update-Password-Not-Required-Bit and Enable-Per-User-Reversibly-Encrypted-Password by default; they control password flags, not secret replication.",
                        Recommendation = "No action for the three defaults. Review any other right in this list against a business need.",
                        Fix = "dsacls \"" + (d.Domain ?? "<domain DN>") + "\"   # review" });
            }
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
