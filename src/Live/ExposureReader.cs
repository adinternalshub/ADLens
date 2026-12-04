// ADLens - ExposureReader.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
// Collects what the Attribute Exposure check needs - read-only, as a normal user:
//   the schema (every attribute and its confidential flag), the DACLs of the domain head, OUs and containers (owner and SACL are not
//   requested), the default permissions of new users/computers/groups, Pre-Windows 2000 Compatible Access members, gMSA retrievers,
//   the audit settings in the domain controllers' GPOs (SYSVOL), and per sensitive attribute how many values the scanning account
//   could read. Values of sensitive attributes are never requested: the effective test asks for no attributes at all ("1.1").
using System;
using System.Collections.Generic;
using System.DirectoryServices.Protocols;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using ADLens.Core;
using ADLens.Core.Replication;

namespace ADLens.Live
{
    public static class ExposureReader
    {
        private static readonly string[] DefaultSdClasses = { "user", "computer", "group", "inetOrgPerson", "msFVE-RecoveryInformation" };

        public static ExposureData Read(LdapSession ldap, Creds creds, Action<string> progress)
        {
            var d = new ExposureData();
            Action<string> say = m => { if (progress != null) progress(m); };
            var root = ldap.RootDse("defaultNamingContext", "schemaNamingContext");
            string nc = LdapSession.Str(root, "defaultNamingContext"), schema = LdapSession.Str(root, "schemaNamingContext");
            d.RunAs = creds == null ? Environment.UserDomainName + "\\" + Environment.UserName : creds.Display;
            d.RunAsPrivileged = creds == null ? IsPrivilegedToken() : (bool?)null;

            say("Reading the schema (every attribute)...");
            foreach (var e in ldap.SearchPaged(schema, "(objectClass=attributeSchema)", 200000, "lDAPDisplayName", "schemaIDGUID", "attributeSecurityGUID", "searchFlags", "systemFlags"))
            {
                string name = LdapSession.Str(e, "lDAPDisplayName"); var g = GuidOf(e, "schemaIDGUID");
                if (name == null || g == null) continue;
                d.Attributes.Add(new SchemaAttr { Name = name, Guid = g, PropertySet = GuidOf(e, "attributeSecurityGUID"),
                                                  SearchFlags = LdapSession.Int(e, "searchFlags") ?? 0, SystemFlags = LdapSession.Int(e, "systemFlags") ?? 0 });
            }
            var defaultSds = new Dictionary<string, string>();
            foreach (var e in ldap.SearchPaged(schema, "(objectClass=classSchema)", 50000, "lDAPDisplayName", "schemaIDGUID", "defaultSecurityDescriptor"))
            {
                string name = LdapSession.Str(e, "lDAPDisplayName"); var g = GuidOf(e, "schemaIDGUID");
                if (name == null || g == null) continue;
                d.ClassNames[g] = name;
                if (DefaultSdClasses.Contains(name, StringComparer.OrdinalIgnoreCase)) defaultSds[name] = LdapSession.Str(e, "defaultSecurityDescriptor");
            }
            if (d.Attributes.Count == 0) d.Notes.Add("The schema could not be read with this account; the attribute list is empty.");

            say("Reading permissions of the domain, OUs and containers (DACL only)...");
            var sdControl = new SecurityDescriptorFlagControl(System.DirectoryServices.Protocols.SecurityMasks.Dacl);
            var holders = ldap.SearchPagedWith(nc, "(|(objectClass=domainDNS)(objectClass=organizationalUnit)(objectClass=container)(objectClass=builtinDomain))",
                                               SearchScope.Subtree, 50000, new DirectoryControl[] { sdControl }, "nTSecurityDescriptor");
            foreach (var e in holders)
            {
                var sd = SdOf(e, "nTSecurityDescriptor");
                if (sd == null) continue;
                d.ContainersChecked++;
                d.Grants.AddRange(Exposure.GrantsFrom(sd, e.DistinguishedName, false, d));
            }
            if (d.ContainersChecked == 0) d.Notes.Add("No permissions could be read (nTSecurityDescriptor). The 'readable by' column is empty.");
            foreach (var kv in defaultSds)
            {
                if (string.IsNullOrEmpty(kv.Value)) continue;
                try { d.Grants.AddRange(Exposure.GrantsFrom(new RawSecurityDescriptor(kv.Value), "default permissions of new '" + kv.Key + "' objects", true, d)); }
                catch (Exception ex) { d.Notes.Add("Could not read the default permissions of '" + kv.Key + "': " + ex.Message); }
            }

            say("Checking Pre-Windows 2000 Compatible Access...");
            foreach (var m in ldap.ReadAllValues("CN=Pre-Windows 2000 Compatible Access,CN=Builtin," + nc, "member"))
            {
                string rdn = DsaName.FirstRdnValue(m) ?? m, broad = Exposure.BroadName(rdn);
                if (broad != null) d.PreWin2000.Add(broad);
            }

            say("Counting what this account can read (values are never read)...");
            foreach (var s in Exposure.Catalog)
            {
                if (!d.Attributes.Any(a => Text.Same(a.Name, s.Name)) || s.Risk < Risk.Low) continue;
                if (s.Name.StartsWith("msDS-Repl")) continue;   // constructed: cannot be used in a filter
                int n = ldap.SearchPagedWith(nc, "(" + s.Name + "=*)", SearchScope.Subtree, 100000, null, "1.1").Count;
                d.Effective.Add(new EffectiveCount { Attribute = s.Name, Count = n });
            }

            say("Looking for passwords written in description or info...");
            foreach (var e in ldap.SearchPaged(nc, "(&(|(objectCategory=person)(objectCategory=computer))(|(description=*pass*)(info=*pass*)(description=*pwd*)(info=*pwd*)(description=*kennwort*)(description=*wachtwoord*)))",
                                               500, "sAMAccountName", "cn"))
                d.PasswordLike.Add(new ScanObject { Name = LdapSession.Str(e, "sAMAccountName") ?? LdapSession.Str(e, "cn"), Dn = e.DistinguishedName, Detail = "description/info matches 'pass' or 'pwd' (text not shown)" });

            say("Checking who can retrieve gMSA passwords...");
            foreach (var e in ldap.SearchPaged(nc, "(objectClass=msDS-GroupManagedServiceAccount)", 5000, "sAMAccountName", "msDS-GroupMSAMembership"))
            {
                var sd = SdOf(e, "msDS-GroupMSAMembership");
                if (sd == null) continue;
                var broad = Exposure.GrantsFrom(sd, e.DistinguishedName, true, d).Where(g => !g.Deny).Select(g => g.Principal).Distinct().ToList();
                if (broad.Count > 0)
                    d.Gmsa.Add(new ScanObject { Name = LdapSession.Str(e, "sAMAccountName"), Dn = e.DistinguishedName, Detail = "password retrievable by " + string.Join(", ", broad) });
            }

            say("Reading the audit settings of the domain controllers' GPOs (SYSVOL)...");
            d.Audit = ReadAudit(ldap, nc, creds);
            return d;
        }

        private static string GuidOf(SearchResultEntry e, string attr)
        {
            var b = Bytes(e, attr);
            return b != null && b.Length == 16 ? new Guid(b).ToString() : null;
        }

        private static byte[] Bytes(SearchResultEntry e, string attr)
        {
            if (e == null || !e.Attributes.Contains(attr)) return null;
            var v = e.Attributes[attr].GetValues(typeof(byte[]));
            return v.Length > 0 ? (byte[])v[0] : null;
        }

        private static RawSecurityDescriptor SdOf(SearchResultEntry e, string attr)
        {
            var b = Bytes(e, attr);
            if (b == null) return null;
            try { return new RawSecurityDescriptor(b, 0); } catch { return null; }
        }

        /// <summary>Is the current Windows logon a member of an admin group? (Domain/Enterprise/Schema Admins, Administrators, Account/Server/Backup Operators.)</summary>
        private static bool? IsPrivilegedToken()
        {
            try
            {
                var id = WindowsIdentity.GetCurrent();
                if (id.Groups == null) return null;
                foreach (var g in id.Groups)
                {
                    string s = g.Value;
                    if (s == "S-1-5-32-544" || s == "S-1-5-32-548" || s == "S-1-5-32-549" || s == "S-1-5-32-551") return true;
                    if (s.StartsWith("S-1-5-21-") && (s.EndsWith("-512") || s.EndsWith("-518") || s.EndsWith("-519"))) return true;
                }
                return false;
            }
            catch { return null; }
        }

        // ------------------------------------------------------------------------------------------------- audit policy (SYSVOL)
        private const string DsChanges = "0cce923c-69ae-11d9-bed3-505054503030", UserMgmt = "0cce9235-69ae-11d9-bed3-505054503030", GroupMgmt = "0cce9237-69ae-11d9-bed3-505054503030";

        private static AuditInfo ReadAudit(LdapSession ldap, string nc, Creds creds)
        {
            var a = new AuditInfo();
            if (creds != null) { a.Note = "Skipped: SYSVOL is read with your own logon, and another account was chosen."; return a; }
            string dns = string.Join(".", nc.Split(',').Where(p => p.Trim().StartsWith("DC=", StringComparison.OrdinalIgnoreCase)).Select(p => p.Trim().Substring(3)));
            var guids = new List<string>();
            foreach (var dn in new[] { "OU=Domain Controllers," + nc, nc })
            {
                var e = ldap.Base(dn, "gPLink");
                string link = LdapSession.Str(e, "gPLink") ?? "";
                foreach (var part in link.Split(new[] { '[' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    int i = part.IndexOf("{"), j = part.IndexOf("}");
                    if (i < 0 || j < i) continue;
                    if (part.TrimEnd(']').EndsWith(";1") || part.TrimEnd(']').EndsWith(";3")) continue;   // link disabled
                    string g = part.Substring(i, j - i + 1);
                    if (!guids.Contains(g, StringComparer.OrdinalIgnoreCase)) guids.Add(g);
                }
            }
            var sources = new List<string>(); int read = 0;
            foreach (var g in guids)
            {
                string basePath = @"\\" + dns + @"\SYSVOL\" + dns + @"\Policies\" + g + @"\MACHINE\Microsoft\Windows NT\";
                try
                {
                    string csv = basePath + @"Audit\audit.csv";
                    if (File.Exists(csv))
                    {
                        read++;
                        foreach (var line in File.ReadAllLines(csv).Skip(1))
                        {
                            var c = line.Split(',');
                            if (c.Length < 7) continue;
                            int val; int.TryParse(c[6].Trim(), out val);
                            bool success = (val & 1) != 0;
                            string sub = c[3].Trim().Trim('{', '}').ToLowerInvariant(), name = c[2];
                            if (!success) continue;
                            if (sub == DsChanges || Text.Has(name, "Directory Service Changes")) { a.DsChanges = true; sources.Add(g + " (audit.csv)"); }
                            if (sub == UserMgmt || Text.Has(name, "User Account Management")) a.UserManagement = true;
                            if (sub == GroupMgmt || Text.Has(name, "Security Group Management")) a.GroupManagement = true;
                        }
                    }
                    string inf = basePath + @"SecEdit\GptTmpl.inf";
                    if (File.Exists(inf))
                    {
                        read++;
                        foreach (var line in File.ReadAllLines(inf, Encoding.Unicode))
                        {
                            var kv = line.Split('=');
                            if (kv.Length != 2) continue;
                            int v; if (!int.TryParse(kv[1].Trim(), out v) || (v & 1) == 0) continue;
                            if (Text.Same(kv[0].Trim(), "AuditDSAccess")) { a.DsChanges = true; sources.Add(g + " (legacy 'Audit directory service access')"); }
                            if (Text.Same(kv[0].Trim(), "AuditAccountManage")) { a.UserManagement = true; a.GroupManagement = true; }
                        }
                    }
                }
                catch (Exception ex) { a.Note = "Could not read " + basePath + ": " + ex.Message; }
            }
            a.Checked = read > 0;
            a.Sources = sources.Count > 0 ? string.Join("; ", sources.Distinct()) : string.Join(", ", guids);
            if (!a.Checked && a.Note == null) a.Note = "No audit settings found in SYSVOL for the GPOs linked to the Domain Controllers OU or the domain.";
            else if (a.Note == null) a.Note = "Checked " + guids.Count + " GPO(s) linked to the Domain Controllers OU and the domain. Local policy and auditpol settings on the DCs are not visible here.";
            return a;
        }
    }
}
