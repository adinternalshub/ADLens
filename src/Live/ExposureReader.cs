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
    /// <summary>The exposure check as parallel tasks. Phase 1 reads the schema, permissions and settings side by side; the
    /// permissions are parsed once the class names are known; phase 2 runs one scoped, capped population count per sensitive
    /// attribute (values are never requested) plus the domain-head extended rights, again in parallel.</summary>
    public sealed class ExposureJob
    {
        private static readonly string[] DefaultSdClasses = { "user", "computer", "group", "inetOrgPerson", "msFVE-RecoveryInformation" };
        private readonly ParallelScanner _ps; private readonly Creds _creds; private readonly Action<string> _say;
        private readonly ExposureData _d = new ExposureData();
        private readonly object _gate = new object();
        private string _nc, _schema, _config;
        private readonly Dictionary<string, string> _defaultSds = new Dictionary<string, string>();
        private readonly List<KeyValuePair<string, byte[]>> _rawSds = new List<KeyValuePair<string, byte[]>>();
        private readonly List<KeyValuePair<SearchResultEntry, byte[]>> _gmsaRaw = new List<KeyValuePair<SearchResultEntry, byte[]>>();
        private readonly Dictionary<string, string> _rightNames = new Dictionary<string, string>(Exposure.ExtendedRights, StringComparer.OrdinalIgnoreCase);

        public ExposureJob(ParallelScanner ps, Creds creds, Action<string> progress)
        {
            _ps = ps; _creds = creds; _say = m => { if (progress != null) progress(m); };
            var root = ps.Primary.RootDse("defaultNamingContext", "schemaNamingContext", "configurationNamingContext");
            _nc = LdapSession.Str(root, "defaultNamingContext"); _schema = LdapSession.Str(root, "schemaNamingContext");
            _config = LdapSession.Str(root, "configurationNamingContext");
            _d.Domain = _nc;
            _d.RunAs = creds == null ? Environment.UserDomainName + "\\" + Environment.UserName : creds.Display;
            _d.RunAsPrivileged = creds == null ? ExposureReader.IsPrivilegedToken() : (bool?)null;
        }

        public List<ScanTask> Phase1()
        {
            var d = _d; string nc = _nc, schema = _schema;
            return new List<ScanTask>
            {
                new ScanTask("Exposure: schema attributes", ldap =>
                {
                    var list = new List<SchemaAttr>();
                    foreach (var e in ldap.SearchPaged(schema, "(objectClass=attributeSchema)", 200000, "lDAPDisplayName", "schemaIDGUID", "attributeSecurityGUID", "searchFlags", "systemFlags"))
                    {
                        string name = LdapSession.Str(e, "lDAPDisplayName"); var g = ExposureReader.GuidOf(e, "schemaIDGUID");
                        if (name == null || g == null) continue;
                        list.Add(new SchemaAttr { Name = name, Guid = g, PropertySet = ExposureReader.GuidOf(e, "attributeSecurityGUID"),
                                                  SearchFlags = LdapSession.Int(e, "searchFlags") ?? 0, SystemFlags = LdapSession.Int(e, "systemFlags") ?? 0 });
                    }
                    lock (_gate) d.Attributes.AddRange(list);
                }),
                new ScanTask("Exposure: classes and default permissions", ldap =>
                {
                    foreach (var e in ldap.SearchPaged(schema, "(objectClass=classSchema)", 50000, "lDAPDisplayName", "schemaIDGUID", "defaultSecurityDescriptor"))
                    {
                        string name = LdapSession.Str(e, "lDAPDisplayName"); var g = ExposureReader.GuidOf(e, "schemaIDGUID");
                        if (name == null || g == null) continue;
                        lock (_gate)
                        {
                            d.ClassNames[g] = name;
                            if (DefaultSdClasses.Contains(name, StringComparer.OrdinalIgnoreCase)) _defaultSds[name] = LdapSession.Str(e, "defaultSecurityDescriptor");
                        }
                    }
                }),
                new ScanTask("Exposure: permissions of the domain, OUs and containers", ldap =>
                {
                    var sdControl = new SecurityDescriptorFlagControl(System.DirectoryServices.Protocols.SecurityMasks.Dacl);
                    foreach (var e in ldap.SearchPagedWith(nc, "(|(objectClass=domainDNS)(objectClass=organizationalUnit)(objectClass=container)(objectClass=builtinDomain))",
                                                           SearchScope.Subtree, 50000, new DirectoryControl[] { sdControl }, "nTSecurityDescriptor"))
                    {
                        var b = ExposureReader.Bytes(e, "nTSecurityDescriptor");
                        if (b != null) lock (_gate) _rawSds.Add(new KeyValuePair<string, byte[]>(e.DistinguishedName, b));
                    }
                }),
                new ScanTask("Exposure: Pre-Windows 2000 Compatible Access", ldap =>
                {
                    foreach (var m in ldap.ReadAllValues("CN=Pre-Windows 2000 Compatible Access,CN=Builtin," + nc, "member"))
                    {
                        string rdn = DsaName.FirstRdnValue(m) ?? m, broad = Exposure.BroadName(rdn);
                        if (broad != null) lock (_gate) d.PreWin2000.Add(broad);
                    }
                }),
                new ScanTask("Exposure: extended-right names and dSHeuristics", ldap =>
                {
                    if (_config == null) return;
                    foreach (var e in ldap.Search("CN=Extended-Rights," + _config, "(objectClass=controlAccessRight)", SearchScope.OneLevel, "rightsGuid", "displayName", "cn"))
                    {
                        string g = LdapSession.Str(e, "rightsGuid"), n = LdapSession.Str(e, "displayName") ?? LdapSession.Str(e, "cn");
                        if (g != null && n != null) lock (_gate) if (!_rightNames.ContainsKey(g)) _rightNames[g] = n;
                    }
                    var ds = ldap.Base("CN=Directory Service,CN=Windows NT,CN=Services," + _config, "dSHeuristics");
                    string h = LdapSession.Str(ds, "dSHeuristics") ?? "";
                    d.UserPwdSupport = h.Length >= 9 ? h.Substring(8, 1) : "0 (not set)";
                }),
                new ScanTask("Exposure: passwords written in description or info", ldap =>
                {
                    // Prefix-free substring searches are slow on big domains: bounded by the server time limit, partial results are kept.
                    var list = new List<ScanObject>();
                    foreach (var e in ldap.SearchPaged(nc, "(&(|(objectCategory=person)(objectCategory=computer))(|(description=*pass*)(info=*pass*)(description=*pwd*)(info=*pwd*)(description=*kennwort*)(description=*wachtwoord*)))",
                                                       500, "sAMAccountName", "cn"))
                        list.Add(new ScanObject { Name = LdapSession.Str(e, "sAMAccountName") ?? LdapSession.Str(e, "cn"), Dn = e.DistinguishedName, Detail = "description/info matches 'pass' or 'pwd' (text not shown)" });
                    lock (_gate) d.PasswordLike.AddRange(list);
                }),
                new ScanTask("Exposure: gMSA password readers", ldap =>
                {
                    foreach (var e in ldap.SearchPaged(nc, "(objectClass=msDS-GroupManagedServiceAccount)", 5000, "sAMAccountName", "msDS-GroupMSAMembership"))
                    {
                        var b = ExposureReader.Bytes(e, "msDS-GroupMSAMembership");
                        if (b != null) lock (_gate) _gmsaRaw.Add(new KeyValuePair<SearchResultEntry, byte[]>(e, b));
                    }
                }),
                new ScanTask("Exposure: audit settings in SYSVOL", ldap =>
                {
                    // SYSVOL is a file share: an unreachable DFS target can block File.Exists for minutes. Watchdog it.
                    AuditInfo a = null; Exception err;
                    bool done = ParallelScanner.RunWithTimeout(() => a = ExposureReader.ReadAudit(ldap, nc, _creds), TimeSpan.FromSeconds(Math.Max(15, Math.Min(60, _ps.Options.TimeLimitSeconds))), out err);
                    if (!done) a = new AuditInfo { Note = "SYSVOL did not answer in time; audit settings were not checked." };
                    else if (err != null) a = new AuditInfo { Note = "Could not read SYSVOL: " + err.Message };
                    d.Audit = a;
                    if (!done) _ps.Note("Audit settings (SYSVOL): timed out");
                }),
            };
        }

        /// <summary>Parses what phase 1 collected, runs phase 2 and returns the data.</summary>
        public ExposureData Finish()
        {
            var d = _d;
            if (d.Attributes.Count == 0) d.Notes.Add("The schema could not be read with this account; the attribute list is empty.");
            byte[] head = null;
            foreach (var kv in _rawSds)
            {
                RawSecurityDescriptor sd;
                try { sd = new RawSecurityDescriptor(kv.Value, 0); } catch { continue; }
                d.ContainersChecked++;
                d.Grants.AddRange(Exposure.GrantsFrom(sd, kv.Key, false, d));
                if (Text.Same(kv.Key, _nc)) head = kv.Value;
            }
            if (d.ContainersChecked == 0) d.Notes.Add("No permissions could be read (nTSecurityDescriptor). The 'readable by' column is empty.");
            foreach (var kv in _defaultSds)
            {
                if (string.IsNullOrEmpty(kv.Value)) continue;
                try { d.Grants.AddRange(Exposure.GrantsFrom(new RawSecurityDescriptor(kv.Value), "default permissions of new '" + kv.Key + "' objects", true, d)); }
                catch (Exception ex) { d.Notes.Add("Could not read the default permissions of '" + kv.Key + "': " + ex.Message); }
            }
            foreach (var kv in _gmsaRaw)
            {
                RawSecurityDescriptor sd;
                try { sd = new RawSecurityDescriptor(kv.Value, 0); } catch { continue; }
                var broad = Exposure.GrantsFrom(sd, kv.Key.DistinguishedName, true, d).Where(g => !g.Deny).Select(g => g.Principal).Distinct().ToList();
                if (broad.Count > 0)
                    d.Gmsa.Add(new ScanObject { Name = LdapSession.Str(kv.Key, "sAMAccountName"), Dn = kv.Key.DistinguishedName, Detail = "password retrievable by " + string.Join(", ", broad) });
            }

            _say("Counting populated values (values are never read)...");
            var tasks = new List<ScanTask>();
            int cap = _ps.Options.CountCap;
            foreach (var s0 in Exposure.Catalog)
            {
                var s = s0;
                if (!d.Attributes.Any(a => Text.Same(a.Name, s.Name)) || s.Risk < Risk.Low || s.NotByAcl) continue;
                if (s.Name.StartsWith("msDS-Repl")) continue;   // constructed: cannot be used in a filter
                tasks.Add(new ScanTask("Population count: " + s.Name, ldap =>
                {
                    string cat = Exposure.CategoryFilter(s), filter = cat == null ? "(" + s.Name + "=*)" : "(&" + cat + "(" + s.Name + "=*))";
                    bool capped, complete;
                    int n = ldap.Count(_nc, filter, cap, out capped, out complete);
                    var ec = new EffectiveCount { Attribute = s.Name, Count = n, Capped = capped, Status = complete ? null : "time or size limit reached" };
                    lock (_gate) d.Effective.Add(ec);
                }));
            }
            if (head != null)
            {
                var headBytes = head;
                tasks.Add(new ScanTask("Exposure: extended rights on the domain head", ldap =>
                {
                    var names = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    Func<string, string> nameOf = sid =>
                    {
                        string n;
                        if (names.TryGetValue(sid, out n)) return n;
                        n = Exposure.BroadName(sid);
                        if (n == null)
                        {
                            try { var e = ldap.Base("<SID=" + sid + ">", "sAMAccountName"); n = LdapSession.Str(e, "sAMAccountName"); } catch { }
                        }
                        return names[sid] = n ?? sid;
                    };
                    var rights = Exposure.ControlRightsFrom(new RawSecurityDescriptor(headBytes, 0), nameOf, _rightNames);
                    lock (_gate) d.DomainRights.AddRange(rights);
                }));
            }
            _ps.Run(tasks, "Exposure counts");
            d.Effective.Sort((a, b) => string.Compare(a.Attribute, b.Attribute, StringComparison.OrdinalIgnoreCase));
            foreach (var n in _ps.Notes.Where(x => x.StartsWith("Population count") || x.StartsWith("Exposure")))
                if (!d.Notes.Contains(n)) d.Notes.Add(n);
            return d;
        }
    }

    public static class ExposureReader
    {
        /// <summary>Stand-alone exposure check (the Exposure page and "adlens scan --exposure-only").</summary>
        public static ExposureData Read(string server, Creds creds, ScanOptions options, Action<string> progress)
        {
            using (var ps = new ParallelScanner(server, creds, options, progress))
            {
                var job = new ExposureJob(ps, creds, progress);
                ps.Run(job.Phase1(), "Exposure");
                return job.Finish();
            }
        }

        internal static string GuidOf(SearchResultEntry e, string attr)
        {
            var b = Bytes(e, attr);
            return b != null && b.Length == 16 ? new Guid(b).ToString() : null;
        }

        internal static byte[] Bytes(SearchResultEntry e, string attr)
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
        internal static bool? IsPrivilegedToken()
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

        internal static AuditInfo ReadAudit(LdapSession ldap, string nc, Creds creds)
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
