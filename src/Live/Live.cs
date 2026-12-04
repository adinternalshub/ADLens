// ADLens - Live.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
using System;
using System.Collections.Generic;
using System.DirectoryServices.Protocols;
using System.Linq;
using System.Net;
using System.Security;
using System.Text;
using ADLens.Core;
using ADLens.Core.Replication;

namespace ADLens.Live
{
    /// <summary>
    /// Alternate credentials WITHOUT runas: the CLI (--user) and the GUI (Account... button) ask for the password
    /// themselves. Without credentials ADLens uses the current logon. No elevation is ever needed.
    /// </summary>
    public sealed class Creds
    {
        public Creds(string domain, string user, SecureString password) { Domain = domain; User = user; Password = password; }
        public string Domain { get; private set; }
        public string User { get; private set; }
        public SecureString Password { get; private set; }
        /// <summary>True for a smart card / Windows Hello certificate credential (marshaled user name "@@...").</summary>
        public bool IsCertificate { get { return User != null && User.StartsWith("@@"); } }
        public string Display { get { return IsCertificate ? "smart card / certificate" : (string.IsNullOrEmpty(Domain) ? User : Domain + "\\" + User); } }
        public NetworkCredential ToNetwork() { return new NetworkCredential(User, Password, Domain ?? ""); }

        /// <summary>Splits DOMAIN\\name or name@domain; a bare name uses the current domain.</summary>
        public static string[] SplitUser(string u)
        {
            int bs = u.IndexOf('\\'), at = u.IndexOf('@');
            if (bs > 0) return new[] { u.Substring(0, bs), u.Substring(bs + 1) };
            if (at > 0) return new[] { u.Substring(at + 1), u.Substring(0, at) };
            return new[] { Environment.UserDomainName, u };
        }
    }

    /// <summary>
    /// One read-only LDAP connection (Negotiate = Kerberos, then NTLM) with signing and sealing ON, so it also
    /// works against Windows Server 2025 DCs that require encryption for confidential attributes.
    /// Only Search requests are sent: ADLens has no code path that writes to the directory.
    /// </summary>
    public sealed class LdapSession : IDisposable
    {
        private readonly LdapConnection _conn;
        public string Server { get; private set; }

        public LdapSession(string server, Creds creds)
        {
            Server = server;
            var id = new LdapDirectoryIdentifier(server, 389, false, false);   // null server = DC Locator picks one
            _conn = creds == null ? new LdapConnection(id) : new LdapConnection(id, creds.ToNetwork());
            _conn.AuthType = AuthType.Negotiate;
            _conn.Timeout = TimeSpan.FromSeconds(60);
            _conn.SessionOptions.ProtocolVersion = 3;
            _conn.SessionOptions.Signing = true;
            _conn.SessionOptions.Sealing = true;
            _conn.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
            _conn.Bind();
        }

        public SearchResultEntry RootDse(params string[] attributes)
        {
            var e = Base("", attributes);
            if (e == null) throw new InvalidOperationException("Could not read rootDSE.");
            return e;
        }

        public SearchResultEntry Base(string dn, params string[] attributes)
        {
            try
            {
                var r = (SearchResponse)_conn.SendRequest(new SearchRequest(dn, "(objectClass=*)", SearchScope.Base, attributes));
                return r.Entries.Count > 0 ? r.Entries[0] : null;
            }
            catch (DirectoryOperationException) { return null; }   // missing object or no access: treat as "not set"
        }

        public List<SearchResultEntry> Search(string dn, string filter, SearchScope scope, params string[] attributes)
        {
            try
            {
                var r = (SearchResponse)_conn.SendRequest(new SearchRequest(dn, filter, scope, attributes));
                return r.Entries.Cast<SearchResultEntry>().ToList();
            }
            catch (DirectoryOperationException) { return new List<SearchResultEntry>(); }
        }

        /// <summary>Subtree search with the paged-results control (500 per page) so domains of any size work. Stops at max entries.</summary>
        public List<SearchResultEntry> SearchPaged(string dn, string filter, int max, params string[] attributes)
        {
            var list = new List<SearchResultEntry>();
            var req = new SearchRequest(dn, filter, SearchScope.Subtree, attributes);
            var page = new PageResultRequestControl(500);
            req.Controls.Add(page);
            try
            {
                while (true)
                {
                    var resp = (SearchResponse)_conn.SendRequest(req);
                    foreach (SearchResultEntry e in resp.Entries) { list.Add(e); if (list.Count >= max) return list; }
                    var prc = resp.Controls.OfType<PageResultResponseControl>().FirstOrDefault();
                    if (prc == null || prc.Cookie == null || prc.Cookie.Length == 0) break;
                    page.Cookie = prc.Cookie;
                }
            }
            catch (DirectoryOperationException) { }   // no access or attribute unknown on this schema: report what we have
            return list;
        }

        /// <summary>Paged search with extra controls (for example the security-descriptor flags control) and any scope.</summary>
        public List<SearchResultEntry> SearchPagedWith(string dn, string filter, SearchScope scope, int max, DirectoryControl[] controls, params string[] attributes)
        {
            var list = new List<SearchResultEntry>();
            var req = new SearchRequest(dn, filter, scope, attributes);
            if (controls != null) foreach (var c in controls) req.Controls.Add(c);
            var page = new PageResultRequestControl(500);
            req.Controls.Add(page);
            try
            {
                while (true)
                {
                    var resp = (SearchResponse)_conn.SendRequest(req);
                    foreach (SearchResultEntry e in resp.Entries) { list.Add(e); if (list.Count >= max) return list; }
                    var prc = resp.Controls.OfType<PageResultResponseControl>().FirstOrDefault();
                    if (prc == null || prc.Cookie == null || prc.Cookie.Length == 0) break;
                    page.Cookie = prc.Cookie;
                }
            }
            catch (DirectoryOperationException) { }
            return list;
        }

        /// <summary>Reads all values with ranged retrieval ("attr;range=0-*"); big groups exceed MaxValRange (1500).</summary>
        public List<string> ReadAllValues(string dn, string attribute)
        {
            var all = new List<string>();
            int start = 0;
            for (int guard = 0; guard < 100000; guard++)
            {
                var e = Base(dn, attribute + ";range=" + start + "-*");
                if (e == null) break;
                string returned = null;
                foreach (string n in e.Attributes.AttributeNames)
                    if (n.StartsWith(attribute, StringComparison.OrdinalIgnoreCase)) returned = n;
                if (returned == null) break;
                all.AddRange(e.Attributes[returned].GetValues(typeof(string)).Cast<string>());
                if (returned.EndsWith("-*") || returned.IndexOf(";range=", StringComparison.OrdinalIgnoreCase) < 0) break;
                start = int.Parse(returned.Substring(returned.LastIndexOf('-') + 1)) + 1;
            }
            return all;
        }

        public static string[] Strs(SearchResultEntry e, string attribute)
        {
            if (e == null || !e.Attributes.Contains(attribute)) return new string[0];
            return e.Attributes[attribute].GetValues(typeof(string)).Cast<string>().ToArray();
        }

        public static string Str(SearchResultEntry e, string attribute) { return Strs(e, attribute).FirstOrDefault(); }

        public static int? Int(SearchResultEntry e, string attribute)
        {
            int v; return int.TryParse(Str(e, attribute), out v) ? v : (int?)null;
        }

        /// <summary>RFC 4515 escaping for values placed inside an LDAP filter.</summary>
        public static string EscapeFilter(string value)
        {
            var sb = new StringBuilder();
            foreach (char c in value)
            {
                switch (c)
                {
                    case '\\': sb.Append("\\5c"); break;
                    case '*': sb.Append("\\2a"); break;
                    case '(': sb.Append("\\28"); break;
                    case ')': sb.Append("\\29"); break;
                    case '\0': sb.Append("\\00"); break;
                    default: sb.Append(c); break;
                }
            }
            return sb.ToString();
        }

        public void Dispose() { _conn.Dispose(); }
    }

    /// <summary>Forest-wide facts: levels, schema, lifetimes, optional features, LDAP policy, dSHeuristics.</summary>
    public static class ForestReader
    {
        public static ForestSnapshot Read(LdapSession ldap)
        {
            var root = ldap.RootDse("dnsHostName", "defaultNamingContext", "configurationNamingContext", "schemaNamingContext",
                                    "forestFunctionality", "domainFunctionality", "domainControllerFunctionality");
            var s = new ForestSnapshot
            {
                DcName = LdapSession.Str(root, "dnsHostName") ?? ldap.Server,
                DefaultNamingContext = LdapSession.Str(root, "defaultNamingContext"),
                ConfigurationNamingContext = LdapSession.Str(root, "configurationNamingContext"),
                SchemaNamingContext = LdapSession.Str(root, "schemaNamingContext"),
                ForestFunctionality = LdapSession.Int(root, "forestFunctionality"),
                DomainFunctionality = LdapSession.Int(root, "domainFunctionality"),
                DomainControllerFunctionality = LdapSession.Int(root, "domainControllerFunctionality"),
            };
            string config = s.ConfigurationNamingContext;
            string dsDn = "CN=Directory Service,CN=Windows NT,CN=Services," + config;

            var ds = ldap.Base(dsDn, "dSHeuristics", "tombstoneLifetime", "msDS-DeletedObjectLifetime");
            s.DsHeuristics = LdapSession.Str(ds, "dSHeuristics");
            s.TombstoneLifetime = LdapSession.Int(ds, "tombstoneLifetime");
            s.DeletedObjectLifetime = LdapSession.Int(ds, "msDS-DeletedObjectLifetime");
            if (s.SchemaNamingContext != null)
                s.SchemaObjectVersion = LdapSession.Int(ldap.Base(s.SchemaNamingContext, "objectVersion"), "objectVersion");

            // Forest-wide enabled features are listed in msDS-EnabledFeature on CN=Partitions.
            var enabled = new HashSet<string>(LdapSession.Strs(ldap.Base("CN=Partitions," + config, "msDS-EnabledFeature"), "msDS-EnabledFeature"),
                                              StringComparer.OrdinalIgnoreCase);
            foreach (var e in ldap.Search("CN=Optional Features," + dsDn, "(objectClass=msDS-OptionalFeature)", SearchScope.OneLevel, "cn", "msDS-OptionalFeatureGUID"))
            {
                string guid = null;
                if (e.Attributes.Contains("msDS-OptionalFeatureGUID"))
                {
                    var raw = e.Attributes["msDS-OptionalFeatureGUID"].GetValues(typeof(byte[]));
                    var b = raw.Length > 0 ? raw[0] as byte[] : null;
                    if (b != null && b.Length == 16) guid = new Guid(b).ToString();
                }
                s.OptionalFeatures.Add(new OptionalFeature { Name = LdapSession.Str(e, "cn") ?? e.DistinguishedName, Guid = guid, Enabled = enabled.Contains(e.DistinguishedName) });
            }
            s.LdapAdminLimits.AddRange(LdapSession.Strs(ldap.Base("CN=Default Query Policy,CN=Query-Policies," + dsDn, "lDAPAdminLimits"), "lDAPAdminLimits"));
            s.CollectedUtc = DateTime.UtcNow;
            return s;
        }
    }

    /// <summary>Replication metadata of one object, and the list of DCs for the cross-DC view.</summary>
    public static class MetaReader
    {
        /// <summary>Accepts a DN, an objectGUID, a sAMAccountName (user, group or computer$) or a UPN.</summary>
        public static string[] Resolve(LdapSession ldap, string identity)
        {
            Guid g;
            if (Guid.TryParse(identity, out g))
            {
                var e = ldap.Base("<GUID=" + g + ">", "distinguishedName", "sAMAccountName");
                if (e == null) throw new InvalidOperationException("No object with objectGUID " + g + ".");
                return new[] { LdapSession.Str(e, "distinguishedName") ?? e.DistinguishedName, LdapSession.Str(e, "sAMAccountName") };
            }
            if (identity.IndexOf('=') > 0)
            {
                var e = ldap.Base(identity, "sAMAccountName");
                if (e == null) throw new InvalidOperationException("Object not found (or no read access): " + identity);
                return new[] { e.DistinguishedName, LdapSession.Str(e, "sAMAccountName") };
            }
            string nc = LdapSession.Str(ldap.RootDse("defaultNamingContext"), "defaultNamingContext");
            string v = LdapSession.EscapeFilter(identity);
            var hits = ldap.Search(nc, "(|(sAMAccountName=" + v + ")(sAMAccountName=" + v + "$)(userPrincipalName=" + v + "))", SearchScope.Subtree, "sAMAccountName");
            if (hits.Count == 0) throw new InvalidOperationException("No user, group or computer called '" + identity + "' in " + nc + ". Use the full DN.");
            if (hits.Count > 1)
                throw new InvalidOperationException("'" + identity + "' matches " + hits.Count + " objects; use the full DN:\n  " +
                                                    string.Join("\n  ", hits.Take(5).Select(h => h.DistinguishedName)));
            return new[] { hits[0].DistinguishedName, LdapSession.Str(hits[0], "sAMAccountName") };
        }

        public static ObjectMetadata Read(LdapSession ldap, string dn, string sam)
        {
            return new ObjectMetadata
            {
                Server = LdapSession.Str(ldap.RootDse("dnsHostName"), "dnsHostName") ?? ldap.Server ?? "(default DC)",
                ObjectDn = dn, SamAccountName = sam, CollectedUtc = DateTime.UtcNow,
                Attributes = ReplMetaParser.ParseAttributes(ldap.ReadAllValues(dn, "msDS-ReplAttributeMetaData")),
                Values = ReplMetaParser.ParseValues(ldap.ReadAllValues(dn, "msDS-ReplValueMetaData")),
            };
        }

        /// <summary>
        /// DCs that hold the object's domain partition: every nTDSDSA under CN=Sites whose msDS-hasDomainNCs
        /// (or legacy hasMasterNCs) contains the domain, mapped to its server's dNSHostName.
        /// </summary>
        public static List<string> DomainControllers(LdapSession ldap, string objectDn)
        {
            var root = ldap.RootDse("configurationNamingContext", "defaultNamingContext");
            string config = LdapSession.Str(root, "configurationNamingContext");
            string domainNc = DomainOf(objectDn) ?? LdapSession.Str(root, "defaultNamingContext");
            var list = new List<string>();
            foreach (var dsa in ldap.Search("CN=Sites," + config, "(objectClass=nTDSDSA)", SearchScope.Subtree, "msDS-hasDomainNCs", "hasMasterNCs"))
            {
                var ncs = LdapSession.Strs(dsa, "msDS-hasDomainNCs").Concat(LdapSession.Strs(dsa, "hasMasterNCs"));
                if (!ncs.Any(n => Text.Same(n, domainNc))) continue;
                string serverDn = dsa.DistinguishedName.Substring(dsa.DistinguishedName.IndexOf(',') + 1);
                string host = LdapSession.Str(ldap.Base(serverDn, "dNSHostName"), "dNSHostName");
                if (host != null) list.Add(host);
            }
            return list.Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x).ToList();
        }

        /// <summary>The DNS name of the DC behind an NTDS Settings DN (Kerberos needs a name with an SPN - Protected Users cannot fall back to NTLM).</summary>
        public static string HostOfDsa(LdapSession ldap, string dsaDn)
        {
            if (string.IsNullOrEmpty(dsaDn) || dsaDn.IndexOf("DEL:", StringComparison.OrdinalIgnoreCase) >= 0) return null;
            int comma = dsaDn.IndexOf(',');
            if (comma < 0) return null;
            return LdapSession.Str(ldap.Base(dsaDn.Substring(comma + 1), "dNSHostName"), "dNSHostName");
        }

        /// <summary>The DC=... tail of a DN (the domain partition it lives in).</summary>
        public static string DomainOf(string dn)
        {
            var parts = DsaName.SplitDn(dn);
            int i = parts.FindIndex(p => p.StartsWith("DC=", StringComparison.OrdinalIgnoreCase));
            return i < 0 ? null : string.Join(",", parts.Skip(i));
        }
    }

    /// <summary>Risk Scan collector: runs every rule as a paged LDAP search, then reads policy, krbtgt, trusts and forest facts.</summary>
    public static class ScanReader
    {
        public static ScanData Read(LdapSession ldap, int maxPerRule, Action<string> progress, Creds creds = null, bool exposure = true)
        {
            var root = ldap.RootDse("defaultNamingContext", "dnsHostName");
            string nc = LdapSession.Str(root, "defaultNamingContext");
            var d = new ScanData { Tool = ADLens.Branding.Title + " " + ADLens.Branding.Version, Domain = nc, Dc = LdapSession.Str(root, "dnsHostName"),
                                   ScannedBy = Environment.UserDomainName + "\\" + Environment.UserName, MaxPerRule = maxPerRule, CollectedUtc = DateTime.UtcNow };
            foreach (var rule in RiskScan.LdapRules)
            {
                if (progress != null) progress("Checking: " + rule.Title + "...");
                var attrs = rule.DetailAttribute == null ? new[] { "sAMAccountName", "cn" } : new[] { "sAMAccountName", "cn", rule.DetailAttribute };
                var hits = new List<ScanObject>();
                foreach (var e in ldap.SearchPaged(nc, RiskScan.ResolveFilter(rule.Filter, d.CollectedUtc), maxPerRule, attrs))
                {
                    string detail = null;
                    if (rule.DetailAttribute != null)
                    {
                        var vals = LdapSession.Strs(e, rule.DetailAttribute);
                        detail = rule.DetailAttribute.IndexOf("Timestamp", StringComparison.OrdinalIgnoreCase) >= 0 || rule.DetailAttribute == "pwdLastSet"
                            ? string.Join(", ", vals.Select(v => { long ft; return long.TryParse(v, out ft) && ft > 0 ? ADLens.Core.Text.Utc(DateTime.FromFileTimeUtc(ft)) : v; }))
                            : string.Join("; ", vals.Take(5)) + (vals.Length > 5 ? " (+" + (vals.Length - 5) + " more)" : "");
                    }
                    hits.Add(new ScanObject { Name = LdapSession.Str(e, "sAMAccountName") ?? LdapSession.Str(e, "cn") ?? e.DistinguishedName, Dn = e.DistinguishedName, Detail = detail });
                }
                d.Hits[rule.Id] = hits;
            }

            if (progress != null) progress("Reading the domain policy, krbtgt and trusts...");
            var dom = ldap.Base(nc, "ms-DS-MachineAccountQuota", "minPwdLength", "lockoutThreshold", "pwdHistoryLength", "maxPwdAge");
            d.Policy.MachineAccountQuota = LdapSession.Int(dom, "ms-DS-MachineAccountQuota");
            d.Policy.MinPwdLength = LdapSession.Int(dom, "minPwdLength");
            d.Policy.LockoutThreshold = LdapSession.Int(dom, "lockoutThreshold");
            d.Policy.PwdHistoryLength = LdapSession.Int(dom, "pwdHistoryLength");
            long mpa; if (long.TryParse(LdapSession.Str(dom, "maxPwdAge"), out mpa)) d.Policy.MaxPwdAge = mpa;
            var krb = ldap.SearchPaged(nc, "(&(objectCategory=person)(sAMAccountName=krbtgt))", 1, "pwdLastSet").FirstOrDefault();
            long ft2; if (krb != null && long.TryParse(LdapSession.Str(krb, "pwdLastSet"), out ft2) && ft2 > 0) d.Policy.KrbtgtPwdLastSet = DateTime.FromFileTimeUtc(ft2);

            foreach (var t in ldap.Search("CN=System," + nc, "(objectClass=trustedDomain)", SearchScope.OneLevel, "trustPartner", "trustDirection", "trustType", "trustAttributes"))
            {
                long ta; long.TryParse(LdapSession.Str(t, "trustAttributes"), out ta);
                d.Trusts.Add(new TrustInfo { Partner = LdapSession.Str(t, "trustPartner") ?? t.DistinguishedName, Dn = t.DistinguishedName,
                                             Direction = LdapSession.Int(t, "trustDirection") ?? 0, Type = LdapSession.Int(t, "trustType") ?? 0, Attributes = ta & 0xFFFFFFFFL });
            }
            if (progress != null) progress("Reading forest settings...");
            d.Forest = ForestReader.Read(ldap);
            if (exposure) d.Exposure = ExposureReader.Read(ldap, creds, progress);
            return d;
        }
    }
}
