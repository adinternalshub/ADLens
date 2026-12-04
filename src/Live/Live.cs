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

    /// <summary>Tuning for big and complex forests. Defaults are gentle on production DCs.</summary>
    public sealed class ScanOptions
    {
        public ScanOptions() { Threads = AutoThreads; TimeLimitSeconds = 120; PageSize = 1000; CountCap = 10000; }
        /// <summary>Parallel LDAP connections to the same DC (1-16).</summary>
        public int Threads { get; set; }
        /// <summary>Server-side time limit of one search request (each page). A query that needs longer returns what it has and is reported as incomplete.</summary>
        public int TimeLimitSeconds { get; set; }
        public int PageSize { get; set; }
        /// <summary>Population counts stop here ("10000+"): enough to prove an attribute is populated without walking a huge domain.</summary>
        public int CountCap { get; set; }
        public static int AutoThreads { get { return Math.Max(2, Math.Min(4, Environment.ProcessorCount)); } }
        public static ScanOptions Default { get { return new ScanOptions(); } }
        public ScanOptions Normalised()
        {
            Threads = Math.Max(1, Math.Min(16, Threads));
            TimeLimitSeconds = Math.Max(10, Math.Min(3600, TimeLimitSeconds));
            PageSize = Math.Max(100, Math.Min(1000, PageSize));
            CountCap = Math.Max(1, CountCap);
            return this;
        }
    }

    /// <summary>
    /// One read-only LDAP connection (Negotiate = Kerberos, then NTLM) with signing and sealing ON, so it also
    /// works against Windows Server 2025 DCs that require encryption for confidential attributes.
    /// Only Search requests are sent: ADLens has no code path that writes to the directory.
    /// Every search carries a server-side time limit; a slow or overloaded DC returns partial results that are
    /// recorded in Warnings instead of hanging the scan.
    /// </summary>
    public sealed class LdapSession : IDisposable
    {
        private readonly LdapConnection _conn;
        private readonly ScanOptions _o;
        public string Server { get; private set; }
        /// <summary>Partial results and timeouts seen by this session (the scan engine moves them into the report).</summary>
        public List<string> Warnings { get; private set; }

        public LdapSession(string server, Creds creds) : this(server, creds, null) { }

        public LdapSession(string server, Creds creds, ScanOptions options)
        {
            Server = server; Warnings = new List<string>();
            _o = (options ?? new ScanOptions()).Normalised();
            if (!string.IsNullOrEmpty(server) && !Reachable(server, 389, 5000))
                throw new InvalidOperationException(server + " did not answer on TCP 389 within 5 seconds (offline DC, DNS or firewall?).");
            var id = new LdapDirectoryIdentifier(server, 389, false, false);   // null server = DC Locator picks one
            _conn = creds == null ? new LdapConnection(id) : new LdapConnection(id, creds.ToNetwork());
            _conn.AuthType = AuthType.Negotiate;
            _conn.Timeout = TimeSpan.FromSeconds(_o.TimeLimitSeconds + 30);   // client side: a little longer than the server-side limit
            _conn.SessionOptions.ProtocolVersion = 3;
            _conn.SessionOptions.Signing = true;
            _conn.SessionOptions.Sealing = true;
            _conn.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
            _conn.Bind();
        }

        /// <summary>Quick TCP check so an offline DC costs seconds, not a long LDAP timeout.</summary>
        public static bool Reachable(string host, int port, int ms)
        {
            try
            {
                using (var c = new System.Net.Sockets.TcpClient())
                {
                    var ar = c.BeginConnect(host, port, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(ms)) return false;
                    c.EndConnect(ar);
                    return true;
                }
            }
            catch { return false; }
        }

        private SearchRequest Req(string dn, string filter, SearchScope scope, string[] attributes)
        {
            var r = new SearchRequest(dn, filter, scope, attributes);
            r.TimeLimit = TimeSpan.FromSeconds(_o.TimeLimitSeconds);
            return r;
        }

        private void Warn(string what, Exception ex)
        {
            var de = ex as DirectoryOperationException;
            string why = de != null && de.Response != null ? de.Response.ResultCode.ToString() : ex.GetType().Name + ": " + ex.Message;
            lock (Warnings) Warnings.Add(what + " - " + why);
        }

        /// <summary>The paged-search loop shared by every multi-entry search. Returns false when the search stopped early (time limit, error).</summary>
        private bool Paged(SearchRequest req, Action<SearchResultEntry> each, int max, string what)
        {
            var page = new PageResultRequestControl(_o.PageSize);
            req.Controls.Add(page);
            int n = 0, retries = 0;
            while (true)
            {
                SearchResponse resp;
                try { resp = (SearchResponse)_conn.SendRequest(req); }
                catch (DirectoryOperationException ex)
                {
                    var partial = ex.Response as SearchResponse;
                    var rc = ex.Response != null ? ex.Response.ResultCode : ResultCode.Other;
                    if (partial != null) foreach (SearchResultEntry e in partial.Entries) { if (n++ >= max) break; each(e); }
                    if ((rc == ResultCode.Busy || rc == ResultCode.Unavailable) && retries++ < 2) { System.Threading.Thread.Sleep(2000); continue; }
                    // NoSuchObject / no access / unknown attribute are normal "nothing here" answers; time and size limits are not.
                    if (rc == ResultCode.TimeLimitExceeded || rc == ResultCode.SizeLimitExceeded || rc == ResultCode.AdminLimitExceeded || rc == ResultCode.Busy || rc == ResultCode.Unavailable)
                    { Warn(what, ex); return false; }
                    return true;
                }
                catch (LdapException ex)
                {
                    if (retries++ < 1) { System.Threading.Thread.Sleep(1000); continue; }
                    Warn(what, ex); return false;
                }
                foreach (SearchResultEntry e in resp.Entries) { each(e); if (++n >= max) return true; }
                var prc = resp.Controls.OfType<PageResultResponseControl>().FirstOrDefault();
                if (prc == null || prc.Cookie == null || prc.Cookie.Length == 0) return true;
                page.Cookie = prc.Cookie;
                retries = 0;
            }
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
                var r = (SearchResponse)_conn.SendRequest(Req(dn, "(objectClass=*)", SearchScope.Base, attributes));
                return r.Entries.Count > 0 ? r.Entries[0] : null;
            }
            catch (DirectoryOperationException) { return null; }   // missing object or no access: treat as "not set"
        }

        public List<SearchResultEntry> Search(string dn, string filter, SearchScope scope, params string[] attributes)
        {
            var list = new List<SearchResultEntry>();
            Paged(Req(dn, filter, scope, attributes), list.Add, int.MaxValue, filter + " under " + dn);
            return list;
        }

        /// <summary>Subtree search with the paged-results control so domains of any size work. Stops at max entries.</summary>
        public List<SearchResultEntry> SearchPaged(string dn, string filter, int max, params string[] attributes)
        {
            var list = new List<SearchResultEntry>();
            Paged(Req(dn, filter, SearchScope.Subtree, attributes), list.Add, max, filter);
            return list;
        }

        /// <summary>Paged search with extra controls (for example the security-descriptor flags control) and any scope.</summary>
        public List<SearchResultEntry> SearchPagedWith(string dn, string filter, SearchScope scope, int max, DirectoryControl[] controls, params string[] attributes)
        {
            var list = new List<SearchResultEntry>();
            var req = Req(dn, filter, scope, attributes);
            if (controls != null) foreach (var c in controls) req.Controls.Add(c);
            Paged(req, list.Add, max, filter);
            return list;
        }

        /// <summary>Counts matching objects without keeping them and without asking for any attribute ("1.1").
        /// complete=false when the time limit or an error stopped the count; capped=true when it stopped at cap.</summary>
        public int Count(string dn, string filter, int cap, out bool capped, out bool complete)
        {
            int n = 0;
            complete = Paged(Req(dn, filter, SearchScope.Subtree, new[] { "1.1" }), e => n++, cap, "count " + filter);
            capped = n >= cap;
            return n;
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
            // Two searches in total (server objects, then NTDS Settings) instead of one read per DC: fast in forests with hundreds of DCs.
            var hosts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var srv in ldap.Search("CN=Sites," + config, "(objectClass=server)", SearchScope.Subtree, "dNSHostName"))
            {
                string h = LdapSession.Str(srv, "dNSHostName");
                if (h != null) hosts[srv.DistinguishedName] = h;
            }
            foreach (var dsa in ldap.Search("CN=Sites," + config, "(objectClass=nTDSDSA)", SearchScope.Subtree, "msDS-hasDomainNCs", "hasMasterNCs"))
            {
                var ncs = LdapSession.Strs(dsa, "msDS-hasDomainNCs").Concat(LdapSession.Strs(dsa, "hasMasterNCs"));
                if (!ncs.Any(n => Text.Same(n, domainNc))) continue;
                string serverDn = dsa.DistinguishedName.Substring(dsa.DistinguishedName.IndexOf(',') + 1);
                string host;
                if (hosts.TryGetValue(serverDn, out host)) list.Add(host);
            }
            return list.Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x).ToList();
        }

        /// <summary>Reads one object's metadata from many DCs in parallel. Offline DCs fail fast (TCP check) and become notes.</summary>
        public static List<ObjectMetadata> ReadAllDcs(IList<string> dcs, string dn, string sam, Creds creds, int threads, Action<string> progress, List<Insight> notes)
        {
            var results = new System.Collections.Concurrent.ConcurrentBag<ObjectMetadata>();
            var errors = new System.Collections.Concurrent.ConcurrentBag<Insight>();
            var queue = new System.Collections.Concurrent.ConcurrentQueue<string>(dcs);
            var workers = new List<System.Threading.Thread>();
            for (int i = 0; i < Math.Max(1, Math.Min(Math.Max(1, threads), dcs.Count)); i++)
            {
                var th = new System.Threading.Thread(() =>
                {
                    string dc;
                    while (queue.TryDequeue(out dc))
                    {
                        try
                        {
                            using (var s = new LdapSession(dc, creds)) results.Add(Read(s, dn, sam));
                            if (progress != null) progress(dc + "  ok");
                        }
                        catch (Exception ex)
                        {
                            errors.Add(new Insight(Risk.Medium, "Could not read " + dc + ": " + ex.Message + " (offline DC or firewall?)"));
                            if (progress != null) progress(dc + "  " + ex.Message);
                        }
                    }
                }) { IsBackground = true };
                workers.Add(th); th.Start();
            }
            foreach (var th in workers) th.Join();
            if (notes != null) notes.AddRange(errors.OrderBy(x => x.Text));
            return results.OrderBy(m => m.Server, StringComparer.OrdinalIgnoreCase).ToList();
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

    /// <summary>Risk Scan collector: every rule is a paged LDAP search; the rules, the policy/trust reads, the forest read and the
    /// attribute exposure checks run in parallel on a few connections to the same DC.</summary>
    public static class ScanReader
    {
        public static ScanData Read(string server, Creds creds, int maxPerRule, Action<string> progress, ScanOptions options = null, bool exposure = true)
        {
            using (var ps = new ParallelScanner(server, creds, options, progress))
            {
                var root = ps.Primary.RootDse("defaultNamingContext", "dnsHostName");
                string nc = LdapSession.Str(root, "defaultNamingContext");
                var d = new ScanData { Tool = ADLens.Branding.Title + " " + ADLens.Branding.Version, Domain = nc, Dc = LdapSession.Str(root, "dnsHostName") ?? ps.Pinned,
                                       ScannedBy = creds == null ? Environment.UserDomainName + "\\" + Environment.UserName : creds.Display,
                                       MaxPerRule = maxPerRule, CollectedUtc = DateTime.UtcNow, Threads = ps.Threads };
                var tasks = new List<ScanTask>();
                foreach (var r in RiskScan.LdapRules)
                {
                    var rule = r;
                    tasks.Add(new ScanTask(rule.Title, ldap =>
                    {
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
                        lock (d.Hits) d.Hits[rule.Id] = hits;
                    }));
                }
                tasks.Add(new ScanTask("Domain policy and krbtgt", ldap =>
                {
                    var dom = ldap.Base(nc, "ms-DS-MachineAccountQuota", "minPwdLength", "lockoutThreshold", "pwdHistoryLength", "maxPwdAge");
                    d.Policy.MachineAccountQuota = LdapSession.Int(dom, "ms-DS-MachineAccountQuota");
                    d.Policy.MinPwdLength = LdapSession.Int(dom, "minPwdLength");
                    d.Policy.LockoutThreshold = LdapSession.Int(dom, "lockoutThreshold");
                    d.Policy.PwdHistoryLength = LdapSession.Int(dom, "pwdHistoryLength");
                    long mpa; if (long.TryParse(LdapSession.Str(dom, "maxPwdAge"), out mpa)) d.Policy.MaxPwdAge = mpa;
                    var krb = ldap.SearchPaged(nc, "(&(objectCategory=person)(sAMAccountName=krbtgt))", 1, "pwdLastSet").FirstOrDefault();
                    long ft2; if (krb != null && long.TryParse(LdapSession.Str(krb, "pwdLastSet"), out ft2) && ft2 > 0) d.Policy.KrbtgtPwdLastSet = DateTime.FromFileTimeUtc(ft2);
                }));
                tasks.Add(new ScanTask("Trusts", ldap =>
                {
                    var list = new List<TrustInfo>();
                    foreach (var t in ldap.Search("CN=System," + nc, "(objectClass=trustedDomain)", SearchScope.OneLevel, "trustPartner", "trustDirection", "trustType", "trustAttributes"))
                    {
                        long ta; long.TryParse(LdapSession.Str(t, "trustAttributes"), out ta);
                        list.Add(new TrustInfo { Partner = LdapSession.Str(t, "trustPartner") ?? t.DistinguishedName, Dn = t.DistinguishedName,
                                                 Direction = LdapSession.Int(t, "trustDirection") ?? 0, Type = LdapSession.Int(t, "trustType") ?? 0, Attributes = ta & 0xFFFFFFFFL });
                    }
                    lock (d.Trusts) d.Trusts.AddRange(list);
                }));
                tasks.Add(new ScanTask("Forest settings", ldap => { d.Forest = ForestReader.Read(ldap); }));

                ExposureJob job = null;
                if (exposure) { job = new ExposureJob(ps, creds, progress); tasks.AddRange(job.Phase1()); }
                ps.Run(tasks, "Risk Scan");
                if (job != null) d.Exposure = job.Finish();
                d.Notes = ps.Notes;
                return d;
            }
        }
    }
}
