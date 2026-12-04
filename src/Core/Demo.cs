// ADLens - Demo.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
// Built-in sample data for "ADLens.exe /demo": a lab forest, so every page can be shown without a domain.
using System;
using System.Collections.Generic;
using ADLens.Core.Replication;

namespace ADLens.Core
{
    public static class Demo
    {
        private const string Site = ",CN=Servers,CN={0},CN=Sites,CN=Configuration,DC=lab,DC=local";
        private static string Dsa(string dc, string site) { return "CN=NTDS Settings,CN=" + dc + string.Format(Site, site); }
        private static readonly string Dc01 = Dsa("DC01", "Hub-Site");
        private static readonly string Dc02 = Dsa("DC02", "Branch-Site");
        private static readonly string OldDc = "CN=NTDS Settings\\0ADEL:6b2f4c1e-0000-4d6a-9b1e-1f2e3d4c5b6a,CN=OLDDC01" + string.Format(Site, "Hub-Site");
        public const string GroupDn = "CN=Domain Admins,CN=Users,DC=lab,DC=local";

        public const string DsHeuristicsValue = "0000002001000001";

        /// <summary>Domain Admins as seen by DC01 and DC03. Times are relative to today so the story stays fresh.</summary>
        public static List<ObjectMetadata> DomainAdmins()
        {
            DateTime today = DateTime.UtcNow.Date;
            DateTime created = new DateTime(2023, 3, 10, 9, 12, 44, DateTimeKind.Utc);
            DateTime addSvc = today.AddDays(-2).AddHours(10).AddMinutes(15).AddSeconds(22);
            DateTime aclNew = addSvc.AddSeconds(43);
            DateTime addAnil = today.AddDays(-31).AddHours(6).AddMinutes(40);
            DateTime delJohn = today.AddDays(-58).AddHours(16).AddMinutes(22).AddSeconds(31);

            Func<string, bool, ObjectMetadata> make = (server, hasLatest) =>
            {
                var m = new ObjectMetadata { Server = server, ObjectDn = GroupDn, SamAccountName = "Domain Admins", CollectedUtc = DateTime.UtcNow };
                foreach (var a in new[] { "objectClass", "cn", "instanceType", "whenCreated", "name", "objectSid", "sAMAccountName", "groupType", "objectCategory" })
                    m.Attributes.Add(A(a, 1, created, OldDc, 12802));
                m.Attributes.Add(A("adminCount", 1, created.AddMinutes(17), OldDc, 12855));
                m.Attributes.Add(A("description", 2, new DateTime(2024, 1, 18, 14, 20, 5, DateTimeKind.Utc), Dc01, 201145));
                m.Attributes.Add(hasLatest ? A("nTSecurityDescriptor", 7, aclNew, Dc02, 884230)
                                           : A("nTSecurityDescriptor", 6, new DateTime(2026, 6, 12, 8, 2, 11, DateTimeKind.Utc), Dc02, 512004));
                m.Attributes.Add(A("dSCorePropagationData", 14, aclNew.AddMinutes(45), Dc01, 884900));

                m.Values.Add(V("CN=Administrator,CN=Users,DC=lab,DC=local", created, null, 1, created, OldDc, 12802));
                m.Values.Add(V("CN=Anil Kumar,OU=Admins,DC=lab,DC=local", addAnil, null, 1, addAnil, Dc01, 861552));
                m.Values.Add(V("CN=John Smith,OU=Admins,DC=lab,DC=local", new DateTime(2024, 5, 2, 10, 0, 0, DateTimeKind.Utc), delJohn, 2, delJohn, Dc01, 840117));
                if (hasLatest) m.Values.Add(V("CN=svc-backup,OU=Service Accounts,DC=lab,DC=local", addSvc, null, 1, addSvc, Dc02, 884213));
                return m;
            };
            return new List<ObjectMetadata> { make("dc01.lab.local", true), make("dc03.lab.local", false) };
        }

        public static ForestSnapshot Forest()
        {
            var s = new ForestSnapshot
            {
                DcName = "dc01.lab.local", DefaultNamingContext = "DC=lab,DC=local",
                ConfigurationNamingContext = "CN=Configuration,DC=lab,DC=local", SchemaNamingContext = "CN=Schema,CN=Configuration,DC=lab,DC=local",
                ForestFunctionality = 10, DomainFunctionality = 10, DomainControllerFunctionality = 10, SchemaObjectVersion = 91,
                DsHeuristics = DsHeuristicsValue, TombstoneLifetime = 180, DeletedObjectLifetime = 180,
            };
            s.OptionalFeatures.Add(new OptionalFeature { Name = "Recycle Bin Feature", Guid = "766ddcd8-acd0-445e-f3b9-a7f9b6744f2a", Enabled = true });
            s.OptionalFeatures.Add(new OptionalFeature { Name = "Privileged Access Management Feature", Guid = "ec43e873-cce8-4640-b4ab-07ffe4ab5bcd", Enabled = false });
            s.LdapAdminLimits.AddRange(new[] { "MaxPageSize=1000", "MaxQueryDuration=120", "MaxValRange=1500", "MaxConnIdleTime=900", "MaxReceiveBuffer=10485760" });
            return s;
        }

        /// <summary>A lab Risk Scan with typical findings.</summary>
        public static ScanData Scan()
        {
            var d = new ScanData { Tool = ADLens.Branding.Title + " " + ADLens.Branding.Version, Domain = "DC=lab,DC=local", Dc = "dc01.lab.local",
                                   ScannedBy = "LAB\\jinish", MaxPerRule = 5000, CollectedUtc = DateTime.UtcNow, Forest = Forest() };
            Func<string, string, string, ScanObject> o = (name, ou, detail) => new ScanObject { Name = name, Dn = "CN=" + name.TrimEnd('$') + "," + ou + ",DC=lab,DC=local", Detail = detail };
            const string U = "OU=Users,OU=Lab", S = "OU=Service Accounts", A = "OU=Admins", C = "OU=Servers";
            d.Hits["asrep"] = new List<ScanObject> { o("svc-unixauth", S, null) };
            d.Hits["passwd-notreqd"] = new List<ScanObject> { o("test01", U, null), o("PRINTSRV01$", C, null) };
            d.Hits["reversible"] = new List<ScanObject> { o("iis-digest", S, null) };
            d.Hits["enc-rc4-only"] = new List<ScanObject> { o("svc-sql", S, "4") };
            d.Hits["unconstrained"] = new List<ScanObject> { o("APPSRV01$", C, null) };
            d.Hits["protocol-transition"] = new List<ScanObject> { o("svc-web", S, "http/intranet.lab.local; http/intranet") };
            d.Hits["constrained"] = new List<ScanObject> { o("svc-report", S, "MSSQLSvc/sql01.lab.local:1433") };
            d.Hits["rbcd"] = new List<ScanObject> { o("FILESRV02$", C, null) };
            d.Hits["kerberoast-priv"] = new List<ScanObject> { o("svc-backup", S, "MSSQLSvc/bkp01.lab.local:1433") };
            d.Hits["kerberoast"] = new List<ScanObject> { o("svc-sql", S, "MSSQLSvc/sql01.lab.local:1433"), o("svc-report", S, "HTTP/reports.lab.local") };
            d.Hits["priv-never-expires"] = new List<ScanObject> { o("svc-backup", S, null), o("adm-old", A, null) };
            d.Hits["never-expires"] = new List<ScanObject> { o("svc-sql", S, null), o("svc-report", S, null), o("scanner", U, null) };
            d.Hits["priv-delegable"] = new List<ScanObject> { o("Administrator", "CN=Users", null), o("adm-jinish", A, null), o("adm-old", A, null) };
            d.Hits["sidhistory"] = new List<ScanObject> { o("migrated.user", U, null) };
            d.Hits["userpassword"] = new List<ScanObject> { o("app-ldap", S, null) };
            d.Hits["old-os"] = new List<ScanObject> { o("LEGACY2008$", C, "Windows Server 2008 R2 Standard") };
            d.Hits["stale-users"] = new List<ScanObject> { o("j.doe", U, "2025-11-02 08:10:00 UTC"), o("temp.vendor", U, "2025-09-14 17:42:00 UTC") };
            d.Policy = new DomainPolicy { MachineAccountQuota = 10, MinPwdLength = 7, LockoutThreshold = 0, PwdHistoryLength = 24,
                                          KrbtgtPwdLastSet = new DateTime(2023, 3, 10, 9, 15, 0, DateTimeKind.Utc) };
            d.Trusts.Add(new TrustInfo { Partner = "partner.example", Direction = 3, Type = 2, Attributes = 0x0, Dn = "CN=partner.example,CN=System,DC=lab,DC=local" });
            d.Trusts.Add(new TrustInfo { Partner = "contoso.example", Direction = 2, Type = 2, Attributes = 0x8 | 0x40 | 0x80, Dn = "CN=contoso.example,CN=System,DC=lab,DC=local" });
            d.Exposure = ExposureSample();
            return d;
        }

        /// <summary>A small, realistic exposure picture: LAPS readable by Domain Users through 'All extended rights' on a computer OU.</summary>
        public static ExposureData ExposureSample()
        {
            var x = new ExposureData { RunAs = "LAB\\jinish", RunAsPrivileged = false, ContainersChecked = 214 };
            Func<string, string, string, int, int, SchemaAttr> at = (n, g, ps, sf, sys) => new SchemaAttr { Name = n, Guid = g, PropertySet = ps, SearchFlags = sf, SystemFlags = sys };
            const string Personal = "77b5b886-944a-11d1-aebd-0000f80367c1", General = "59ba2f42-79a2-11d0-9020-00c04fc2d3cf";
            x.Attributes.AddRange(new[] {
                at("ms-Mcs-AdmPwd", "e2bd4e1c-0f6e-4b5e-8b7a-4b3a6a1a0001", null, 0x388, 0), at("ms-Mcs-AdmPwdExpirationTime", "e2bd4e1c-0f6e-4b5e-8b7a-4b3a6a1a0002", null, 0, 0),
                at("msLAPS-EncryptedPassword", "e2bd4e1c-0f6e-4b5e-8b7a-4b3a6a1a0003", null, 0x380, 0x10), at("msFVE-RecoveryPassword", "e2bd4e1c-0f6e-4b5e-8b7a-4b3a6a1a0004", null, 0x298, 0x10),
                at("userPassword", "e2bd4e1c-0f6e-4b5e-8b7a-4b3a6a1a0005", null, 0, 0x10), at("msDS-ReplAttributeMetaData", "e2bd4e1c-0f6e-4b5e-8b7a-4b3a6a1a0006", null, 0, 0x14),
                at("msDS-ReplValueMetaData", "e2bd4e1c-0f6e-4b5e-8b7a-4b3a6a1a0007", null, 0, 0x14), at("description", "e2bd4e1c-0f6e-4b5e-8b7a-4b3a6a1a0008", null, 0, 0x10),
                at("telephoneNumber", "e2bd4e1c-0f6e-4b5e-8b7a-4b3a6a1a0009", Personal, 0, 0x10), at("displayName", "e2bd4e1c-0f6e-4b5e-8b7a-4b3a6a1a000a", General, 0, 0x10),
                at("acmeAppPassword", "e2bd4e1c-0f6e-4b5e-8b7a-4b3a6a1a000b", null, 0, 0), at("acmeBadgeNumber", "e2bd4e1c-0f6e-4b5e-8b7a-4b3a6a1a000c", null, 0, 0),
                at("msDS-KeyCredentialLink", "e2bd4e1c-0f6e-4b5e-8b7a-4b3a6a1a000d", null, 0, 0x10) });
            const string Root = "DC=lab,DC=local", Ws = "OU=Workstations,OU=Lab,DC=lab,DC=local";
            foreach (var cls in new[] { "user", "group", "inetOrgPerson" })
                x.Grants.Add(new ReadGrant { Where = Root, Principal = "Pre-Windows 2000 Compatible Access", Sid = "S-1-5-32-554", Kind = "rp", AppliesTo = cls });
            foreach (var ps in new[] { General, Personal })
                x.Grants.Add(new ReadGrant { Where = "default permissions of new 'user' objects", Principal = "Authenticated Users", Sid = "S-1-5-11", Kind = "rp", Target = ps });
            x.Grants.Add(new ReadGrant { Where = Ws, Principal = "Domain Users", Sid = "S-1-5-21-1-2-3-513", Kind = "rp", AppliesTo = "computer" });
            x.Grants.Add(new ReadGrant { Where = Ws, Principal = "Domain Users", Sid = "S-1-5-21-1-2-3-513", Kind = "ca", AppliesTo = "computer" });
            x.Effective.Add(new EffectiveCount { Attribute = "ms-Mcs-AdmPwd", Count = 37 });
            x.Effective.Add(new EffectiveCount { Attribute = "msFVE-RecoveryPassword", Count = 0 });
            x.Effective.Add(new EffectiveCount { Attribute = "userPassword", Count = 1 });
            x.PreWin2000.Add("Authenticated Users");
            x.Domain = Root; x.UserPwdSupport = "0 (not set)";
            foreach (var r in new[] { Exposure.ReplGetChanges, Exposure.ReplGetChangesAll })
            {
                x.DomainRights.Add(new RightGrant { Principal = "svc-idsync", Sid = "S-1-5-21-1-2-3-1608", Right = Exposure.ExtendedRights[r], RightGuid = r, Scope = Exposure.ScopeObject });
                x.DomainRights.Add(new RightGrant { Principal = "Enterprise Domain Controllers", Sid = "S-1-5-9", Right = Exposure.ExtendedRights[r], RightGuid = r, Scope = Exposure.ScopeObject });
            }
            x.DomainRights.Add(new RightGrant { Principal = "Everyone", Sid = "S-1-1-0", Right = "Change Password", RightGuid = "ab721a53-1e2f-11d0-9819-00aa0040529b", Scope = Exposure.ScopeObject, Broad = true });
            x.PasswordLike.Add(new ScanObject { Name = "scanner", Dn = "CN=scanner,OU=Users,OU=Lab,DC=lab,DC=local", Detail = "description/info matches 'pass' or 'pwd' (text not shown)" });
            x.Audit = new AuditInfo { Checked = true, DsChanges = false, UserManagement = true, GroupManagement = true, Sources = "{6AC1786C-016F-11D2-945F-00C04FB984F9}",
                                      Note = "Checked 2 GPO(s) linked to the Domain Controllers OU and the domain." };
            return x;
        }

        private static AttrMeta A(string name, int ver, DateTime t, string dsa, long usn)
        {
            return new AttrMeta { Attribute = name, Version = ver, LastOriginatingChange = t, OriginatingDsaDn = dsa, OriginatingUsn = usn, LocalUsn = usn + 11 };
        }

        private static ValueMeta V(string dn, DateTime created, DateTime? deleted, int ver, DateTime t, string dsa, long usn)
        {
            return new ValueMeta { Attribute = "member", ValueDn = dn, Created = created, Deleted = deleted, Version = ver, LastOriginatingChange = t,
                                   OriginatingDsaDn = dsa, OriginatingUsn = usn, LocalUsn = usn + 7 };
        }
    }
}
