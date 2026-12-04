// ADLens - Tests.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
// ADInternals Lens test runner. Built by build.cmd with the same in-box compiler. Exit code = number of failures.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Web.Script.Serialization;
using ADLens.Core;
using ADLens.Core.Replication;

internal static class Tests
{
    private static int passed, failed;

    private static void Test(string name, Action body)
    {
        try { body(); passed++; Console.WriteLine("  PASS  " + name); }
        catch (Exception ex) { failed++; Console.WriteLine("  FAIL  " + name + "\n        " + ex.Message); }
    }

    private static void Eq<T>(T expected, T actual, string what = "value")
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new Exception(what + ": expected <" + expected + "> but got <" + actual + ">");
    }

    private static void True(bool c, string what) { if (!c) throw new Exception(what); }

    private static void Throws<TEx>(Action body) where TEx : Exception
    {
        try { body(); } catch (TEx) { return; }
        throw new Exception("expected " + typeof(TEx).Name);
    }

    private static string Names(FlagDecodeResult r) { return string.Join(",", r.SetFlags.Select(f => f.Name)); }

    // ---------- fixtures ----------
    private const string Dc01 = "CN=NTDS Settings,CN=DC01,CN=Servers,CN=Hub-Site,CN=Sites,CN=Configuration,DC=lab,DC=local";
    private const string Dc02 = "CN=NTDS Settings,CN=DC02,CN=Servers,CN=Branch-Site,CN=Sites,CN=Configuration,DC=lab,DC=local";
    private const string Deleted = "CN=NTDS Settings\\0ADEL:6b2f4c1e-0000-4d6a-9b1e-1f2e3d4c5b6a,CN=OLDDC01,CN=Servers,CN=Hub-Site,CN=Sites,CN=Configuration,DC=lab,DC=local";
    private const string GroupDn = "CN=Domain Admins,CN=Users,DC=lab,DC=local";

    private static string A(string attr, int ver, string time, string dsa, long usn)
    {
        return "<DS_REPL_ATTR_META_DATA><pszAttributeName>" + attr + "</pszAttributeName><dwVersion>" + ver +
               "</dwVersion><ftimeLastOriginatingChange>" + time + "</ftimeLastOriginatingChange><uuidLastOriginatingDsaInvocationID>x</uuidLastOriginatingDsaInvocationID>" +
               "<usnOriginatingChange>" + usn + "</usnOriginatingChange><usnLocalChange>" + (usn + 5) + "</usnLocalChange><pszLastOriginatingDsaDN>" + dsa +
               "</pszLastOriginatingDsaDN></DS_REPL_ATTR_META_DATA>\0";
    }

    private static string V(string member, string deleted, int ver, string time, string dsa, long usn)
    {
        return "<DS_REPL_VALUE_META_DATA><pszAttributeName>member</pszAttributeName><pszObjectDn>" + member + "</pszObjectDn><cbData>0</cbData><pbData></pbData>" +
               "<ftimeDeleted>" + deleted + "</ftimeDeleted><ftimeCreated>2023-03-10T09:12:44Z</ftimeCreated><dwVersion>" + ver + "</dwVersion>" +
               "<ftimeLastOriginatingChange>" + time + "</ftimeLastOriginatingChange><uuidLastOriginatingDsaInvocationID>y</uuidLastOriginatingDsaInvocationID>" +
               "<usnOriginatingChange>" + usn + "</usnOriginatingChange><usnLocalChange>" + usn + "</usnLocalChange><pszLastOriginatingDsaDN>" + dsa +
               "</pszLastOriginatingDsaDN></DS_REPL_VALUE_META_DATA>";
    }

    private static ObjectMetadata Group(string server, bool withNewMember, int sdVersion)
    {
        var attrs = ReplMetaParser.ParseAttributes(new[]
        {
            A("objectClass", 1, "2023-03-10T09:12:44Z", Deleted, 12802),
            A("cn", 1, "2023-03-10T09:12:44Z", Deleted, 12802),
            A("nTSecurityDescriptor", sdVersion, sdVersion == 7 ? "2026-11-30T10:16:05Z" : "2026-06-12T08:02:11Z", Dc02, sdVersion == 7 ? 884230 : 512004),
            A("description", 12, "2026-01-18T14:20:05Z", Dc01, 201145),
        });
        var vals = new List<string>
        {
            V("CN=Administrator,CN=Users,DC=lab,DC=local", "1601-01-01T00:00:00Z", 1, "2023-03-10T09:12:44Z", Deleted, 12802),
            V("CN=John Smith,OU=Admins,DC=lab,DC=local", "2026-10-05T16:22:31Z", 2, "2026-10-05T16:22:31Z", Dc01, 840117),
        };
        if (withNewMember) vals.Add(V("CN=svc-backup,OU=Service Accounts,DC=lab,DC=local", "1601-01-01T00:00:00Z", 1, "2026-11-30T10:15:22Z", Dc02, 884213));
        return new ObjectMetadata { Server = server, ObjectDn = GroupDn, SamAccountName = "Domain Admins", Attributes = attrs, Values = ReplMetaParser.ParseValues(vals) };
    }

    private static List<Finding> ReplScanFindings() { return RiskScan.Evaluate(Demo.Scan()); }

    private static readonly DateTime Now = new DateTime(2026, 12, 2, 12, 0, 0, DateTimeKind.Utc);

    private static int Main()
    {
        Console.WriteLine("ValueParser");
        Test("decimal, hex and h-suffix parse to the same value", () =>
        {
            ulong a, b, c;
            ValueParser.TryParseFlags("66048", out a); ValueParser.TryParseFlags("0x10200", out b); ValueParser.TryParseFlags("10200h", out c);
            Eq(66048UL, a); Eq(66048UL, b); Eq(66048UL, c);
        });
        Test("negative 32-bit value becomes unsigned", () => { ulong v; ValueParser.TryParseFlags("-2147483648", out v); Eq(0x80000000UL, v); });
        Test("garbage is rejected", () => { ulong v; True(!ValueParser.TryParseFlags("abc", out v), "should fail"); });

        Console.WriteLine("Flag decoders");
        Test("UAC 66048 = NORMAL_ACCOUNT + DONT_EXPIRE_PASSWORD", () =>
        {
            var r = FlagDecoder.Decode(FlagCatalog.UserAccountControl, "66048");
            Eq("NORMAL_ACCOUNT,DONT_EXPIRE_PASSWORD", Names(r)); Eq(Risk.Medium, r.HighestRisk);
        });
        Test("AS-REP roastable account is HIGH and gets an LDAP filter", () =>
        {
            var r = FlagDecoder.Decode(FlagCatalog.UserAccountControl, "4194816");
            Eq(Risk.High, r.HighestRisk);
            True(r.LdapFilters.Any(f => f.Contains("(userAccountControl:1.2.840.113556.1.4.803:=4194304)")), "missing filter");
        });
        Test("unknown bit 0x400 is reported", () => Eq(0x400UL, FlagDecoder.Decode(FlagCatalog.UserAccountControl, "0x600").UnknownBits));
        Test("names -> number", () => Eq(66048UL, FlagDecoder.Encode(FlagCatalog.UserAccountControl, new[] { "normal_account", "DONT_EXPIRE_PASSWORD" })));
        Test("unknown flag name throws", () => Throws<ArgumentException>(() => FlagDecoder.Encode(FlagCatalog.UserAccountControl, new[] { "NOPE" })));
        Test("enctypes 0x1C = RC4 + AES128 + AES256", () =>
            Eq("RC4_HMAC,AES128_CTS_HMAC_SHA1_96,AES256_CTS_HMAC_SHA1_96", Names(FlagDecoder.Decode(FlagCatalog.SupportedEncryptionTypes, "0x1C"))));
        Test("signed systemFlags decodes FLAG_DISALLOW_DELETE", () =>
            True(Names(FlagDecoder.Decode(FlagCatalog.SystemFlags, "-2147483648")).Contains("FLAG_DISALLOW_DELETE"), "missing"));
        Test("lookup by attribute name and alias", () =>
        {
            Eq("uac", FlagCatalog.Find("userAccountControl").Id);
            Eq("enctypes", FlagCatalog.Find("msDS-SupportedEncryptionTypes").Id);
            Eq("trust", FlagCatalog.Find("trustattributes").Id);
        });

        Console.WriteLine("Time");
        Test("FILETIME of the Unix epoch", () => Eq("1970-01-01 00:00:00 UTC", AdTime.Decode("116444736000000000", null, Now).Utc));
        Test("pwdLastSet 0 = must change password", () => True(AdTime.Decode("0", "pwdLastSet").Meaning.Contains("must change"), "wrong"));
        Test("accountExpires max = never", () => Eq("Never", AdTime.Decode("9223372036854775807", "accountExpires").Kind));
        Test("maxPwdAge -36288000000000 = 42 days", () => Eq("42 days", AdTime.Decode("-36288000000000").Duration));
        Test("Generalized Time", () => Eq("2026-12-02 12:00:00 UTC", AdTime.Decode("20261202120000.0Z", null, Now).Utc));
        Test("date -> FILETIME", () => Eq(116444736000000000L, AdTime.Decode("1970-01-01").Raw.Value));

        Console.WriteLine("dSHeuristics");
        Test("not set = no findings", () => { var r = DsHeuristics.Decode(null); Eq(0, r.NonDefault.Count); Eq(0, r.ValidationErrors.Count); });
        Test("0000002 = anonymous LDAP allowed (HIGH)", () =>
        {
            var r = DsHeuristics.Decode("0000002");
            Eq("fLDAPBlockAnonOps", r.NonDefault.Single().Name); Eq(Risk.High, r.NonDefault.Single().Risk);
        });
        Test("wrong 10th character is invalid", () => Eq(1, DsHeuristics.Validate("000000000200").Count));
        Test("lookup by name, posN and inside a 2-char slot", () =>
        {
            Eq(7, DsHeuristics.Find("fldapblockanonops").Position);
            Eq(16, DsHeuristics.Find("pos16").Position);
            Eq("MinimumGetChangesRequestVersion", DsHeuristics.Find("23").Name);
        });
        Test("plan from empty: pos7 -> 0000002", () => Eq("0000002", DsHeuristics.Plan(null, "pos7", "2").NewValue));
        Test("plan preserves other characters", () => Eq("0010000", DsHeuristics.Plan("0010002", "pos7", "0").NewValue));
        Test("plan adds check characters", () => Eq("0000002001000001", DsHeuristics.Plan("0000002", "dwAdminSDExMask", "1").NewValue));
        Test("plan reproduces Microsoft's documented pos31 example", () =>
            Eq("0000000001000000000200000000037", DsHeuristics.Plan(null, "31", "7").NewValue));
        Test("rollback of an unset attribute clears it", () => True(DsHeuristics.Plan(null, "pos3", "1").RollbackCommand.Contains("-Clear dSHeuristics"), "no clear"));
        Test("plan refuses a check character", () => Throws<ArgumentException>(() => DsHeuristics.Plan(null, "pos10", "1")));
        Test("plan refuses a wrong-length value", () => Throws<ArgumentException>(() => DsHeuristics.Plan(null, "pos22", "1")));
        Test("unknown position beyond the catalog is flagged", () => Eq(1, DsHeuristics.Decode("00000000010000000002000000000301").UnknownPositions.Count));
        Test("AdminSDHolder mask names the groups", () =>
            True(DsHeuristics.Decode("0000000001000005").Slots.First(s => s.Name == "dwAdminSDExMask").Meaning.Contains("Account Operators, Print Operators"), "wrong"));

        Console.WriteLine("Forest");
        Test("functional level 10 = Windows Server 2025", () => Eq("Windows Server 2025", ForestInterpreter.FunctionalLevelName(10)));
        Test("schema 91 = 2025; higher = preview", () =>
        {
            Eq("Windows Server 2025", ForestInterpreter.SchemaVersionName(91));
            True(ForestInterpreter.SchemaVersionName(92).Contains("newer"), "92 should be newer");
        });
        Test("interpreter surfaces dSHeuristics findings", () =>
            True(ForestInterpreter.Interpret(new ForestSnapshot { DsHeuristics = "0000002", TombstoneLifetime = 180 })
                .Any(f => f.Area == "dSHeuristics" && f.Risk == Risk.High), "missing"));

        Console.WriteLine("Replication metadata");
        var g1 = Group("dc01.lab.local", true, 7);
        Test("attribute XML parses (with NUL separators)", () =>
        {
            Eq(4, g1.Attributes.Count);
            var sd = g1.Attributes.First(x => x.Attribute == "nTSecurityDescriptor");
            Eq(7, sd.Version); Eq(884230L, sd.OriginatingUsn); Eq(new DateTime(2026, 11, 30, 10, 16, 5, DateTimeKind.Utc), sd.LastOriginatingChange);
        });
        Test("value XML: present vs removed", () =>
        {
            Eq(3, g1.Values.Count);
            True(!g1.Values.First(v => v.ValueDn.StartsWith("CN=John Smith")).IsPresent(), "John should be removed");
            True(g1.Values.First(v => v.ValueDn.StartsWith("CN=svc-backup")).IsPresent(), "svc-backup should be present");
        });
        Test("DSA name: site and server", () => { var d = DsaName.Parse(Dc02); Eq("DC02", d.Server); Eq("Branch-Site", d.Site); Eq("Branch-Site\\DC02", d.Display); });
        Test("DSA name: deleted DC detected", () => { var d = DsaName.Parse(Deleted); True(d.IsDeleted, "not deleted"); Eq("OLDDC01", d.Server); });
        Test("first RDN keeps escaped commas", () => Eq("Smith, John", DsaName.FirstRdnValue("CN=Smith\\, John,OU=Users,DC=lab,DC=local")));
        Test("timeline: newest first, privileged member add is HIGH", () =>
        {
            var t = ReplAnalyzer.Timeline(g1);
            Eq("nTSecurityDescriptor", t[0].Attribute);
            var add = t.First(e => e.ValueDn != null && e.ValueDn.StartsWith("CN=svc-backup"));
            Eq("value added", add.Kind); Eq(Risk.High, add.Risk); Eq("DC02", add.DcServer);
        });
        Test("timeline filters: attribute and since", () =>
        {
            Eq(3, ReplAnalyzer.Timeline(g1, "member").Count);
            Eq(3, ReplAnalyzer.Timeline(g1, null, new DateTime(2026, 10, 1, 0, 0, 0, DateTimeKind.Utc)).Count);
        });
        Test("operations group one transaction (creation)", () =>
        {
            var op = ReplAnalyzer.Operations(g1).First(o => o.OriginatingUsn == 12802);
            Eq(3, op.Items.Count);   // objectClass, cn, member + Administrator
            True(op.Dc.Contains("deleted DC"), "should mention deleted DC");
        });
        Test("insights: creation, deleted DC, hot attribute, removed value", () =>
        {
            var ins = ReplAnalyzer.Insights(g1, Now).Select(i => i.Text).ToList();
            True(ins.Any(i => i.StartsWith("Created about 2023-03-10")), "creation");
            True(ins.Any(i => i.Contains("no longer exist (OLDDC01)")), "deleted dc");
            True(ins.Any(i => i.Contains("'description' has version 12")), "hot attribute");
            True(ins.Any(i => i.Contains("1 removed link value")), "removed value");
        });
        Test("values written at creation are not flagged", () =>
        {
            var admin = ReplAnalyzer.Timeline(g1).First(e => e.ValueDn != null && e.ValueDn.StartsWith("CN=Administrator"));
            Eq(Risk.None, admin.Risk);
        });
        Test("compare: missing value and older version found", () =>
        {
            var rows = ReplAnalyzer.Compare(new[] { g1, Group("dc03.lab.local", false, 6) }, Now);
            Eq(CompareStatus.Missing, rows.First(r => r.ValueDn != null && r.ValueDn.StartsWith("CN=svc-backup")).Status);
            Eq(CompareStatus.Behind, rows.First(r => r.Attribute == "nTSecurityDescriptor").Status);
            Eq(CompareStatus.Converged, rows.First(r => r.Attribute == "cn").Status);
        });
        Test("compare: same version, different stamp = CONFLICT", () =>
        {
            var other = Group("dc09.lab.local", true, 7);
            other.Attributes.First(x => x.Attribute == "description").LastOriginatingChange = new DateTime(2026, 2, 1, 0, 0, 0, DateTimeKind.Utc);
            var row = ReplAnalyzer.Compare(new[] { g1, other }, Now).First(r => r.Attribute == "description");
            Eq(CompareStatus.Conflict, row.Status); Eq(Risk.High, row.Risk);
        });

        Console.WriteLine("Who changed it");
        Test("member change -> group events + 5136", () =>
        {
            var ids = WhoChanged.EventsFor("member", 3).Select(e => e.Id).ToList();
            True(ids.Contains(4728) && ids.Contains(4757) && ids.Contains(5136), "missing ids");
        });
        Test("password change -> 4723/4724 only", () => Eq("4723,4724", string.Join(",", WhoChanged.EventsFor("unicodePwd", 5).Select(e => e.Id))));
        Test("creation -> 5137 and create events", () => True(WhoChanged.EventsFor("objectClass", 1).Any(e => e.Id == 4720), "no 4720"));
        Test("query has the time window and the DN", () =>
        {
            var q = WhoChanged.Build(GroupDn, "member", 1, "DC02", new DateTime(2026, 11, 30, 10, 15, 22, DateTimeKind.Utc));
            True(q.QueryXml.Contains("2026-11-30T10:13:22.000Z") && q.QueryXml.Contains("2026-11-30T10:17:22.000Z"), "window");
            True(q.QueryXml.Contains("CN=Domain Admins,CN=Users,DC=lab,DC=local"), "dn");
            True(q.PowerShell.StartsWith("Get-WinEvent -ComputerName DC02 -FilterXml"), "ps");
            System.Xml.Linq.XDocument.Parse(q.QueryXml);   // must be valid XML
        });
        Test("parse 5136 event", () =>
        {
            var w = WhoChanged.Parse("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>5136</EventID>" +
                "<TimeCreated SystemTime='2026-11-30T10:15:22.512Z'/></System><EventData><Data Name='SubjectUserName'>a.kumar</Data>" +
                "<Data Name='SubjectDomainName'>LAB</Data><Data Name='ObjectDN'>" + GroupDn + "</Data><Data Name='AttributeLDAPDisplayName'>member</Data>" +
                "<Data Name='AttributeValue'>CN=svc-backup,OU=Service Accounts,DC=lab,DC=local</Data><Data Name='OperationType'>%%14674</Data></EventData></Event>");
            Eq("LAB\\a.kumar", w.Who); Eq("Value added", w.Operation); Eq("member", w.Attribute);
            True(WhoChanged.Matches(w, GroupDn, "Domain Admins"), "should match");
        });
        Test("parse 4728 event and match by account name", () =>
        {
            var w = WhoChanged.Parse("<Event><System><EventID>4728</EventID><TimeCreated SystemTime='2026-11-30T10:15:22Z'/></System><EventData>" +
                "<Data Name='MemberName'>CN=svc-backup,OU=Service Accounts,DC=lab,DC=local</Data><Data Name='TargetUserName'>Domain Admins</Data>" +
                "<Data Name='SubjectUserName'>a.kumar</Data><Data Name='SubjectDomainName'>LAB</Data></EventData></Event>");
            Eq("Member added", w.Operation);
            True(WhoChanged.Matches(w, GroupDn, "Domain Admins"), "should match");
            True(!WhoChanged.Matches(w, GroupDn, "Backup Operators"), "should not match");
        });

        Console.WriteLine("Knowledge base and reference guide");
        Test("every flag of every decoder has a knowledge entry", () =>
        {
            var missing = FlagCatalog.All.SelectMany(set => set.Bits.Where(b => Knowledge.ForFlag(set.Id, b.Name) == null).Select(b => set.Id + "." + b.Name)).ToList();
            True(missing.Count == 0, "missing: " + string.Join(", ", missing));
        });
        Test("every dSHeuristics position has a knowledge entry", () =>
        {
            var missing = DsHeuristics.Catalog.Where(d => Knowledge.ForSwitch(d.Position) == null).Select(d => d.Positions).ToList();
            True(missing.Count == 0, "missing: " + string.Join(", ", missing));
        });
        Test("every Risk Scan reference points to an existing entry", () =>
        {
            var bad = RiskScan.LdapRules.Where(r => r.KbKey != null && Knowledge.Get(r.KbKey) == null).Select(r => r.Id).ToList();
            True(bad.Count == 0, "bad: " + string.Join(", ", bad));
        });
        Test("reference guide has every section and anchor", () =>
        {
            var md = ReferenceGuide.Markdown();
            foreach (var a in new[] { "sec-dsh", "sec-uac", "sec-enc", "sec-trust", "sec-sf", "sec-sys", "sec-time", "sec-repl", "sec-scan", "uac-dont_req_preauth", "dsh-7", "dsh-31", "time-pwdlastset" })
                True(md.Contains("<a id=\"" + a + "\">"), "missing anchor " + a);
        });

        Console.WriteLine("Risk Scan");
        var scan = ReplScanFindings();
        Test("demo scan: AS-REP roastable account is HIGH", () => True(scan.Any(f => f.RuleId == "asrep" && f.Risk == Risk.High && f.Count == 1), "asrep"));
        Test("demo scan: policy findings (MAQ, lockout, short passwords, old krbtgt)", () =>
            True(new[] { "maq", "lockout", "minpwd", "krbtgt" }.All(id => scan.Any(f => f.RuleId == id)), "policy"));
        Test("demo scan: dSHeuristics anonymous LDAP comes through as HIGH", () => True(scan.Any(f => f.RuleId == "dsh-7" && f.Risk == Risk.High), "dsh-7"));
        Test("demo scan: trust checks (SID filtering off, SID history, RC4)", () =>
        {
            True(scan.Any(f => f.RuleId == "trust-sidfilter-partner.example" && f.Risk == Risk.High), "sid filtering");
            True(scan.Any(f => f.RuleId == "trust-sidhistory-contoso.example"), "sid history");
            True(scan.Any(f => f.RuleId == "trust-rc4-contoso.example"), "rc4");
        });
        Test("findings are sorted highest risk first", () => True(scan.First().Risk == Risk.High && scan.Last().Risk <= Risk.Low, "order"));
        Test("fake-DC rule ignores real DCs in the Domain Controllers OU", () =>
        {
            var d = new ScanData();
            d.Hits["fake-dc"] = new List<ScanObject> { new ScanObject { Name = "DC01$", Dn = "CN=DC01,OU=Domain Controllers,DC=lab,DC=local" },
                                                       new ScanObject { Name = "PC7$", Dn = "CN=PC7,OU=Workstations,DC=lab,DC=local" } };
            var f = RiskScan.Evaluate(d).Single(x => x.RuleId == "fake-dc");
            Eq(1, f.Count); Eq("PC7$", f.Objects[0].Name);
        });
        Test("fix command gets the object name", () =>
            Eq("Set-ADAccountControl -Identity 'svc-unixauth' -DoesNotRequirePreAuth $false", RiskScan.FixFor(scan.First(f => f.RuleId == "asrep"), scan.First(f => f.RuleId == "asrep").Objects[0])));
        Test("time placeholders become FILETIME numbers", () =>
            True(!RiskScan.ResolveFilter(RiskScan.LdapRules.First(r => r.Id == "stale-users").Filter, Now).Contains("{"), "placeholder left"));
        Test("scan HTML report renders", () => True(HtmlReport.Scan(Demo.Scan(), scan, "test", Now).Contains("AS-REP"), "html"));

        Console.WriteLine("Output");
        Test("HTML report renders key sections", () =>
        {
            var html = HtmlReport.Meta(new MetaReport
            {
                Primary = g1, AllDcs = new List<ObjectMetadata> { g1 }, Timeline = ReplAnalyzer.Timeline(g1), Operations = ReplAnalyzer.Operations(g1),
                Insights = ReplAnalyzer.Insights(g1, Now), GeneratedUtc = Now, ToolVersion = "test",
            });
            True(html.StartsWith("<!DOCTYPE html>") && html.Contains("Replication Time Machine") && html.Contains("svc-backup"), "html");
        });
        Test("JSON writer: camelCase, enum names, ISO dates", () =>
        {
            var j = JsonOut.Write(new { Name = "x", Risk = Risk.High, When = new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc), Skip = (string)null });
            True(j.Contains("\"name\": \"x\"") && j.Contains("\"risk\": \"High\"") && j.Contains("2026-01-02T03:04:05Z") && !j.Contains("skip"), j);
        });
        Test("snapshot round trip (JavaScriptSerializer)", () =>
        {
            var ser = new JavaScriptSerializer();
            var back = ser.Deserialize<MetaSnapshot>(ser.Serialize(new MetaSnapshot { Dcs = new List<ObjectMetadata> { g1 } }));
            Eq(3, back.Dcs[0].Values.Count);
            Eq(g1.Attributes[2].LastOriginatingChange, back.Dcs[0].Attributes[2].LastOriginatingChange.ToUniversalTime());
            True(!back.Dcs[0].Values.First(v => v.ValueDn.StartsWith("CN=John")).IsPresent(), "deleted flag lost");
        });

        Console.WriteLine("Attribute exposure");
        var laps = new SchemaAttr { Name = "ms-Mcs-AdmPwd", Guid = "11111111-1111-1111-1111-111111111111", SearchFlags = 0x388 };
        var phone = new SchemaAttr { Name = "telephoneNumber", Guid = "22222222-2222-2222-2222-222222222222", PropertySet = "77b5b886-944a-11d1-aebd-0000f80367c1", SystemFlags = 0x10 };
        Test("ACE parsing keeps broad principals only, skips inherited entries", () =>
        {
            // AU: read property on Personal Information; Domain Admins: full control; an inherited Everyone entry
            var sd = new System.Security.AccessControl.RawSecurityDescriptor("D:(OA;;RP;77b5b886-944a-11d1-aebd-0000f80367c1;;AU)(A;;GA;;;BA)(A;ID;RP;;;WD)");
            var g = Exposure.GrantsFrom(sd, "OU=X", false, new ExposureData());
            Eq(1, g.Count); Eq("Authenticated Users", g[0].Principal); Eq("rp", g[0].Kind); Eq("77b5b886-944a-11d1-aebd-0000f80367c1", g[0].Target);
        });
        Test("property set permission covers its attributes", () =>
        {
            var d = new ExposureData(); d.Attributes.Add(phone);
            d.Grants.Add(new ReadGrant { Where = "OU=X", Principal = "Authenticated Users", Sid = "S-1-5-11", Kind = "rp", Target = phone.PropertySet });
            Eq(1, Exposure.ReadersOf(d, phone).Count);
        });
        Test("confidential attribute needs read property AND control access", () =>
        {
            var d = new ExposureData(); d.Attributes.Add(laps);
            d.Grants.Add(new ReadGrant { Where = "OU=X", Principal = "Pre-Windows 2000 Compatible Access", Sid = "S-1-5-32-554", Kind = "rp" });
            Eq(0, Exposure.ReadersOf(d, laps).Count);
            d.Grants.Add(new ReadGrant { Where = "OU=X", Principal = "Pre-Windows 2000 Compatible Access", Sid = "S-1-5-32-554", Kind = "ca" });
            Eq(1, Exposure.ReadersOf(d, laps).Count);
        });
        Test("a deny entry removes the grant", () =>
        {
            var d = new ExposureData(); d.Attributes.Add(phone);
            d.Grants.Add(new ReadGrant { Where = "OU=X", Principal = "Everyone", Sid = "S-1-1-0", Kind = "rp" });
            d.Grants.Add(new ReadGrant { Where = "OU=X", Principal = "Everyone", Sid = "S-1-1-0", Kind = "rp", Target = phone.Guid, Deny = true });
            Eq(0, Exposure.ReadersOf(d, phone).Count);
        });
        Test("secret-like names: custom acmeAppPassword yes, pwdLastSet no", () => { True(Exposure.LooksSecret("acmeAppPassword"), "acme"); True(!Exposure.LooksSecret("pwdLastSet"), "pwdLastSet"); });
        Test("demo: LAPS readable by Domain Users is HIGH; Pre-Win2000 and audit findings present", () =>
        {
            var f = RiskScan.Evaluate(Demo.Scan());
            True(f.Any(x => x.RuleId == "exp-ms-Mcs-AdmPwd" && x.Risk == Risk.High), "laps");
            True(f.Any(x => x.RuleId == "prewin2000" && x.Risk == Risk.Medium), "prewin2000");
            True(f.Any(x => x.RuleId == "audit-dschanges"), "audit");
            True(f.Any(x => x.RuleId == "exp-custom-acmeAppPassword"), "custom");
            True(!f.Any(x => x.RuleId == "exp-msFVE-RecoveryPassword"), "bitlocker should be safe");
        });
        Test("scope: a 'this object only' ACE on an OU does not reach child objects", () =>
        {
            var sd = new System.Security.AccessControl.RawSecurityDescriptor("D:(A;;GR;;;AU)(A;CI;RP;;;WD)");
            var g = Exposure.GrantsFrom(sd, "OU=Domain Controllers,DC=lab,DC=local", false, new ExposureData());
            Eq(Exposure.ScopeSelf, g.First(x => x.Principal == "Authenticated Users").Scope);
            Eq(Exposure.ScopeBoth, g.First(x => x.Principal == "Everyone").Scope);
            var d = new ExposureData(); d.Attributes.Add(phone); d.Grants.AddRange(g.Where(x => x.Principal == "Authenticated Users"));
            Eq(0, Exposure.ReadersOf(d, phone).Count, "self-only grant ignored");
        });
        Func<int, bool, string, ExposureRow> lapsRow = (count, capped, status) =>
        {
            var d = new ExposureData { RunAs = "LAB\\u", RunAsPrivileged = false }; d.Attributes.Add(laps);
            d.Grants.Add(new ReadGrant { Where = "OU=W", Principal = "Domain Users", Sid = "S-1-5-21-1-2-3-513", Kind = "rp", AppliesTo = "computer" });
            d.Grants.Add(new ReadGrant { Where = "OU=W", Principal = "Domain Users", Sid = "S-1-5-21-1-2-3-513", Kind = "ca", AppliesTo = "computer" });
            if (count >= 0) d.Effective.Add(new EffectiveCount { Attribute = laps.Name, Count = count, Capped = capped, Status = status });
            return Exposure.Rows(d, false).First(r => r.Attr.Name == laps.Name);
        };
        Test("two-stage rating: readable + populated is HIGH", () => { var r = lapsRow(12, false, null); Eq(Validation.Populated, r.Validation); Eq(Risk.High, r.Risk); });
        Test("two-stage rating: readable but not populated is LOW", () => { var r = lapsRow(0, false, null); Eq(Validation.NotPopulated, r.Validation); Eq(Risk.Low, r.Risk); });
        Test("two-stage rating: count did not finish is manual (MEDIUM)", () => { var r = lapsRow(3, false, "time limit"); Eq(Validation.Manual, r.Validation); Eq(Risk.Medium, r.Risk); });
        Test("two-stage rating: capped count shows a plus sign", () => { var r = lapsRow(10000, true, null); True(r.ValidationLabel.Contains("10000+"), r.ValidationLabel); });
        Test("DCSync: both replication rights needed, expected holders excluded", () =>
        {
            Func<string, string, string, RightGrant> rg = (who, sid, guid) => new RightGrant { Principal = who, Sid = sid, RightGuid = guid, Right = Exposure.ExtendedRights[guid], Scope = Exposure.ScopeObject };
            var rights = new List<RightGrant> {
                rg("svc-sync", "S-1-5-21-1-2-3-1600", Exposure.ReplGetChanges), rg("svc-sync", "S-1-5-21-1-2-3-1600", Exposure.ReplGetChangesAll),
                rg("svc-half", "S-1-5-21-1-2-3-1601", Exposure.ReplGetChanges),
                rg("Enterprise Domain Controllers", "S-1-5-9", Exposure.ReplGetChanges), rg("Enterprise Domain Controllers", "S-1-5-9", Exposure.ReplGetChangesAll) };
            var h = Exposure.DcSyncHolders(rights).Where(x => !Exposure.ExpectedReplicator(x.Key)).ToList();
            Eq(1, h.Count); Eq("S-1-5-21-1-2-3-1600", h[0].Key);
            True(Exposure.ExpectedReplicator("S-1-5-9"), "EDC expected");
        });
        Test("DCSync: GenericRead on the domain head is not DCSync", () =>
        {
            var sd = new System.Security.AccessControl.RawSecurityDescriptor("D:(A;;GR;;;AU)");
            Eq(0, Exposure.DcSyncHolders(Exposure.ControlRightsFrom(sd, s => s, Exposure.ExtendedRights)).Count);
        });
        Test("demo: DCSync finding and Pre-Win2000 as configuration review", () =>
        {
            var f = RiskScan.Evaluate(Demo.Scan());
            True(f.Any(x => x.RuleId.StartsWith("dcsync-") && x.Title.Contains("svc-idsync")), "dcsync");
            True(!f.Any(x => x.RuleId.StartsWith("dcsync-") && x.Title.Contains("Enterprise Domain Controllers")), "EDC excluded");
            True(f.First(x => x.RuleId == "prewin2000").Title.StartsWith("Configuration review"), "prewin title");
        });
        Test("Everyone deny ACE is not a finding", () =>
        {
            var d = new ExposureData(); d.Attributes.Add(laps);
            d.Grants.Add(new ReadGrant { Where = "OU=W", Principal = "Everyone", Sid = "S-1-1-0", Kind = "full", Deny = true });
            True(!Exposure.Findings(d).Any(x => x.Title.Contains("Everyone")), "deny");
        });
        Test("incomplete checks become a LOW finding", () =>
        {
            var s = Demo.Scan(); s.Notes = new List<string> { "Population count: unicodePwd: incomplete - time limit" };
            True(RiskScan.Evaluate(s).Any(x => x.RuleId == "scan-incomplete" && x.Risk == Risk.Low), "incomplete");
        });
        Test("Time Machine: a future time stamp is flagged HIGH", () =>
        {
            var m = new ObjectMetadata { ObjectDn = "CN=Domain Admins,CN=Users,DC=lab,DC=local" };
            m.Attributes.Add(new AttrMeta { Attribute = "description", Version = 2, LastOriginatingChange = DateTime.UtcNow.AddDays(3), OriginatingDsaDn = "CN=NTDS Settings,CN=DC01,CN=Servers,CN=S,CN=Sites,CN=Configuration,DC=lab,DC=local" });
            True(ReplAnalyzer.Insights(m, DateTime.UtcNow).Any(i => i.Risk == Risk.High && i.Text.StartsWith("Stamped in the future")), "future");
        });

        Console.WriteLine();
        Console.WriteLine(passed + " passed, " + failed + " failed");
        return failed;
    }
}
