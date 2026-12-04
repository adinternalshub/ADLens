// ADLens - ScanCommand.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
using System;
using System.IO;
using System.Linq;
using ADLens.Core;
using ADLens.Live;

namespace ADLens.Cli
{
    /// <summary>"scan": read-only Risk Scan of the domain. "reference": writes docs/REFERENCE.md.</summary>
    internal static class ScanCommand
    {
        public static int Run(Args a, bool json)
        {
            ScanData d;
            if (a.Get("load") != null) d = Ui.FromSnapshot<ScanData>(File.ReadAllText(a.Get("load")));
            else if (a.Has("demo")) d = Demo.Scan();
            else
            {
                int max = a.Int("max", 5000);
                var creds = CliCreds.FromArgs(a);
                d = ScanReader.Read(a.Get("server"), creds, max, json ? (Action<string>)null : (m => Ui.Dim("  " + m)), Options(a), !a.Has("no-exposure"));
            }
            if (a.Get("save") != null) { File.WriteAllText(a.Get("save"), Ui.ToSnapshot(d)); if (!json) Ui.Dim("Scan saved to " + a.Get("save")); }

            var findings = RiskScan.Evaluate(d);
            if (a.Get("html") != null)
            {
                File.WriteAllText(a.Get("html"), HtmlReport.Scan(d, findings, Branding.Version, DateTime.UtcNow));
                if (!json) Ui.Good("HTML report written to " + Path.GetFullPath(a.Get("html")));
            }
            if (json) { Ui.WriteJson(new { d.Domain, d.Dc, d.ScannedBy, d.CollectedUtc, d.Threads, Incomplete = d.Notes, Findings = findings }); return findings.Any(f => f.Risk == Risk.High) ? 4 : 0; }

            int show = a.Int("limit", 10);
            Ui.Title("Risk Scan: " + d.Domain + "  (" + d.Dc + ", " + Text.Utc(d.CollectedUtc) + (d.Threads > 0 ? ", " + d.Threads + " connection(s)" : "") + ")");
            Ui.KeyValue("Findings", findings.Count(f => f.Risk == Risk.High) + " high, " + findings.Count(f => f.Risk == Risk.Medium) + " medium, " +
                                    findings.Count(f => f.Risk == Risk.Low) + " low, " + findings.Count(f => f.Risk == Risk.Info) + " info");
            foreach (var f in findings)
            {
                Console.WriteLine();
                Ui.RiskLine(f.Risk, f.Title + "  [" + f.Count + (f.Truncated ? "+" : "") + "]");
                if (!Ui.Brief)
                {
                    foreach (var l in Ui.Wrap("Why: " + f.Why, 74)) Ui.Dim("         " + l);
                    foreach (var l in Ui.Wrap("Do: " + f.Recommendation, 74)) Console.WriteLine("         " + l);
                    if (f.Fix != null) Ui.Dim("         Fix: " + RiskScan.FixFor(f, f.Objects.Count == 1 ? f.Objects[0] : null));
                    if (f.ReferenceUrl != null) Ui.Dim("         Ref: " + f.ReferenceUrl);
                }
                foreach (var o in f.Objects.Take(show)) Console.WriteLine("           - " + o.Name + (o.Detail == null ? "" : "   (" + Ui.Cut(o.Detail, 60) + ")"));
                if (f.Objects.Count > show) Ui.Dim("           ... " + (f.Objects.Count - show) + " more (use --limit or --html)");
            }
            Ui.Explain("Every check is a read-only, paged LDAP search with a bitwise or presence filter, plus the domain policy, the krbtgt account, " +
                       "the trusts in CN=System and the forest settings. ADLens changes nothing: review each fix command and run it yourself, in a lab first. " +
                       "Exit code 4 means at least one HIGH finding (useful in scheduled tasks).",
                       "ADLens.exe scan --html scan.html", "ADLens.exe reference --out REFERENCE.md");
            return findings.Any(f => f.Risk == Risk.High) ? 4 : 0;
        }

        /// <summary>--threads N (1-16, default 2-4 by CPU) and --timeout SEC (server time limit per search, default 120).</summary>
        public static ScanOptions Options(Args a)
        {
            var o = new ScanOptions();
            if (a.Get("threads") != null) o.Threads = a.Int("threads", o.Threads);
            if (a.Get("timeout") != null) o.TimeLimitSeconds = Math.Max(10, a.Int("timeout", o.TimeLimitSeconds));
            return o.Normalised();
        }

        /// <summary>"exposure": which broad groups can read each attribute; sensitive attributes first.</summary>
        public static int Exposure(Args a, bool json)
        {
            ExposureData d;
            if (a.Get("load") != null) { var sd = Ui.FromSnapshot<ScanData>(File.ReadAllText(a.Get("load"))); d = sd.Exposure; }
            else if (a.Has("demo")) d = Demo.Scan().Exposure;
            else
            {
                var creds = CliCreds.FromArgs(a);
                d = ExposureReader.Read(a.Get("server"), creds, Options(a), json ? (Action<string>)null : (m => Ui.Dim("  " + m)));
            }
            if (d == null) { Ui.Error("This snapshot has no exposure data (made by ADLens 1.0). Run a new scan."); return 2; }
            var rows = ADLens.Core.Exposure.Rows(d, a.Has("all"));
            string one = a.Get("attr");
            if (one != null) rows = ADLens.Core.Exposure.Rows(d, true).Where(r => Text.Same(r.Attr.Name, one)).ToList();
            if (a.Get("html") != null)
            {
                File.WriteAllText(a.Get("html"), HtmlReport.Exposure(d, ADLens.Core.Exposure.Rows(d, a.Has("all")), Branding.Version, DateTime.UtcNow));
                if (!json) Ui.Good("HTML report written to " + Path.GetFullPath(a.Get("html")));
            }
            if (json)
            {
                Ui.WriteJson(new { d.RunAs, d.RunAsPrivileged, Attributes = d.Attributes.Count, d.ContainersChecked, d.PreWin2000, d.Notes,
                    Rows = rows.Select(r => new { Attribute = r.Attr.Name, r.Risk, r.Verdict, r.Attr.Confidential, r.Attr.Custom, PropertySet = r.PropertySetName,
                                                  ReadableBy = r.ReadableBy.Select(g => new { g.Principal, Where = g.Where, Right = ADLens.Core.Exposure.DescribeFull(g, d), g.Scope, g.Inherited }),
                                                  r.YourCount, Condition = r.Condition, Validation = r.Validation.ToString(), r.ValidationText, r.Capped,
                                                  Caveat = ADLens.Core.Exposure.CaveatFor(d, r.Sensitive, r.Validation) }), d.DomainRights, d.UserPwdSupport });
                return rows.Any(r => r.Risk == Risk.High) ? 4 : 0;
            }
            Ui.Title("Attribute exposure  (" + d.Attributes.Count + " attributes, " + d.ContainersChecked + " permission lists, run as " + d.RunAs +
                     (d.RunAsPrivileged == true ? ", an ADMIN account" : d.RunAsPrivileged == false ? ", a normal account" : "") + ")");
            Ui.KeyValue("Confidential", d.Attributes.Count(x => x.Confidential).ToString());
            Ui.KeyValue("Pre-Win2000 group", d.PreWin2000.Count == 0 ? "no broad members" : string.Join(", ", d.PreWin2000));
            foreach (var n in d.Notes) Ui.Dim("  Note: " + n);
            Console.WriteLine();
            foreach (var r in rows.Take(a.Int("limit", one != null ? 1 : 60)))
            {
                Ui.RiskLine(r.Risk, r.Attr.Name + (r.Attr.Confidential ? "  [confidential]" : "") + (r.PropertySetName != null ? "  {" + r.PropertySetName + "}" : "") +
                                    (r.Validation != ADLens.Core.Validation.None ? "  [" + r.ValidationLabel + "]" : ""));
                Ui.Dim("         " + r.Verdict);
                if (r.ValidationText != null && (one != null || r.Risk >= Risk.Medium)) Ui.Dim("         Validation: " + r.ValidationText);
                string cav = ADLens.Core.Exposure.CaveatFor(d, r.Sensitive, r.Validation);
                if (cav != null && (one != null || r.Risk >= Risk.Medium)) Ui.Dim("         Note: " + cav);
                if (one != null || r.Risk >= Risk.Medium)
                    foreach (var g in r.ReadableBy.Take(one != null ? 200 : 4)) Console.WriteLine("           - " + g.Principal + ": " + ADLens.Core.Exposure.DescribeFull(g, d) + "  @ " + Ui.Cut(g.Where, 70));
                if (one != null && r.Sensitive != null) { foreach (var l in Ui.Wrap("Why: " + r.Sensitive.Why, 74)) Ui.Dim("         " + l); foreach (var l in Ui.Wrap("Do: " + r.Sensitive.Rec, 74)) Console.WriteLine("         " + l); }
            }
            Ui.Explain("ADLens reads the permissions (DACLs) of the domain, every OU and container and the default permissions of new objects, keeps the entries " +
                       "of broad groups (Everyone, Authenticated Users, Domain Users, Domain Computers, Pre-Windows 2000 Compatible Access, Anonymous) and works out, for " +
                       "every attribute, whether they can read it. A confidential attribute (searchFlags 0x80) needs read property plus control access. 'you' is how " +
                       "many objects the scanning account could read the attribute on - counted, never read. Run it as a normal user to see what any user can see.",
                       "ADLens.exe exposure --attr ms-Mcs-AdmPwd", "dsacls \"OU=Workstations,DC=contoso,DC=com\"");
            return rows.Any(r => r.Risk == Risk.High) ? 4 : 0;
        }

        public static int Reference(Args a)
        {
            string path = a.Get("out") ?? "REFERENCE.md";
            File.WriteAllText(path, ReferenceGuide.Markdown());
            Ui.Good("Reference guide written to " + Path.GetFullPath(path));
            return 0;
        }
    }
}
