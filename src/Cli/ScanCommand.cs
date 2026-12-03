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
                using (var ldap = new LdapSession(a.Get("server"), CliCreds.FromArgs(a)))
                    d = ScanReader.Read(ldap, max, json ? (Action<string>)null : (m => Ui.Dim("  " + m)));
            }
            if (a.Get("save") != null) { File.WriteAllText(a.Get("save"), Ui.ToSnapshot(d)); if (!json) Ui.Dim("Scan saved to " + a.Get("save")); }

            var findings = RiskScan.Evaluate(d);
            if (a.Get("html") != null)
            {
                File.WriteAllText(a.Get("html"), HtmlReport.Scan(d, findings, Branding.Version, DateTime.UtcNow));
                if (!json) Ui.Good("HTML report written to " + Path.GetFullPath(a.Get("html")));
            }
            if (json) { Ui.WriteJson(new { d.Domain, d.Dc, d.ScannedBy, d.CollectedUtc, Findings = findings }); return findings.Any(f => f.Risk == Risk.High) ? 4 : 0; }

            int show = a.Int("limit", 10);
            Ui.Title("Risk Scan: " + d.Domain + "  (" + d.Dc + ", " + Text.Utc(d.CollectedUtc) + ")");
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

        public static int Reference(Args a)
        {
            string path = a.Get("out") ?? "REFERENCE.md";
            File.WriteAllText(path, ReferenceGuide.Markdown());
            Ui.Good("Reference guide written to " + Path.GetFullPath(path));
            return 0;
        }
    }
}
