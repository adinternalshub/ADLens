// ADLens - MetaCommand.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
using System;
using System.Collections.Generic;
using System.DirectoryServices.Protocols;
using System.IO;
using System.Linq;
using ADLens.Core;
using ADLens.Live;
using ADLens.Core.Replication;

namespace ADLens.Cli
{
    /// <summary>adlens meta: the Replication Time Machine.</summary>
    internal static class MetaCommand
    {
        public static int Run(Args a, bool json)
        {
            string identity = a.At(1);
            var dcs = new List<ObjectMetadata>();
            var notes = new List<Insight>();
            Creds creds = null;
            bool offline = a.Get("load") != null || a.Get("xml") != null;

            if (a.Get("load") != null)
            {
                foreach (var file in a.Get("load").Split(',').Select(f => f.Trim()).Where(f => f.Length > 0))
                    dcs.AddRange(Ui.FromSnapshot<MetaSnapshot>(File.ReadAllText(file)).Dcs);
            }
            else if (a.Get("xml") != null)
            {
                // Offline input: XML exported with Get-ADObject ... -Properties msDS-ReplAttributeMetaData / msDS-ReplValueMetaData.
                dcs.Add(new ObjectMetadata
                {
                    Server = a.Get("server") ?? "offline-file",
                    ObjectDn = identity ?? "(from file)",
                    SamAccountName = a.Get("sam"),
                    Attributes = ReplMetaParser.ParseAttributes(new[] { File.ReadAllText(a.Get("xml")) }),
                    Values = a.Get("value-xml") == null ? new List<ValueMeta>() : ReplMetaParser.ParseValues(new[] { File.ReadAllText(a.Get("value-xml")) }),
                });
            }
            else
            {
                if (identity == null) throw new ArgumentException("Usage: adlens meta <user|group|computer$|DN|GUID> [options]. Run 'ADLens.exe help'.");
                creds = CliCreds.FromArgs(a);
                using (var ldap = new LdapSession(a.Get("server"), creds))
                {
                    var id = MetaReader.Resolve(ldap, identity);
                    if (a.Has("all-dcs"))
                    {
                        var list = MetaReader.DomainControllers(ldap, id[0]);
                        if (!json) Ui.Dim("Reading " + id[0] + " from " + list.Count + " DC(s)...");
                        foreach (var dc in list)
                        {
                            try
                            {
                                using (var s = new LdapSession(dc, creds)) dcs.Add(MetaReader.Read(s, id[0], id[1]));
                                if (!json) Ui.Dim("  " + dc + "  ok");
                            }
                            catch (Exception ex)
                            {
                                if (!(ex is LdapException || ex is DirectoryOperationException || ex is InvalidOperationException)) throw;
                                notes.Add(new Insight(Risk.Medium, "Could not read " + dc + ": " + ex.Message + " (offline DC or firewall?)"));
                                if (!json) Ui.Warn(dc + ": " + ex.Message);
                            }
                        }
                    }
                    else dcs.Add(MetaReader.Read(ldap, id[0], id[1]));
                }
            }
            if (dcs.Count == 0) throw new InvalidOperationException("No metadata was read.");

            if (a.Get("save") != null)
            {
                File.WriteAllText(a.Get("save"), Ui.ToSnapshot(new MetaSnapshot { Dcs = dcs }));
                if (!json) Ui.Dim("Saved to " + a.Get("save") + " (analyse later with --load)");
            }

            DateTime now = DateTime.UtcNow;
            var primary = dcs[0];
            DateTime? since = a.Get("since") == null ? (DateTime?)null : now.AddDays(-a.Int("since", 30));
            string attr = a.Get("attr");
            var report = ReplAnalyzer.BuildReport(dcs, attr, since, !a.Has("noisy"), now, notes, Branding.Version);

            TimelineEvent target = null;
            if (a.Has("who"))
            {
                target = report.Timeline.FirstOrDefault();
                if (target == null) report.WhoError = "No change matches the filter, so there is nothing to look up.";
                else
                {
                    string host = target.DcServer;
                    if (!offline || a.Get("server") != null)
                        try { using (var l = new LdapSession(a.Get("server"), creds)) host = MetaReader.HostOfDsa(l, target.DsaDn) ?? host; } catch { }
                    report.Who = WhoChanged.Build(primary.ObjectDn, target.Attribute, target.Version, host, target.When,
                                                  TimeSpan.FromMinutes(a.Int("window", 2)));
                    try { report.WhoResults = EventLogWho.Run(report.Who, primary.ObjectDn, primary.SamAccountName, creds); }
                    catch (UnauthorizedAccessException)
                    {
                        report.WhoError = EventLogWho.AccessDeniedHelp(host, creds);
                    }
                    catch (Exception ex)
                    {
                        report.WhoError = "Could not query the Security log on " + host + ": " + ex.Message +
                                          (offline ? " (offline input: the DC may no longer be reachable)" : "");
                    }
                }
            }

            if (a.Get("html") != null)
            {
                File.WriteAllText(a.Get("html"), HtmlReport.Meta(report));
                if (!json) Ui.Good("HTML report written to " + Path.GetFullPath(a.Get("html")));
            }

            if (json)
            {
                Ui.WriteJson(new
                {
                    Object = primary.ObjectDn, primary.SamAccountName, Dcs = dcs.Select(d => d.Server).ToList(),
                    report.Insights, report.Timeline, report.Operations, report.Compare, report.Who, report.WhoResults, report.WhoError,
                });
                return 0;
            }

            Print(report, a, target);
            return 0;
        }

        private static void Print(MetaReport r, Args a, TimelineEvent target)
        {
            var p = r.Primary;
            int limit = a.Int("limit", 40);
            Ui.Title("Replication Time Machine: " + DsaName.FirstRdnValue(p.ObjectDn));
            Ui.KeyValue("Object", p.ObjectDn);
            if (p.SamAccountName != null) Ui.KeyValue("sAMAccountName", p.SamAccountName);
            Ui.KeyValue("Read from", string.Join(", ", r.AllDcs.Select(d => d.Server)));
            Ui.KeyValue("History", p.Attributes.Count + " attributes, " + p.Values.Count + " linked values");

            Ui.Section("Insights");
            foreach (var i in r.Insights) Ui.RiskLine(i.Risk, i.Text);

            if (r.Compare != null)
            {
                var bad = r.Compare.Where(c => c.Status != CompareStatus.Converged).ToList();
                Ui.Section("Cross-DC comparison (" + r.AllDcs.Count + " DCs)");
                if (bad.Count == 0) Ui.RiskLine(Risk.None, "Converged: every attribute and linked value is identical on all DCs.");
                var names = r.AllDcs.Select(d => d.Server.Split('.')[0]).ToList();
                if (bad.Count > 0)
                {
                    Console.WriteLine("  " + "".PadRight(7) + "Attribute / value".PadRight(36) + string.Join("", names.Select(n => Ui.Cut(n, 11).PadRight(12))));
                    foreach (var row in bad.Take(limit))
                    {
                        string label = row.ValueDn == null ? row.Attribute : row.Attribute + " " + DsaName.FirstRdnValue(row.ValueDn);
                        string cells = string.Join("", r.AllDcs.Select(d => { CompareCell c; row.PerDc.TryGetValue(d.Server, out c); return (c == null ? "-" : "v" + c.Version).PadRight(12); }));
                        Ui.RiskLine(row.Risk, Ui.Cut(label, 35).PadRight(36) + cells);
                        if (!Ui.Brief) Ui.Dim(new string(' ', 10) + row.Status + ": " + row.Detail);
                    }
                }
                Ui.Dim("  " + r.Compare.Count(c => c.Status == CompareStatus.Converged) + " attribute(s)/value(s) identical on all DCs.");
            }

            if (a.Has("ops"))
            {
                Ui.Section("Operations: one transaction = one row (newest first)");
                foreach (var o in r.Operations.Take(limit))
                    Ui.RiskLine(o.Risk, Text.Utc(o.When) + "  " + Ui.Cut(o.Dc, 28).PadRight(28) + " usn " + o.OriginatingUsn + "\n" +
                                       new string(' ', 10) + string.Join(", ", o.Items));
            }
            else
            {
                Ui.Section("Timeline (newest first" + (a.Has("noisy") ? "" : ", logon bookkeeping hidden: --noisy shows it") + ")");
                foreach (var t in r.Timeline.Take(limit))
                {
                    string what = t.ValueDn == null ? "changed" : (t.Kind == "value added" ? "+ " : "- ") + DsaName.FirstRdnValue(t.ValueDn);
                    Ui.RiskLine(t.Risk, Text.Utc(t.When).Replace(" UTC", "") + "  " + Ui.Cut(t.Attribute, 26).PadRight(26) + " " +
                                       Ui.Cut(what, 26).PadRight(26) + " v" + t.Version.ToString().PadRight(4) + " " + t.Dc);
                }
                if (r.Timeline.Count > limit) Ui.Dim("  ... " + (r.Timeline.Count - limit) + " more (use --limit, --attr, --since or --html).");
            }

            if (r.Who != null || r.WhoError != null)
            {
                Ui.Section("Who made the change");
                if (target != null)
                    Ui.KeyValue("Change", target.Attribute + (target.ValueDn == null ? "" : " " + (target.Kind == "value added" ? "+ " : "- ") +
                                DsaName.FirstRdnValue(target.ValueDn)) + " at " + Text.Utc(target.When) + " on " + target.Dc);
                if (r.WhoResults != null && r.WhoResults.Count > 0)
                    foreach (var w in r.WhoResults)
                        Ui.RiskLine(Risk.Info, Text.Utc(w.Time) + "  " + w.EventId + "  " + w.Who + "  " + w.Operation +
                                               (w.Attribute == null ? "" : " " + w.Attribute) + (w.Value == null ? "" : ": " + Ui.Cut(w.Value, 60)));
                else if (r.WhoResults != null) Ui.Warn("No matching events in the time window (auditing off, log rolled over, or try --window 10).");
                if (r.WhoError != null) Ui.Warn(r.WhoError);
                if (r.Who != null && (r.WhoResults == null || r.WhoResults.Count == 0))
                {
                    Ui.Section("Run it yourself (any domain-joined PC, no runas)");
                    Console.WriteLine("  " + r.Who.PowerShell);
                    foreach (var pre in r.Who.Prerequisites) Ui.Dim("  - " + pre);
                }
            }

            Ui.Explain("Every attribute carries a replication stamp: version, originating time, originating DC and originating USN. " +
                       "When two DCs change the same attribute, the higher version wins; equal versions: the later time wins, then the " +
                       "originating DC's invocation ID breaks the tie. Linked attributes like 'member' keep a stamp per value (LVR), " +
                       "so each add and remove is visible. The stamp says WHERE and WHEN; the originating DC's Security log says WHO.",
                       "repadmin /showobjmeta <dc> \"" + p.ObjectDn + "\"",
                       "Get-ADReplicationAttributeMetadata -Object \"" + p.ObjectDn + "\" -Server <dc> -ShowAllLinkedValues");
        }
    }
}
