// ADLens - ReplAnalyzer.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
using System;
using System.Collections.Generic;
using System.Linq;

namespace ADLens.Core.Replication
{
    public sealed class TimelineEvent
    {
        public DateTime When { get; set; }
        public string Kind { get; set; }            // "change" | "value added" | "value removed"
        public string Attribute { get; set; }
        public string ValueDn { get; set; }
        public int Version { get; set; }
        public string Dc { get; set; }              // display: Site\Server
        public string DcServer { get; set; }        // server name only (for event log queries)
        public string DsaDn { get; set; }           // NTDS Settings DN of the originating DC
        public long OriginatingUsn { get; set; }
        public long LocalUsn { get; set; }
        public Risk Risk { get; set; }
        public string Why { get; set; }
    }

    /// <summary>Changes written by ONE transaction on ONE DC (same originating DC and originating USN).</summary>
    public sealed class ChangeOperation
    {
        public DateTime When { get; set; }
        public string Dc { get; set; }
        public long OriginatingUsn { get; set; }
        public List<string> Items { get; set; }
        public Risk Risk { get; set; }
    }

    public sealed class Insight
    {
        public Insight(Risk risk, string text) { Risk = risk; Text = text; }
        public Risk Risk { get; private set; }
        public string Text { get; private set; }
    }

    public enum CompareStatus { Converged, Behind, Missing, Conflict }

    public sealed class CompareCell
    {
        public int Version { get; set; }
        public DateTime When { get; set; }
        public string Dsa { get; set; }
    }

    public sealed class CompareRow
    {
        public string Attribute { get; set; }
        public string ValueDn { get; set; }
        public CompareStatus Status { get; set; }
        public Risk Risk { get; set; }
        public string Detail { get; set; }
        public Dictionary<string, CompareCell> PerDc { get; set; }   // null cell = not present on that DC
    }

    /// <summary>The analysis behind the Replication Time Machine.</summary>
    public static class ReplAnalyzer
    {
        private sealed class Sens { public Risk R; public string Why; public Sens(Risk r, string w) { R = r; Why = w; } }

        private static readonly Dictionary<string, Sens> Sensitive = new Dictionary<string, Sens>(StringComparer.OrdinalIgnoreCase)
        {
            { "unicodePwd", new Sens(Risk.Info, "Password was set (change = event 4723, reset = 4724).") },
            { "ntPwdHistory", new Sens(Risk.Info, "Password history updated (password set).") },
            { "supplementalCredentials", new Sens(Risk.Info, "Kerberos keys updated (password set).") },
            { "pwdLastSet", new Sens(Risk.Info, "Password age changed (new password, or 0 / -1 written).") },
            { "member", new Sens(Risk.Medium, "Group membership changed.") },
            { "nTSecurityDescriptor", new Sens(Risk.Medium, "Permissions (ACL) or owner changed.") },
            { "servicePrincipalName", new Sens(Risk.Medium, "SPN changed (Kerberoasting exposure).") },
            { "userAccountControl", new Sens(Risk.Medium, "Account flags changed (decode with 'adlens decode uac').") },
            { "primaryGroupID", new Sens(Risk.Medium, "Primary group changed (membership not visible in 'member').") },
            { "scriptPath", new Sens(Risk.Medium, "Logon script changed.") },
            { "gPLink", new Sens(Risk.Medium, "Linked GPOs changed.") },
            { "gPCFileSysPath", new Sens(Risk.Medium, "GPO file path changed.") },
            { "sAMAccountName", new Sens(Risk.Medium, "Logon name changed.") },
            { "msDS-GroupMSAMembership", new Sens(Risk.Medium, "Who may read the gMSA password changed.") },
            { "msDS-AllowedToDelegateTo", new Sens(Risk.High, "Constrained delegation targets changed.") },
            { "msDS-AllowedToActOnBehalfOfOtherIdentity", new Sens(Risk.High, "Resource-based constrained delegation changed (common attack path).") },
            { "msDS-KeyCredentialLink", new Sens(Risk.High, "Key credentials changed (Windows Hello, or a 'shadow credentials' attack).") },
            { "sIDHistory", new Sens(Risk.High, "SID history changed.") },
            { "altSecurityIdentities", new Sens(Risk.High, "Certificate / Kerberos name mapping changed.") },
            { "adminCount", new Sens(Risk.Info, "AdminSDHolder protection marker changed.") },
            { "msDS-SupportedEncryptionTypes", new Sens(Risk.Low, "Kerberos encryption types changed.") },
            { "userPrincipalName", new Sens(Risk.Low, "UPN changed.") },
            { "dNSHostName", new Sens(Risk.Low, "DNS host name changed.") },
            { "accountExpires", new Sens(Risk.Low, "Account expiry changed.") },
            { "lockoutTime", new Sens(Risk.Info, "Account was locked out or unlocked.") },
            { "isDeleted", new Sens(Risk.Medium, "Object was deleted or restored.") },
        };

        private static readonly string[] PrivilegedGroups =
        {
            "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Account Operators", "Backup Operators",
            "Server Operators", "Print Operators", "DnsAdmins", "Group Policy Creator Owners", "Key Admins",
            "Enterprise Key Admins", "Cert Publishers",
        };

        // Attributes that change by design all the time (logon bookkeeping).
        private static readonly HashSet<string> Noisy = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { "lastLogonTimestamp", "badPwdCount", "badPasswordTime", "logonCount", "lastLogon", "dSCorePropagationData" };

        public static bool IsNoisy(string attribute) { return Noisy.Contains(attribute); }

        /// <summary>objectClass is written exactly once, when the object is created: its stamp is the birth time.</summary>
        public static DateTime? CreationTime(ObjectMetadata m)
        {
            var oc = m.Attributes.FirstOrDefault(a => Text.Same(a.Attribute, "objectClass"));
            return oc == null ? (DateTime?)null : oc.LastOriginatingChange;
        }

        public static bool IsPrivilegedGroup(string objectDn)
        {
            string cn = DsaName.FirstRdnValue(objectDn);
            return PrivilegedGroups.Any(g => Text.Same(g, cn));
        }

        public static Risk Classify(string attribute, string objectDn, out string why)
        {
            why = null;
            if (Text.Same(attribute, "member") && IsPrivilegedGroup(objectDn)) { why = "Membership of a privileged group changed."; return Risk.High; }
            if (attribute.StartsWith("msLAPS-", StringComparison.OrdinalIgnoreCase) || Text.Same(attribute, "ms-Mcs-AdmPwd"))
            { why = "LAPS password stored or rotated."; return Risk.Info; }
            Sens s;
            if (Sensitive.TryGetValue(attribute, out s)) { why = s.Why; return s.R; }
            return Risk.None;
        }

        /// <summary>All changes of one DC's view, newest first. Linked values become "value added/removed" events.</summary>
        public static List<TimelineEvent> Timeline(ObjectMetadata m, string attributeFilter = null, DateTime? since = null, bool hideNoisy = false)
        {
            var list = new List<TimelineEvent>();
            DateTime? created = CreationTime(m);
            foreach (var a in m.Attributes)
            {
                string why; var risk = Classify(a.Attribute, m.ObjectDn, out why); var dsa = a.GetDsa();
                if (a.Version == 1 && created != null && a.LastOriginatingChange == created.Value) { risk = Risk.None; why = "Set when the object was created."; }
                list.Add(new TimelineEvent { When = a.LastOriginatingChange, Kind = "change", Attribute = a.Attribute, Version = a.Version,
                    Dc = dsa.Display, DcServer = dsa.Server, DsaDn = a.OriginatingDsaDn, OriginatingUsn = a.OriginatingUsn, LocalUsn = a.LocalUsn, Risk = risk, Why = why });
            }
            foreach (var v in m.Values)
            {
                string why; var risk = Classify(v.Attribute, m.ObjectDn, out why); var dsa = v.GetDsa();
                if (v.Version == 1 && created != null && v.LastOriginatingChange == created.Value) { risk = Risk.None; why = "Added when the object was created."; }
                list.Add(new TimelineEvent { When = v.LastOriginatingChange, Kind = v.IsPresent() ? "value added" : "value removed",
                    Attribute = v.Attribute, ValueDn = v.ValueDn, Version = v.Version, Dc = dsa.Display, DcServer = dsa.Server, DsaDn = v.OriginatingDsaDn,
                    OriginatingUsn = v.OriginatingUsn, LocalUsn = v.LocalUsn, Risk = risk, Why = why });
            }
            return list
                .Where(e => attributeFilter == null || Text.Same(e.Attribute, attributeFilter))
                .Where(e => since == null || e.When >= since.Value)
                .Where(e => !hideNoisy || !IsNoisy(e.Attribute))
                .OrderByDescending(e => e.When).ThenByDescending(e => e.OriginatingUsn).ToList();
        }

        /// <summary>
        /// Groups the changes one transaction wrote (same originating DC + same originating USN):
        /// one LDAP modify that touches five attributes shows as one operation with five items.
        /// </summary>
        public static List<ChangeOperation> Operations(ObjectMetadata m, DateTime? since = null, bool hideNoisy = false)
        {
            return Timeline(m, null, since, hideNoisy)
                .GroupBy(e => e.Dc.ToUpperInvariant() + "|" + e.OriginatingUsn)
                .Select(g => new ChangeOperation
                {
                    When = g.Max(e => e.When), Dc = g.First().Dc, OriginatingUsn = g.First().OriginatingUsn,
                    Items = g.Select(e => e.ValueDn == null ? e.Attribute + " (v" + e.Version + ")"
                                                            : e.Attribute + (e.Kind == "value added" ? " + " : " - ") + DsaName.FirstRdnValue(e.ValueDn))
                             .OrderBy(t => t).ToList(),
                    Risk = g.Max(e => e.Risk),
                })
                .OrderByDescending(o => o.When).ToList();
        }

        public static List<Insight> Insights(ObjectMetadata m, DateTime nowUtc)
        {
            var list = new List<Insight>();
            var created = m.Attributes.FirstOrDefault(a => Text.Same(a.Attribute, "objectClass"));
            if (created != null)
                list.Add(new Insight(Risk.None, "Created about " + Text.Utc(created.LastOriginatingChange) + " on " + created.GetDsa().Display +
                                                " (objectClass is written once, at creation)."));

            var all = m.Attributes.Where(a => !IsNoisy(a.Attribute)).Select(a => a.LastOriginatingChange)
                       .Concat(m.Values.Select(v => v.LastOriginatingChange)).ToList();
            if (all.Count > 0)
            {
                var last = all.Max();
                list.Add(new Insight(Risk.None, "Last meaningful change: " + Text.Utc(last) + " (" + Text.Ago(nowUtc - last) + ")."));
                if (nowUtc - last < TimeSpan.FromHours(1))
                    list.Add(new Insight(Risk.Info, "Changed within the last hour: some DCs may not have it yet. Use --all-dcs to compare."));
            }

            foreach (var hot in m.Attributes.Where(a => a.Version >= 10 && !IsNoisy(a.Attribute)).OrderByDescending(a => a.Version).Take(3))
                list.Add(new Insight(Risk.Info, "'" + hot.Attribute + "' has version " + hot.Version + ": changed " + (hot.Version - 1) + " times since first set."));

            var gone = m.Attributes.Select(a => a.GetDsa()).Concat(m.Values.Select(v => v.GetDsa()))
                        .Where(d => d.IsDeleted).Select(d => d.Server).Distinct().ToList();
            if (gone.Count > 0)
                list.Add(new Insight(Risk.Info, "Some changes came from DCs that no longer exist (" + string.Join(", ", gone) + "). Their Security logs are gone too."));

            // Tampering signs: a change stamped in the future (DC clock moved), or a risky change that came from a DC that no longer
            // exists (a decommissioned DC, or a rogue DC that pushed changes and removed itself - DCShadow).
            var future = m.Attributes.Where(a => a.LastOriginatingChange > nowUtc.AddMinutes(10)).Select(a => a.Attribute)
                          .Concat(m.Values.Where(v => v.LastOriginatingChange > nowUtc.AddMinutes(10)).Select(v => v.Attribute + " value")).Distinct().ToList();
            if (future.Count > 0)
                list.Add(new Insight(Risk.High, "Stamped in the future: " + string.Join(", ", future.Take(5)) + ". The originating DC's clock was wrong or was moved - the times of these changes cannot be trusted."));
            DateTime? born = CreationTime(m);
            var ghost = Timeline(m).Where(e => e.Risk >= Risk.Medium && e.DsaDn != null && DsaName.Parse(e.DsaDn).IsDeleted &&
                                               (born == null || Math.Abs((e.When - born.Value).TotalSeconds) > 5)).ToList();
            if (ghost.Count > 0)
                list.Add(new Insight(Risk.High, "Risky change(s) came from a DC that no longer exists (" + string.Join(", ", ghost.Select(g => g.Dc).Distinct()) +
                                               "): " + string.Join("; ", ghost.Take(3).Select(g => g.Attribute + " at " + Text.Utc(g.When))) +
                                               ". If that DC was not decommissioned after this time, treat it as a rogue-DC (DCShadow) sign."));

            int removed = m.Values.Count(v => !v.IsPresent());
            if (removed > 0)
                list.Add(new Insight(Risk.None, removed + " removed link value(s) are still visible: Linked Value Replication keeps them until tombstone lifetime ends."));

            int legacyHint = m.Attributes.Count(a => Text.Same(a.Attribute, "member"));
            if (legacyHint > 0)
                list.Add(new Insight(Risk.Info, "'member' also has a whole-attribute stamp. This usually means some members are 'legacy' values (added before Linked Value Replication) with no per-value history."));

            foreach (var e in Timeline(m).Where(e => e.Risk >= Risk.Medium).Take(8))
                list.Add(new Insight(e.Risk, Text.Utc(e.When) + "  " + e.Attribute +
                    (e.ValueDn == null ? "" : (e.Kind == "value added" ? " + " : " - ") + DsaName.FirstRdnValue(e.ValueDn)) +
                    " on " + e.Dc + ": " + e.Why));
            return list;
        }

        /// <summary>One call that builds everything the CLI and the GUI show for a set of DC views of one object.</summary>
        public static ADLens.Core.MetaReport BuildReport(List<ObjectMetadata> dcs, string attributeFilter, DateTime? since, bool hideNoisy,
                                                         DateTime nowUtc, IEnumerable<Insight> notes, string toolVersion)
        {
            var primary = dcs[0];
            return new ADLens.Core.MetaReport
            {
                Primary = primary, AllDcs = dcs, GeneratedUtc = nowUtc, ToolVersion = toolVersion,
                Timeline = Timeline(primary, attributeFilter, since, hideNoisy),
                Operations = Operations(primary, since, hideNoisy),
                Insights = (notes ?? Enumerable.Empty<Insight>()).Concat(Insights(primary, nowUtc)).ToList(),
                Compare = dcs.Count > 1 ? Compare(dcs, nowUtc) : null,
            };
        }

        /// <summary>
        /// Compares one object on several DCs. Per attribute (and per linked value) the highest version wins; a DC
        /// with a lower version has not received the change yet. Same version with a different originating stamp
        /// should never happen once replication converges and points to a problem (e.g. USN rollback).
        /// </summary>
        public static List<CompareRow> Compare(IList<ObjectMetadata> dcs, DateTime nowUtc)
        {
            var rows = new List<CompareRow>();

            foreach (var attr in dcs.SelectMany(d => d.Attributes.Select(a => a.Attribute)).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                var cells = new Dictionary<string, CompareCell>();
                foreach (var d in dcs)
                {
                    var a = d.Attributes.FirstOrDefault(x => Text.Same(x.Attribute, attr));
                    cells[d.Server] = a == null ? null : new CompareCell { Version = a.Version, When = a.LastOriginatingChange, Dsa = a.OriginatingDsaDn };
                }
                rows.Add(Row(attr, null, cells, nowUtc));
            }

            var keys = dcs.SelectMany(d => d.Values.Select(v => v.Attribute + "\n" + v.ValueDn)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            foreach (var key in keys)
            {
                var parts = key.Split('\n');
                var cells = new Dictionary<string, CompareCell>();
                foreach (var d in dcs)
                {
                    var v = d.Values.FirstOrDefault(x => Text.Same(x.Attribute, parts[0]) && Text.Same(x.ValueDn, parts[1]));
                    cells[d.Server] = v == null ? null : new CompareCell { Version = v.Version, When = v.LastOriginatingChange, Dsa = v.OriginatingDsaDn };
                }
                rows.Add(Row(parts[0], parts[1], cells, nowUtc));
            }

            return rows.OrderBy(r => r.Status == CompareStatus.Converged).ThenByDescending(r => r.Risk).ThenBy(r => r.Attribute).ToList();
        }

        private static CompareRow Row(string attr, string valueDn, Dictionary<string, CompareCell> cells, DateTime nowUtc)
        {
            var present = cells.Values.Where(c => c != null).ToList();
            int max = present.Max(c => c.Version);
            DateTime newest = present.Where(c => c.Version == max).Max(c => c.When);
            bool fresh = nowUtc - newest < TimeSpan.FromHours(1);
            var row = new CompareRow { Attribute = attr, ValueDn = valueDn, PerDc = cells };

            int stamps = present.Where(c => c.Version == max).Select(c => c.When.Ticks + "|" + (c.Dsa ?? "").ToUpperInvariant()).Distinct().Count();
            if (stamps > 1)
            {
                row.Status = CompareStatus.Conflict; row.Risk = Risk.High;
                row.Detail = "Same version " + max + " but different originating stamps. Check for USN rollback or lingering objects.";
            }
            else if (present.Count < cells.Count)
            {
                row.Status = CompareStatus.Missing; row.Risk = fresh ? Risk.Info : Risk.Medium;
                row.Detail = "Not present on: " + string.Join(", ", cells.Where(c => c.Value == null).Select(c => c.Key)) + ".";
            }
            else if (present.Any(c => c.Version < max))
            {
                row.Status = CompareStatus.Behind; row.Risk = fresh ? Risk.Info : Risk.Medium;
                row.Detail = "Older version on: " + string.Join(", ", cells.Where(c => c.Value.Version < max).Select(c => c.Key)) +
                             ". Newest change " + Text.Ago(nowUtc - newest) + ".";
            }
            else { row.Status = CompareStatus.Converged; row.Risk = Risk.None; row.Detail = "Same on all DCs."; }
            return row;
        }
    }
}
