// ADLens - WhoChanged.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security;
using System.Xml.Linq;

namespace ADLens.Core.Replication
{
    public sealed class AuditEvent
    {
        public AuditEvent(int id, string meaning) { Id = id; Meaning = meaning; }
        public int Id { get; private set; }
        public string Meaning { get; private set; }
    }

    public sealed class WhoQuery
    {
        public string Dc { get; set; }
        public DateTime From { get; set; }
        public DateTime To { get; set; }
        public List<AuditEvent> Events { get; set; }
        public string QueryXml { get; set; }
        public string PowerShell { get; set; }
        public List<string> Prerequisites { get; set; }
    }

    public sealed class WhoRecord
    {
        public DateTime Time { get; set; }
        public int EventId { get; set; }
        public string Who { get; set; }
        public string Attribute { get; set; }
        public string Operation { get; set; }
        public string Value { get; set; }
        public string Target { get; set; }
    }

    /// <summary>
    /// Replication metadata says WHERE and WHEN a change originated. The Security log of that DC says WHO.
    /// This class picks the right event IDs, builds a narrow-time-window query and parses the results.
    /// </summary>
    public static class WhoChanged
    {
        private static readonly HashSet<string> PasswordAttrs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { "unicodePwd", "ntPwdHistory", "dBCSPwd", "lmPwdHistory", "supplementalCredentials", "pwdLastSet" };

        private static readonly HashSet<string> AccountAttrs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "userAccountControl", "sAMAccountName", "userPrincipalName", "displayName", "scriptPath", "homeDirectory",
            "primaryGroupID", "accountExpires", "servicePrincipalName", "msDS-AllowedToDelegateTo", "sIDHistory", "dNSHostName",
        };

        public static List<AuditEvent> EventsFor(string attribute, int version)
        {
            var list = new List<AuditEvent>();
            if (version == 1 && Text.Same(attribute, "objectClass"))
            {
                list.Add(new AuditEvent(5137, "Directory object created"));
                list.Add(new AuditEvent(4720, "User account created"));
                list.Add(new AuditEvent(4741, "Computer account created"));
                list.Add(new AuditEvent(4727, "Security group created (global)"));
                list.Add(new AuditEvent(4731, "Security group created (domain local)"));
                list.Add(new AuditEvent(4754, "Security group created (universal)"));
                return list;
            }
            if (PasswordAttrs.Contains(attribute))
            {
                list.Add(new AuditEvent(4723, "User changed own password"));
                list.Add(new AuditEvent(4724, "Password reset by someone else"));
                if (!Text.Same(attribute, "pwdLastSet")) return list;
            }
            if (Text.Same(attribute, "member"))
            {
                list.Add(new AuditEvent(4728, "Member added to global group"));
                list.Add(new AuditEvent(4729, "Member removed from global group"));
                list.Add(new AuditEvent(4732, "Member added to domain-local group"));
                list.Add(new AuditEvent(4733, "Member removed from domain-local group"));
                list.Add(new AuditEvent(4756, "Member added to universal group"));
                list.Add(new AuditEvent(4757, "Member removed from universal group"));
            }
            if (AccountAttrs.Contains(attribute))
            {
                list.Add(new AuditEvent(4738, "User account changed"));
                list.Add(new AuditEvent(4742, "Computer account changed"));
            }
            list.Add(new AuditEvent(5136, "Directory object modified (needs 'Audit Directory Service Changes' and a SACL)"));
            return list;
        }

        public static WhoQuery Build(string objectDn, string attribute, int version, string originatingDc, DateTime whenUtc, TimeSpan? window = null)
        {
            TimeSpan w = window ?? TimeSpan.FromMinutes(2);
            DateTime from = whenUtc - w, to = whenUtc + w;
            var events = EventsFor(attribute, version);

            string time = "TimeCreated[@SystemTime&gt;='" + Iso(from) + "' and @SystemTime&lt;='" + Iso(to) + "']";
            var selects = new List<string>();
            if (events.Any(e => e.Id == 5136 || e.Id == 5137))
            {
                string ids = string.Join(" or ", events.Where(e => e.Id == 5136 || e.Id == 5137).Select(e => "EventID=" + e.Id));
                selects.Add("<Select Path=\"Security\">*[System[(" + ids + ") and " + time + "]] and *[EventData[Data[@Name='ObjectDN']=" +
                            SecurityElement.Escape(XPathLiteral(objectDn)) + "]]</Select>");
            }
            var others = events.Where(e => e.Id != 5136 && e.Id != 5137).Select(e => "EventID=" + e.Id).ToList();
            if (others.Count > 0)
                selects.Add("<Select Path=\"Security\">*[System[(" + string.Join(" or ", others) + ") and " + time + "]]</Select>");

            string xml = "<QueryList><Query Id=\"0\" Path=\"Security\">" + string.Concat(selects) + "</Query></QueryList>";
            var pre = new List<string>
            {
                "Ask " + originatingDc + ": only the DC where the change ORIGINATED logs it.",
                "Reading another computer's Security log needs membership of 'Event Log Readers' on that DC (or admin). No elevation or runas is needed on your PC.",
                "Security logs roll over: old changes may already be gone. Forward logs to a SIEM to keep them.",
            };
            if (events.Any(e => e.Id == 5136))
                pre.Add("Event 5136 exists only if 'Audit Directory Service Changes' is enabled AND the object's SACL audits the write.");

            return new WhoQuery
            {
                Dc = originatingDc, From = from, To = to, Events = events, QueryXml = xml, Prerequisites = pre,
                PowerShell = "Get-WinEvent -ComputerName " + originatingDc + " -FilterXml '" + xml.Replace("'", "''") + "' | Format-List TimeCreated,Id,Message",
            };
        }

        /// <summary>Parses one event's XML (EventRecord.ToXml()) into a short who/what record.</summary>
        public static WhoRecord Parse(string eventXml)
        {
            var doc = XDocument.Parse(eventXml);
            Func<string, string> sys = name =>
            {
                var e = doc.Descendants().FirstOrDefault(x => x.Name.LocalName == name);
                return e == null ? null : e.Value;
            };
            Func<string, string> data = name =>
            {
                var e = doc.Descendants().FirstOrDefault(x => x.Name.LocalName == "Data" && (string)x.Attribute("Name") == name);
                return e == null ? null : e.Value;
            };

            int id; int.TryParse(sys("EventID"), out id);
            var tc = doc.Descendants().FirstOrDefault(x => x.Name.LocalName == "TimeCreated");
            DateTime t = DateTime.MinValue;
            if (tc != null && tc.Attribute("SystemTime") != null)
                DateTime.TryParse(tc.Attribute("SystemTime").Value, CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out t);

            string who = ((data("SubjectDomainName") ?? "") + "\\" + (data("SubjectUserName") ?? "")).Trim('\\');
            string opRaw = data("OperationType");
            string op = opRaw == "%%14674" ? "Value added" : opRaw == "%%14675" ? "Value deleted" : opRaw;
            var r = new WhoRecord { Time = t, EventId = id, Who = who };

            switch (id)
            {
                case 5136: r.Attribute = data("AttributeLDAPDisplayName"); r.Operation = op; r.Value = data("AttributeValue"); r.Target = data("ObjectDN"); break;
                case 5137: r.Operation = "Object created"; r.Target = data("ObjectDN"); break;
                case 4728: case 4732: case 4756: r.Attribute = "member"; r.Operation = "Member added"; r.Value = data("MemberName"); r.Target = data("TargetUserName"); break;
                case 4729: case 4733: case 4757: r.Attribute = "member"; r.Operation = "Member removed"; r.Value = data("MemberName"); r.Target = data("TargetUserName"); break;
                case 4723: r.Operation = "Password changed by the user"; r.Target = data("TargetUserName"); break;
                case 4724: r.Operation = "Password reset"; r.Target = data("TargetUserName"); break;
                default: r.Operation = "Account changed"; r.Target = data("TargetUserName"); break;
            }
            return r;
        }

        /// <summary>True when an event belongs to our object: 5136/5137 by DN, the others by account name.</summary>
        public static bool Matches(WhoRecord r, string objectDn, string samAccountName)
        {
            if (r.EventId == 5136 || r.EventId == 5137) return Text.Same(r.Target, objectDn);
            if (r.Target == null || samAccountName == null) return false;
            return Text.Same(r.Target.TrimEnd('$'), samAccountName.TrimEnd('$'));
        }

        private static string Iso(DateTime t)
        {
            return t.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);
        }

        /// <summary>XPath 1.0 has no escaping: use the quote character the value does not contain.</summary>
        private static string XPathLiteral(string s)
        {
            if (s.IndexOf('\'') < 0) return "'" + s + "'";
            if (s.IndexOf('"') < 0) return "\"" + s + "\"";
            return "'" + s.Replace("'", "") + "'";
        }
    }
}
