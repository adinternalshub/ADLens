// ADLens - Replication.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Xml.Linq;

namespace ADLens.Core.Replication
{
    /// <summary>
    /// One attribute's replication stamp (msDS-ReplAttributeMetaData / DS_REPL_ATTR_META_DATA).
    /// "Originating" = the DC where the change was first written. LocalUsn = position in THIS DC's own USN sequence.
    /// </summary>
    public sealed class AttrMeta
    {
        public string Attribute { get; set; }
        public int Version { get; set; }
        public DateTime LastOriginatingChange { get; set; }
        public string OriginatingDsaDn { get; set; }
        public string OriginatingInvocationId { get; set; }
        public long OriginatingUsn { get; set; }
        public long LocalUsn { get; set; }
        public DsaName GetDsa() { return DsaName.Parse(OriginatingDsaDn); }
    }

    /// <summary>
    /// One value of a linked attribute, e.g. one group member (msDS-ReplValueMetaData / DS_REPL_VALUE_META_DATA).
    /// Linked Value Replication keeps a stamp per value, including removed values (until tombstone lifetime).
    /// </summary>
    public sealed class ValueMeta
    {
        public string Attribute { get; set; }
        public string ValueDn { get; set; }
        public DateTime Created { get; set; }
        public DateTime? Deleted { get; set; }
        public int Version { get; set; }
        public DateTime LastOriginatingChange { get; set; }
        public string OriginatingDsaDn { get; set; }
        public long OriginatingUsn { get; set; }
        public long LocalUsn { get; set; }
        public bool IsPresent() { return Deleted == null; }
        public DsaName GetDsa() { return DsaName.Parse(OriginatingDsaDn); }
    }

    /// <summary>Replication metadata of one object as seen by one DC.</summary>
    public sealed class ObjectMetadata
    {
        public ObjectMetadata() { Attributes = new List<AttrMeta>(); Values = new List<ValueMeta>(); CollectedUtc = DateTime.UtcNow; }
        public string Server { get; set; }
        public string ObjectDn { get; set; }
        public string SamAccountName { get; set; }
        public DateTime CollectedUtc { get; set; }
        public List<AttrMeta> Attributes { get; set; }
        public List<ValueMeta> Values { get; set; }
    }

    /// <summary>A saved file: the same object read from one or more DCs.</summary>
    public sealed class MetaSnapshot
    {
        public MetaSnapshot() { Tool = "ADInternals Lens"; Dcs = new List<ObjectMetadata>(); }
        public string Tool { get; set; }
        public List<ObjectMetadata> Dcs { get; set; }
    }

    /// <summary>Friendly form of an NTDS Settings DN: CN=NTDS Settings,CN=DC01,CN=Servers,CN=Site,CN=Sites,...</summary>
    public sealed class DsaName
    {
        public string Server { get; private set; }
        public string Site { get; private set; }
        public bool IsDeleted { get; private set; }

        public string Display
        {
            get { return IsDeleted ? Server + " (deleted DC)" : Site == null ? Server : Site + "\\" + Server; }
        }

        public static DsaName Parse(string dn)
        {
            if (string.IsNullOrWhiteSpace(dn)) return new DsaName { Server = "(unknown)" };
            var parts = SplitDn(dn);
            string server = null, site = null;
            for (int i = 0; i < parts.Count; i++)
            {
                if (Text.Same(parts[i], "CN=Servers"))
                {
                    if (i > 0) server = Rdn(parts[i - 1]);
                    if (i + 1 < parts.Count) site = Rdn(parts[i + 1]);
                    break;
                }
            }
            if (server == null) server = parts.Count > 1 ? Rdn(parts[1]) : Rdn(parts[0]);
            // A deleted DC's DN is mangled: "CN=NTDS Settings\0ADEL:<guid>,...".
            return new DsaName { Server = server, Site = site, IsDeleted = Text.Has(dn, "DEL:") };
        }

        public static string Rdn(string part)
        {
            int eq = part.IndexOf('=');
            string v = eq >= 0 ? part.Substring(eq + 1) : part;
            int cut = v.IndexOfAny(new[] { '\n', '\0', '\\' });
            return cut >= 0 ? v.Substring(0, cut) : v;
        }

        /// <summary>Splits a DN on commas that are not escaped with a backslash.</summary>
        public static List<string> SplitDn(string dn)
        {
            var list = new List<string>();
            var cur = new StringBuilder();
            for (int i = 0; i < dn.Length; i++)
            {
                if (dn[i] == '\\' && i + 1 < dn.Length) { cur.Append(dn[i]).Append(dn[++i]); continue; }
                if (dn[i] == ',') { list.Add(cur.ToString().Trim()); cur.Clear(); continue; }
                cur.Append(dn[i]);
            }
            if (cur.Length > 0) list.Add(cur.ToString().Trim());
            return list;
        }

        public static string FirstRdnValue(string dn)
        {
            var first = SplitDn(dn ?? "").FirstOrDefault() ?? "";
            int eq = first.IndexOf('=');
            return eq >= 0 ? first.Substring(eq + 1).Replace("\\,", ",") : first;
        }
    }

    /// <summary>
    /// Parses the XML returned by msDS-ReplAttributeMetaData and msDS-ReplValueMetaData. Each LDAP value is one
    /// XML fragment; a file may hold many fragments in a row, e.g. the output of
    ///   Get-ADObject &lt;dn&gt; -Properties msDS-ReplAttributeMetaData | Select -Expand msDS-ReplAttributeMetaData
    /// </summary>
    public static class ReplMetaParser
    {
        private static readonly DateTime NeverTime = new DateTime(1601, 1, 1, 0, 0, 0, DateTimeKind.Utc);

        public static List<AttrMeta> ParseAttributes(IEnumerable<string> fragments)
        {
            return Elements(fragments, "DS_REPL_ATTR_META_DATA").Select(e => new AttrMeta
            {
                Attribute = Val(e, "pszAttributeName"),
                Version = (int)Long(e, "dwVersion"),
                LastOriginatingChange = Time(e, "ftimeLastOriginatingChange") ?? NeverTime,
                OriginatingDsaDn = Val(e, "pszLastOriginatingDsaDN"),
                OriginatingInvocationId = Val(e, "uuidLastOriginatingDsaInvocationID"),
                OriginatingUsn = Long(e, "usnOriginatingChange"),
                LocalUsn = Long(e, "usnLocalChange"),
            }).ToList();
        }

        public static List<ValueMeta> ParseValues(IEnumerable<string> fragments)
        {
            return Elements(fragments, "DS_REPL_VALUE_META_DATA").Select(e =>
            {
                DateTime? deleted = Time(e, "ftimeDeleted");
                return new ValueMeta
                {
                    Attribute = Val(e, "pszAttributeName"),
                    ValueDn = Val(e, "pszObjectDn"),
                    Created = Time(e, "ftimeCreated") ?? NeverTime,
                    Deleted = deleted == null || deleted.Value <= NeverTime ? (DateTime?)null : deleted,
                    Version = (int)Long(e, "dwVersion"),
                    LastOriginatingChange = Time(e, "ftimeLastOriginatingChange") ?? NeverTime,
                    OriginatingDsaDn = Val(e, "pszLastOriginatingDsaDN"),
                    OriginatingUsn = Long(e, "usnOriginatingChange"),
                    LocalUsn = Long(e, "usnLocalChange"),
                };
            }).ToList();
        }

        private static List<XElement> Elements(IEnumerable<string> fragments, string name)
        {
            string text = string.Concat(fragments).Replace("\0", "").Replace("<?xml version=\"1.0\"?>", "");
            if (string.IsNullOrWhiteSpace(text)) return new List<XElement>();
            var doc = XDocument.Parse("<root>" + text + "</root>");   // many sibling fragments -> one document
            return doc.Root.Descendants(name).ToList();
        }

        private static string Val(XElement e, string child)
        {
            var c = e.Element(child);
            return c == null ? "" : c.Value.Trim();
        }

        private static long Long(XElement e, string child)
        {
            long v;
            return long.TryParse(Val(e, child), NumberStyles.Integer, CultureInfo.InvariantCulture, out v) ? v : 0;
        }

        private static DateTime? Time(XElement e, string child)
        {
            DateTime t;
            return DateTime.TryParse(Val(e, child), CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out t) ? t : (DateTime?)null;
        }
    }
}
