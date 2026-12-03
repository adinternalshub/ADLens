// ADLens - Common.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
// Written in C# 5 on purpose: it compiles with the csc.exe that ships inside Windows (.NET Framework 4.x),
// so no SDK, Visual Studio or NuGet is needed.
using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Reflection;
using System.Text;

namespace ADLens.Core
{
    /// <summary>How much attention a setting deserves. Used for colours, findings and reports.</summary>
    public enum Risk { None = 0, Info = 1, Low = 2, Medium = 3, High = 4 }

    public static class Text
    {
        public static string F(string format, params object[] args)
        {
            return string.Format(CultureInfo.InvariantCulture, format, args);
        }

        public static string Utc(DateTime t)
        {
            return t.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + " UTC";
        }

        public static string Ago(TimeSpan d)
        {
            if (d < TimeSpan.Zero) return "in the future (clock skew?)";
            if (d.TotalDays >= 2) return ((int)d.TotalDays) + " days ago";
            if (d.TotalHours >= 2) return ((int)d.TotalHours) + " hours ago";
            if (d.TotalMinutes >= 1) return ((int)d.TotalMinutes) + " minutes ago";
            return "just now";
        }

        public static bool Has(string s, string part)
        {
            return s != null && s.IndexOf(part, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        public static bool Same(string a, string b)
        {
            return string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
        }
    }

    /// <summary>Reads numbers the way admins paste them: decimal, hex or a signed 32-bit value.</summary>
    public static class ValueParser
    {
        public static bool TryParseFlags(string text, out ulong value)
        {
            value = 0;
            if (string.IsNullOrWhiteSpace(text)) return false;
            string s = text.Trim().Replace("_", "");
            if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                return ulong.TryParse(s.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value);
            if (s.EndsWith("h", StringComparison.OrdinalIgnoreCase))
                return ulong.TryParse(s.Substring(0, s.Length - 1), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value);
            long signed;
            if (!long.TryParse(s, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out signed)) return false;
            if (signed >= 0) { value = (ulong)signed; return true; }
            if (signed >= int.MinValue) { value = unchecked((uint)(int)signed); return true; }
            return false;
        }

        /// <summary>The bitwise-AND matching-rule filter that finds every object with this bit set.</summary>
        public static string BitAndFilter(string attribute, ulong bit)
        {
            return "(" + attribute + ":1.2.840.113556.1.4.803:=" + bit.ToString(CultureInfo.InvariantCulture) + ")";
        }
    }

    /// <summary>
    /// Small JSON writer for --json output (readable ISO dates, enum names, no nulls).
    /// The built-in JavaScriptSerializer is used only for snapshot files, because it round-trips exactly.
    /// </summary>
    public static class JsonOut
    {
        public static string Write(object value)
        {
            var sb = new StringBuilder();
            WriteValue(sb, value, 0);
            return sb.ToString();
        }

        private static void WriteValue(StringBuilder sb, object v, int indent)
        {
            if (v == null) { sb.Append("null"); return; }
            if (v is string) { Str(sb, (string)v); return; }
            if (v is bool) { sb.Append((bool)v ? "true" : "false"); return; }
            if (v is Enum) { Str(sb, v.ToString()); return; }
            if (v is DateTime) { Str(sb, ((DateTime)v).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture)); return; }
            if (v is int || v is long || v is uint || v is ulong || v is short || v is double || v is decimal || v is float)
            {
                sb.Append(Convert.ToString(v, CultureInfo.InvariantCulture)); return;
            }
            var dict = v as IDictionary;
            if (dict != null)
            {
                var pairs = new List<KeyValuePair<string, object>>();
                foreach (DictionaryEntry e in dict) pairs.Add(new KeyValuePair<string, object>(Convert.ToString(e.Key, CultureInfo.InvariantCulture), e.Value));
                Obj(sb, pairs, indent);
                return;
            }
            var list = v as IEnumerable;
            if (list != null)
            {
                var items = list.Cast<object>().ToList();
                if (items.Count == 0) { sb.Append("[]"); return; }
                sb.Append("[\n");
                for (int i = 0; i < items.Count; i++)
                {
                    sb.Append(' ', (indent + 1) * 2);
                    WriteValue(sb, items[i], indent + 1);
                    sb.Append(i < items.Count - 1 ? ",\n" : "\n");
                }
                sb.Append(' ', indent * 2).Append(']');
                return;
            }
            var props = new List<KeyValuePair<string, object>>();
            foreach (var p in v.GetType().GetProperties(BindingFlags.Public | BindingFlags.Instance))
            {
                if (p.GetIndexParameters().Length > 0 || typeof(Delegate).IsAssignableFrom(p.PropertyType)) continue;
                var pv = p.GetValue(v, null);
                if (pv != null) props.Add(new KeyValuePair<string, object>(Camel(p.Name), pv));
            }
            Obj(sb, props, indent);
        }

        private static void Obj(StringBuilder sb, List<KeyValuePair<string, object>> props, int indent)
        {
            if (props.Count == 0) { sb.Append("{}"); return; }
            sb.Append("{\n");
            for (int i = 0; i < props.Count; i++)
            {
                sb.Append(' ', (indent + 1) * 2);
                Str(sb, props[i].Key);
                sb.Append(": ");
                WriteValue(sb, props[i].Value, indent + 1);
                sb.Append(i < props.Count - 1 ? ",\n" : "\n");
            }
            sb.Append(' ', indent * 2).Append('}');
        }

        private static string Camel(string s)
        {
            return s.Length == 0 ? s : char.ToLowerInvariant(s[0]) + s.Substring(1);
        }

        private static void Str(StringBuilder sb, string s)
        {
            sb.Append('"');
            foreach (char c in s)
            {
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 0x20) sb.Append("\\u").Append(((int)c).ToString("x4")); else sb.Append(c);
                        break;
                }
            }
            sb.Append('"');
        }
    }
}
