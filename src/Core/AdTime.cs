// ADLens - AdTime.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
using System;
using System.Collections.Generic;
using System.Globalization;

namespace ADLens.Core
{
    public sealed class TimeDecodeResult
    {
        public string Input { get; set; }
        public string Kind { get; set; }
        public long? Raw { get; set; }
        public string Utc { get; set; }
        public string Age { get; set; }
        public string Duration { get; set; }
        public string Meaning { get; set; }
        public string AttributeNote { get; set; }
    }

    /// <summary>
    /// Decodes the time formats Active Directory uses: FILETIME (100-ns ticks since 1601-01-01 UTC),
    /// negative intervals (maxPwdAge) and Generalized Time (whenChanged). Also converts a date to FILETIME.
    /// </summary>
    public static class AdTime
    {
        public const long Never = long.MaxValue;
        public const long NoneInterval = long.MinValue;

        private static readonly Dictionary<string, string> Notes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { "pwdLastSet", "0 means 'user must change password at next logon'. Writing -1 sets it to the current time " +
                            "(this is how setting 0 then -1 'extends' a password's age without a new password)." },
            { "accountExpires", "0 and 9223372036854775807 both mean the account never expires." },
            { "lastLogonTimestamp", "Replicated, but updated only when the stored value is older than msDS-LogonTimeSyncInterval " +
                                    "(default 14 days) minus a random 0-5 days. It can be up to ~14 days behind the real last logon." },
            { "lastLogon", "NOT replicated: every DC has its own value. Query all DCs and take the highest." },
            { "badPasswordTime", "NOT replicated: every DC has its own value." },
            { "lockoutTime", "0 means the account is not locked out." },
            { "maxPwdAge", "Stored as a negative interval. 'Never expires' is -9223372036854775808." },
            { "minPwdAge", "Stored as a negative interval." },
            { "lockoutDuration", "Stored as a negative interval." },
            { "lockOutObservationWindow", "Stored as a negative interval." },
            { "whenChanged", "Generalized Time. NOT replicated: each DC records when the object changed on that DC." },
            { "whenCreated", "Generalized Time, replicated." },
        };

        public static TimeDecodeResult Decode(string input, string attribute = null, DateTime? nowUtc = null)
        {
            string s = input.Trim();
            DateTime now = nowUtc ?? DateTime.UtcNow;
            string note = null;
            if (attribute != null) Notes.TryGetValue(attribute, out note);
            var r = new TimeDecodeResult { Input = input, AttributeNote = note };

            DateTime dt;
            if (s.Length >= 15 && s.EndsWith("Z", StringComparison.OrdinalIgnoreCase) && char.IsDigit(s[0]) && s.IndexOf('.') > 0 &&
                DateTime.TryParseExact(s.Substring(0, 14), "yyyyMMddHHmmss", CultureInfo.InvariantCulture,
                    DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out dt))
            {
                r.Kind = "GeneralizedTime"; r.Utc = Text.Utc(dt); r.Age = Text.Ago(now - dt);
                r.Meaning = "LDAP Generalized Time (UTC).";
                return r;
            }

            long raw;
            if (!long.TryParse(s, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out raw))
            {
                if (DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out dt))
                {
                    long ft = dt.ToFileTimeUtc();
                    r.Kind = "DateToFileTime"; r.Raw = ft; r.Utc = Text.Utc(dt); r.Age = Text.Ago(now - dt);
                    r.Meaning = "FILETIME for this date. Example filter: (lastLogonTimestamp<=" + ft + ")";
                    return r;
                }
                throw new FormatException("'" + input + "' is not a FILETIME, interval, Generalized Time or date.");
            }

            r.Raw = raw;
            if (raw == 0) { r.Kind = "Zero"; r.Meaning = ZeroMeaning(attribute); return r; }
            if (raw == Never) { r.Kind = "Never"; r.Meaning = "Never (maximum value)."; return r; }
            if (raw == NoneInterval) { r.Kind = "NoLimit"; r.Meaning = "No limit / never (minimum value, used by intervals)."; return r; }
            if (raw < 0)
            {
                r.Kind = "Interval"; r.Duration = DurationText(TimeSpan.FromTicks(-raw));
                r.Meaning = "Negative interval: a length of time in 100-ns units.";
                return r;
            }
            try
            {
                dt = DateTime.FromFileTimeUtc(raw);
                r.Kind = "FileTime"; r.Utc = Text.Utc(dt); r.Age = Text.Ago(now - dt);
                r.Meaning = "FILETIME: 100-ns ticks since 1601-01-01 UTC.";
            }
            catch (ArgumentOutOfRangeException)
            {
                r.Kind = "OutOfRange"; r.Meaning = "Value is outside the valid FILETIME range.";
            }
            return r;
        }

        private static string ZeroMeaning(string attribute)
        {
            switch ((attribute ?? "").ToLowerInvariant())
            {
                case "pwdlastset": return "User must change password at next logon.";
                case "accountexpires": return "Account never expires.";
                case "lockouttime": return "Account is not locked out.";
                case "lastlogon":
                case "lastlogontimestamp": return "Never logged on (on this DC, for lastLogon).";
                default: return "Zero: usually 'never' or 'not set'. Pass --attr <name> for the exact meaning.";
            }
        }

        private static string DurationText(TimeSpan t)
        {
            var parts = new List<string>();
            if (t.Days > 0) parts.Add(t.Days + " days");
            if (t.Hours > 0) parts.Add(t.Hours + " hours");
            if (t.Minutes > 0) parts.Add(t.Minutes + " minutes");
            if (t.Seconds > 0 || parts.Count == 0) parts.Add(t.Seconds + " seconds");
            return string.Join(" ", parts);
        }
    }
}
