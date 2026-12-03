// ADLens - DsHeuristics.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace ADLens.Core
{
    public sealed class Interpretation
    {
        public Interpretation(string meaning, Risk risk) { Meaning = meaning; Risk = risk; }
        public string Meaning { get; private set; }
        public Risk Risk { get; private set; }
    }

    /// <summary>One switch inside dSHeuristics (one or two characters).</summary>
    public sealed class HeuristicDef
    {
        public int Position; public int Length; public string Name; public string Summary;
        public Func<string, Interpretation> Interpret; public string Reference; public bool IsCheckChar;
        public string Positions { get { return Length == 1 ? Position.ToString() : Position + "-" + (Position + Length - 1); } }
    }

    public sealed class HeuristicSlot
    {
        public string Positions { get; set; }
        public string Name { get; set; }
        public bool IsSet { get; set; }
        public string RawValue { get; set; }
        public string Meaning { get; set; }
        public Risk Risk { get; set; }
        public string Summary { get; set; }
        public string Reference { get; set; }
        public bool IsCheckChar { get; set; }
    }

    public sealed class DsHeuristicsReport
    {
        public string Value { get; set; }
        public int Length { get; set; }
        public List<HeuristicSlot> Slots { get; set; }
        public List<HeuristicSlot> NonDefault { get; set; }
        public List<string> ValidationErrors { get; set; }
        public List<string> UnknownPositions { get; set; }
        public string Location { get; set; }
    }

    public sealed class DsHeuristicsPlan
    {
        public string OldValue { get; set; }
        public string NewValue { get; set; }
        public string Setting { get; set; }
        public string OldSettingValue { get; set; }
        public string NewSettingValue { get; set; }
        public Interpretation NewMeaning { get; set; }
        public List<string> Warnings { get; set; }
        public string ApplyCommand { get; set; }
        public string RollbackCommand { get; set; }
    }

    /// <summary>
    /// dSHeuristics: the forest-wide "hidden switch" string on
    /// CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,&lt;forest root&gt;.
    /// Source: [MS-ADTS] 6.1.1.2.4.1.2 dSHeuristics.
    /// </summary>
    public static class DsHeuristics
    {
        public const string Location = "CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,<forest root DN>";
        private const string Adts = "MS-ADTS 6.1.1.2.4.1.2";

        private static Interpretation I(string m, Risk r) { return new Interpretation(m, r); }

        private static Func<string, Interpretation> Bool(string whenTrue, string whenFalse, Risk riskWhenTrue = Risk.Low)
        {
            return v => v == null ? I("(not set) " + whenFalse, Risk.None) : v == "0" ? I(whenFalse, Risk.None) : I(whenTrue, riskWhenTrue);
        }

        private static Func<string, Interpretation> Check(char expected)
        {
            return v => v == null ? I("(not set) Check character, only needed when the string is this long.", Risk.None)
                : v[0] == expected ? I("Check character '" + expected + "' is correct.", Risk.None)
                : I("INVALID: must be '" + expected + "'. DCs reject this value.", Risk.High);
        }

        private static Func<string, Interpretation> Hex2(string what)
        {
            return v => v == null || v == "00" ? I("No minimum " + what + " enforced (default).", Risk.None)
                : v.All(Uri.IsHexDigit) ? I("Minimum " + what + " = 0x" + v.ToUpperInvariant() + ". DCs using a lower version are refused.", Risk.Medium)
                : I("INVALID: must be two hex digits (00-FF).", Risk.High);
        }

        private static Func<string, Interpretation> Numeric03(string what)
        {
            return v => v == null ? I("(not set) " + what + " = 0 (default).", Risk.None)
                : v == "0" ? I(what + " = 0 (default).", Risk.None)
                : (v == "1" || v == "2" || v == "3") ? I(what + " = " + v + " (non-default). Check KB5008383 / CVE-2021-42291 for this value's exact behaviour before keeping it.", Risk.Medium)
                : I(what + ": unsupported value '" + v + "', DCs treat it as 1.", Risk.Medium);
        }

        private static int Digit(string v)
        {
            return v != null && v.Length == 1 && Uri.IsHexDigit(v[0]) ? Convert.ToInt32(v, 16) : -1;
        }

        private static Func<string, Interpretation> Bits(string defaultText, string prefix, string[] names, int max, Risk risk, Func<int, Risk> riskFor = null)
        {
            return v =>
            {
                if (v == null || v == "0") return I(defaultText, Risk.None);
                int d = Digit(v);
                if (d < 0 || d > max) return I("INVALID: supported values are 0-" + max + ".", Risk.High);
                var on = new List<string>();
                for (int i = 0; i < names.Length; i++) if ((d & (1 << i)) != 0) on.Add(names[i]);
                return I(prefix + string.Join(", ", on) + ".", riskFor != null ? riskFor(d) : risk);
            };
        }

        private static HeuristicDef D(int pos, int len, string name, string summary, Func<string, Interpretation> f, string reference = Adts, bool check = false)
        {
            return new HeuristicDef { Position = pos, Length = len, Name = name, Summary = summary, Interpret = f, Reference = reference, IsCheckChar = check };
        }

        public static readonly HeuristicDef[] Catalog =
        {
            D(1, 1, "fSupFirstLastANR", "ANR: stop matching 'givenName surname' for searches with a space.",
                Bool("'First Last' ANR matching is suppressed.", "'First Last' ANR matching is on (default).")),
            D(2, 1, "fSupLastFirstANR", "ANR: stop matching 'surname givenName' for searches with a space.",
                Bool("'Last First' ANR matching is suppressed.", "'Last First' ANR matching is on (default).")),
            D(3, 1, "fDoListObject", "List Object mode: enforce the LIST_OBJECT right so objects can be hidden.",
                v => v == "1" ? I("List Object mode is ON (object-level hiding works; costs some search performance).", Risk.Info)
                   : I((v == null ? "(not set) " : "") + "List Object mode is off (default).", Risk.None)),
            D(4, 1, "fDoNickRes", "MAPI ANR: exact nickname match first ('nickname snap').",
                Bool("Pre-emptive nickname resolution is on (MAPI only).", "Off (default).")),
            D(5, 1, "fLDAPUsePermMod", "Treat every LDAP modify as 'permissive modify'.",
                Bool("All LDAP modifies are permissive (no error for adding an existing value or deleting a missing one).", "Off (default).")),
            D(6, 1, "ulHideDSID", "Whether internal DSID codes appear in LDAP error strings.",
                v => v == null || v == "0" ? I("DSIDs are always returned in errors (default).", Risk.None)
                   : v == "1" ? I("DSIDs are hidden for name errors (stops revealing hidden objects).", Risk.None)
                   : I("DSIDs are never returned in errors.", Risk.None)),
            D(7, 1, "fLDAPBlockAnonOps", "Allow anonymous LDAP operations (beyond rootDSE and bind).",
                v => v == "2" ? I("ANONYMOUS LDAP OPERATIONS ARE ALLOWED (limited only by ACLs).", Risk.High)
                   : I((v == null ? "(not set) " : "") + "Anonymous LDAP operations are blocked (default).", Risk.None),
                "MS-ADTS 6.1.1.2.4.1.2; KB326690"),
            D(8, 1, "fAllowAnonNSPI", "Allow anonymous calls to the NSPI (address book) RPC interface.",
                Bool("Anonymous NSPI (address book) binds are allowed.", "Only authenticated NSPI clients (default).", Risk.High)),
            D(9, 1, "fUserPwdSupport", "Make the userPassword attribute behave as the real account password.",
                v => v == null || v == "0" ? I("userPassword is a normal attribute in AD DS (default).", Risk.None)
                   : v == "2" ? I("userPassword support is explicitly off.", Risk.None)
                   : I("userPassword sets the real password (password writes via userPassword are possible).", Risk.Medium)),
            D(10, 1, "tenthChar", "Validation character: must be '1' when the string is 10+ characters long.", Check('1'), Adts, true),
            D(11, 1, "fSpecifyGUIDOnAdd", "Allow a client to supply objectGUID when creating an object (AD DS only).",
                Bool("Clients may set objectGUID on add.", "Off (default).", Risk.Medium)),
            D(12, 1, "fDontStandardizeSDs", "Do not put security descriptors into canonical ACE order.",
                Bool("Security descriptors are stored as written (not standardized).", "Off (default).", Risk.Low)),
            D(13, 1, "fAllowPasswordOperationsOverNonSecureConnection", "AD LDS only: allow password operations without encryption.",
                Bool("AD LDS allows password operations over unencrypted connections.", "Off (default).", Risk.High)),
            D(14, 1, "fDontPropagateOnNoChangeUpdate", "Skip ACL propagation when an identical security descriptor is written.",
                Bool("No-change SD writes do not trigger ACL propagation.", "Off (default).")),
            D(15, 1, "fComputeANRStats", "Optimise ANR searches with cardinality estimates.",
                Bool("ANR statistics are computed.", "Off (default).", Risk.None)),
            D(16, 1, "dwAdminSDExMask", "Exclude operator groups from AdminSDHolder (SDProp) protection.",
                Bits("No groups excluded from AdminSDHolder (default).", "Excluded from AdminSDHolder protection: ",
                     new[] { "Account Operators", "Server Operators", "Print Operators", "Backup Operators" }, 15, Risk.Medium),
                "MS-ADTS 3.1.1.6.1"),
            D(17, 1, "fKVNOEmuW2K", "Emulate Windows 2000 behaviour for msDS-KeyVersionNumber.",
                Bool("Key version number uses Windows 2000 emulation.", "Off (default).")),
            D(18, 1, "fLDAPBypassUpperBoundsOnLimits", "Let LDAP query policies exceed the built-in upper limits.",
                Bool("LDAP policy upper bounds are bypassed (very large limits can hurt DC performance).", "Off (default).", Risk.Medium)),
            D(19, 1, "fDisableAutoIndexingOnSchemaUpdate", "Delay index builds after searchFlags changes.",
                Bool("Index creation after schema changes may be delayed.", "Off (default).", Risk.None)),
            D(20, 1, "twentiethChar", "Validation character: must be '2' when the string is 20+ characters long.", Check('2'), Adts, true),
            D(21, 1, "DoNotVerifyUPNAndOrSPNUniqueness", "Turn off UPN / SPN uniqueness checks (bit field).",
                Bits("UPN and SPN uniqueness is enforced (default).", "NOT checked: ",
                     new[] { "UPN uniqueness", "SPN uniqueness", "SPN alias uniqueness" }, 7, Risk.Medium,
                     d => (d & 6) != 0 ? Risk.High : Risk.Medium),
                "MS-ADTS 3.1.1.5.1.3"),
            D(22, 2, "MinimumGetChangesRequestVersion", "Minimum DRS GetNCChanges request version accepted/sent.",
                Hex2("GetNCChanges request version"), "MS-DRSR 4.1.10.5.1"),
            D(24, 2, "MinimumGetChangesReplyVersion", "Minimum DRS GetNCChanges reply version accepted/sent.",
                Hex2("GetNCChanges reply version"), "MS-DRSR 4.1.10.5.20"),
            D(26, 1, "fLoadV1AddressBooksOnlySetting", "MAPI address book hierarchy uses V1 attributes only.",
                Bool("Only V1 address book attributes are used.", "V2 attributes are used (default).", Risk.None)),
            D(27, 1, "fTreatTokenGroupsAsLDAPTransitiveAttribute", "tokenGroups* results use MaxValRangeTransitive instead of MaxValRange.",
                Bool("tokenGroups* use the MaxValRangeTransitive LDAP policy.", "tokenGroups* use MaxValRange (default).", Risk.None)),
            D(28, 1, "AttributeAuthorizationOnLDAPAdd", "Extra authorization checks on LDAP add (CVE-2021-42291 hardening).",
                Numeric03("AttributeAuthorizationOnLDAPAdd"), "MS-ADTS 3.1.1.5.2.1.1; KB5008383"),
            D(29, 1, "BlockOwnerImplicitRights", "Limit the implicit rights of an object's owner (CVE-2021-42291 hardening).",
                Numeric03("BlockOwnerImplicitRights"), "MS-ADTS 3.1.1.5.3.1; KB5008383"),
            D(30, 1, "thirtiethChar", "Validation character: must be '3' when the string is 30+ characters long.", Check('3'), Adts, true),
            D(31, 1, "DisableConfidentialAttributeEncryptionRequirements", "Windows Server 2025+: allow confidential attributes over unencrypted LDAP (bit field).",
                Bits("Encrypted LDAP is required for confidential attributes (default).", "Encryption requirement DISABLED for: ",
                     new[] { "search", "modify", "add" }, 7, Risk.High),
                "MS-ADTS 6.1.1.2.4.1.2; Windows Server 2025 confidential attributes"),
        };

        public static int KnownLength { get { return Catalog.Max(d => d.Position + d.Length - 1); } }

        public static HeuristicDef Find(string selector)
        {
            string s = selector.Trim();
            if (s.StartsWith("pos", StringComparison.OrdinalIgnoreCase)) s = s.Substring(3);
            int pos;
            if (int.TryParse(s, out pos)) return Catalog.FirstOrDefault(d => pos >= d.Position && pos < d.Position + d.Length);
            return Catalog.FirstOrDefault(d => Text.Same(d.Name, selector.Trim()));
        }

        public static DsHeuristicsReport Decode(string value)
        {
            string v = string.IsNullOrEmpty(value) ? null : value;
            var slots = new List<HeuristicSlot>();
            foreach (var d in Catalog)
            {
                string raw = v != null && v.Length >= d.Position + d.Length - 1 ? v.Substring(d.Position - 1, d.Length) : null;
                if (raw == null && v != null && d.Length == 2 && v.Length == d.Position) raw = v.Substring(d.Position - 1, 1) + "0";
                var m = d.Interpret(raw);
                slots.Add(new HeuristicSlot { Positions = d.Positions, Name = d.Name, IsSet = raw != null, RawValue = raw, Meaning = m.Meaning,
                    Risk = m.Risk, Summary = d.Summary, Reference = d.Reference, IsCheckChar = d.IsCheckChar });
            }
            var unknown = new List<string>();
            if (v != null)
                for (int i = KnownLength; i < v.Length; i++)
                    if ((i + 1) % 10 != 0 && v[i] != '0')
                        unknown.Add("Position " + (i + 1) + " = '" + v[i] + "' is not in the ADLens catalog (newer Windows Server build or preview feature?).");

            return new DsHeuristicsReport
            {
                Value = v, Length = v == null ? 0 : v.Length, Slots = slots,
                NonDefault = slots.Where(s => s.IsSet && s.Risk > Risk.None && !s.IsCheckChar).ToList(),
                ValidationErrors = Validate(v), UnknownPositions = unknown, Location = Location,
            };
        }

        /// <summary>The checks a DC performs on write: check characters and allowed characters.</summary>
        public static List<string> Validate(string value)
        {
            var errors = new List<string>();
            if (string.IsNullOrEmpty(value)) return errors;
            for (int p = 10; p <= value.Length; p += 10)
            {
                char expected = (char)('0' + (p / 10) % 10);
                if (value[p - 1] != expected)
                    errors.Add("Position " + p + " must be '" + expected + "' but is '" + value[p - 1] + "'. A DC rejects this value on write.");
            }
            for (int i = 0; i < value.Length; i++)
                if (!Uri.IsHexDigit(value[i]))
                    errors.Add("Position " + (i + 1) + " contains '" + value[i] + "', which is not a valid heuristic character.");
            return errors;
        }

        /// <summary>
        /// Builds a new value that changes ONE setting, keeps every other character, pads with '0' and sets the
        /// 10th/20th/30th check characters. Nothing is written: the result holds the apply and rollback commands.
        /// </summary>
        public static DsHeuristicsPlan Plan(string current, string selector, string newSettingValue)
        {
            var def = Find(selector);
            if (def == null) throw new ArgumentException("Unknown dSHeuristics setting '" + selector + "'. Use a name or a position such as pos7.");
            if (def.IsCheckChar) throw new ArgumentException(def.Name + " is a validation character; ADLens sets it automatically.");
            string value = newSettingValue.Trim();
            if (value.Length != def.Length || !value.All(Uri.IsHexDigit))
                throw new ArgumentException(def.Name + " needs exactly " + def.Length + " hex character(s); got '" + newSettingValue + "'.");

            string cur = string.IsNullOrEmpty(current) ? null : current;
            var curErrors = Validate(cur);
            if (curErrors.Count > 0) throw new InvalidOperationException("The current value is already invalid; fix it first: " + string.Join(" ", curErrors));

            var sb = new StringBuilder(cur ?? "");
            int end = def.Position + def.Length - 1;
            while (sb.Length < end) sb.Append('0');
            for (int i = 0; i < def.Length; i++) sb[def.Position - 1 + i] = char.ToLowerInvariant(value[i]);
            for (int p = 10; p <= sb.Length; p += 10) sb[p - 1] = (char)('0' + (p / 10) % 10);
            string newValue = sb.ToString();

            var meaning = def.Interpret(value);
            var warnings = new List<string>();
            if (meaning.Risk >= Risk.Medium) warnings.Add("Risk " + meaning.Risk + ": " + meaning.Meaning);
            if (cur == null || newValue.Length > cur.Length)
                warnings.Add("The string grows to " + newValue.Length + " characters; missing positions are filled with '0' and check characters are added.");
            warnings.Add("dSHeuristics is forest-wide. The change replicates to every DC and takes effect without a restart.");

            const string dn = "\"CN=Directory Service,CN=Windows NT,CN=Services,$((Get-ADRootDSE).configurationNamingContext)\"";
            return new DsHeuristicsPlan
            {
                OldValue = cur, NewValue = newValue, Setting = def.Name,
                OldSettingValue = cur != null && cur.Length >= end ? cur.Substring(def.Position - 1, def.Length) : new string('0', def.Length) + " (not set)",
                NewSettingValue = value, NewMeaning = meaning, Warnings = warnings,
                ApplyCommand = "Set-ADObject -Identity " + dn + " -Replace @{dSHeuristics='" + newValue + "'}",
                RollbackCommand = cur == null ? "Set-ADObject -Identity " + dn + " -Clear dSHeuristics"
                                              : "Set-ADObject -Identity " + dn + " -Replace @{dSHeuristics='" + cur + "'}",
            };
        }
    }
}
