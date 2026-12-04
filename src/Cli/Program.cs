// ADLens - Program.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
using System;
using System.DirectoryServices.Protocols;
using System.IO;
using System.Linq;
using ADLens.Core;
using ADLens.Live;

namespace ADLens.Cli
{
    /// <summary>Command-line mode of ADLens.exe (decode, switch, forest, meta).</summary>
    internal static class CliApp
    {
        public static int Run(string[] argv)
        {
            var a = Args.Parse(argv);
            Ui.Brief = a.Has("brief");
            if (a.Has("no-color")) Ui.NoColor = true;
            bool json = a.Has("json");
            try
            {
                string cmd = (a.At(0) ?? "help").ToLowerInvariant();
                if (a.Has("help") && cmd != "help") return Help();
                switch (cmd)
                {
                    case "help": return Help();
                    case "version": Console.WriteLine(Branding.Title + " " + Branding.Version + " (" + Branding.Binary + ", .NET Framework " + Environment.Version + ") - " + Branding.Website); return 0;
                    case "decode": return Decode(a, json);
                    case "switch": return Switch(a, json);
                    case "forest": return Forest(a, json);
                    case "meta": return MetaCommand.Run(a, json);
                    case "scan": return ScanCommand.Run(a, json);
                    case "reference": return ScanCommand.Reference(a);
                    case "exposure": return ScanCommand.Exposure(a, json);
                    default: return Usage("Unknown command '" + cmd + "'.");
                }
            }
            catch (LdapException ex)
            {
                Ui.Error("LDAP connection failed: " + ex.Message + " Use --server <dc DNS name> (not an IP: Kerberos-only accounts cannot use NTLM), check that you are on a domain-joined PC, or try --smartcard / --user.");
                return 2;
            }
            catch (Exception ex)
            {
                if (ex is FormatException || ex is ArgumentException || ex is InvalidOperationException || ex is IOException ||
                    ex is UnauthorizedAccessException || ex is DirectoryOperationException)
                {
                    Ui.Error(ex.Message);
                    return 1;
                }
                Ui.Error(ex.GetType().Name + ": " + ex.Message);
                return 1;
            }
        }

        private static int Help()
        {
            Console.WriteLine(
@"ADInternals Lens " + Branding.Version + @" - " + Branding.Website + @"
See inside Active Directory, safely. Runs as a normal user (no runas, no elevation). Read-only.

  ADLens.exe                 open the window (ADLens.exe /demo: window with sample data)
  ADLens.exe <command> ...   run a command; from cmd use: start /wait ADLens.exe <command> ...

DECODE  (offline)
  ADLens.exe decode list                           List the decoders
  ADLens.exe decode uac 66048                      userAccountControl bits
  ADLens.exe decode enctypes 0x1C                  msDS-SupportedEncryptionTypes
  ADLens.exe decode searchflags|systemflags|trust <value>
  ADLens.exe decode uac --names NORMAL_ACCOUNT,DONT_EXPIRE_PASSWORD
  ADLens.exe decode time 133781234560000000 [--attr pwdLastSet]
  ADLens.exe decode time 2026-01-01                (date -> FILETIME for filters)

SWITCH EXPLORER  (dSHeuristics, the forest's hidden switches)
  ADLens.exe switch list | explain <name|posN>
  ADLens.exe switch get [--value <str>] [--notset]
  ADLens.exe switch plan pos7 0 [--current <str>]  (builds apply + rollback commands)

FOREST
  ADLens.exe forest info [--save f.json] [--html f.html]
  ADLens.exe forest info --snapshot f.json         (offline)

REPLICATION TIME MACHINE  (who changed what, where, when)
  ADLens.exe meta <user|group|computer$|DN|GUID>   Timeline + insights from one DC
    --attr member        only one attribute      --since 30      last N days
    --ops                group into operations   --limit 60      rows to show
    --all-dcs            compare every DC holding the domain (finds unreplicated changes)
    --who                ask the originating DC's Security log who did it
    --window 5           minutes around the change for --who (default 2)
    --html report.html   shareable report        --save meta.json / --load a.json,b.json

RISK SCAN  (read-only scan of the whole domain, with recommendations)
  ADLens.exe scan [--html f.html] [--save f.json]   exit code 4 = at least one HIGH finding
  ADLens.exe scan --load f.json | --demo            (offline)
    --limit 10    objects shown per finding        --max 5000   objects collected per check
    --no-exposure skip the attribute exposure part (faster)
    --threads 4   parallel LDAP connections to the same DC (1-16; default 2-4 by CPU; 1 = old sequential way)
    --timeout 120 seconds the DC may spend on one search page; slower checks return what they have and are listed as incomplete

ATTRIBUTE EXPOSURE  (who can read which attribute - every attribute in the schema)
  ADLens.exe exposure                              sensitive and exposed attributes first
  ADLens.exe exposure --all                        every attribute of the schema
  ADLens.exe exposure --attr ms-Mcs-AdmPwd         one attribute: every broad group that can read it, and where
  ADLens.exe exposure --html exposure.html         also --json, --demo, --load scan.json
    Run it as a NORMAL user to see what any user can read. Sensitive values are counted, never read.
    Two stages: permission (can a broad group read it?) and validation (does any object hold a value?). HIGH needs both.
    --threads and --timeout work here too.

REFERENCE GUIDE
  ADLens.exe reference --out REFERENCE.md          every switch, flag and time value explained

COMMON OPTIONS
  --server <dc>      DC to query (default: auto)
  --user DOM\name    other account; asks for the password (instead of runas)
  --smartcard        other account via the Windows Security dialog: smart card + PIN, Windows Hello
  --json             machine-readable output     --brief   hide 'How it works'
  --no-color         plain text");
            return 0;
        }

        private static int Usage(string message)
        {
            Ui.Error(message + " Run 'ADLens.exe help'.");
            return 1;
        }

        // ================================================================== decode
        private static int Decode(Args a, bool json)
        {
            string which = a.At(1);
            if (which == null || which == "list")
            {
                if (json) { Ui.WriteJson(FlagCatalog.All.Select(s => new { s.Id, s.Attribute, s.Title }).ToList()); return 0; }
                Ui.Title("Decoders");
                foreach (var s in FlagCatalog.All) Ui.KeyValue(s.Id, s.Attribute + "  -  " + s.Title);
                Ui.KeyValue("time", "pwdLastSet, lastLogonTimestamp, accountExpires, maxPwdAge, whenChanged ...");
                return 0;
            }
            if (Text.Same(which, "time") || Text.Same(which, "filetime")) return DecodeTime(a, json);

            var set = FlagCatalog.Find(which);
            if (set == null) throw new ArgumentException("No decoder called '" + which + "'. Run 'ADLens.exe decode list'.");

            if (a.Get("names") != null)
            {
                ulong v = FlagDecoder.Encode(set, a.Get("names").Split(',', ';'));
                if (json) { Ui.WriteJson(new { set.Attribute, Names = a.Get("names"), Value = v, Hex = "0x" + v.ToString("X") }); return 0; }
                Ui.Title(set.Attribute + ": names -> number");
                Ui.KeyValue("Decimal", v.ToString());
                Ui.KeyValue("Hex", "0x" + v.ToString("X"));
                return 0;
            }

            string input = a.At(2);
            if (input == null) throw new ArgumentException("Give a value, e.g. 'ADLens.exe decode " + set.Id + " 66048'.");
            var r = FlagDecoder.Decode(set, input);
            if (json) { Ui.WriteJson(r); return 0; }

            Ui.Title(set.Title + "  (" + set.Attribute + ")");
            Ui.KeyValue("Input", r.Input);
            Ui.KeyValue("Decimal / Hex", r.Value + " / " + r.Hex);
            Ui.KeyValue("Binary", Convert.ToString((long)r.Value, 2));
            Ui.Section(r.SetFlags.Count == 0 ? "No known flags are set." : "Flags set (" + r.SetFlags.Count + ")");
            foreach (var b in r.SetFlags)
            {
                Ui.RiskLine(b.Risk, b.Hex.PadRight(11) + " " + b.Name.PadRight(34) + " " + b.Meaning);
                if (b.Note != null && !Ui.Brief) Ui.Dim(new string(' ', 20) + b.Note);
                var kb = Knowledge.ForFlag(set.Id, b.Name);
                if (kb != null && b.Risk >= Risk.Medium && !Ui.Brief) foreach (var w in Ui.Wrap("Recommendation: " + kb.Recommendation, 66)) Ui.Dim(new string(' ', 20) + w);
            }
            if (r.UnknownBits != 0) Ui.Warn("Unknown bits 0x" + r.UnknownBits.ToString("X") + " are set (not in the ADLens dictionary).");
            if (r.LdapFilters.Count > 0 && !Ui.Brief)
            {
                Ui.Section("Find every object with the same risky flag (bitwise AND matching rule)");
                foreach (var f in r.LdapFilters) Ui.Dim("  " + f);
            }
            Ui.Explain(r.Explain, r.NativeCommand);
            return 0;
        }

        private static int DecodeTime(Args a, bool json)
        {
            string input = a.At(2);
            if (input == null) throw new ArgumentException("Give a value, e.g. 'ADLens.exe decode time 133781234560000000 --attr pwdLastSet'.");
            var r = AdTime.Decode(input, a.Get("attr"));
            if (json) { Ui.WriteJson(r); return 0; }
            Ui.Title("AD time value" + (a.Get("attr") != null ? "  (" + a.Get("attr") + ")" : ""));
            Ui.KeyValue("Input", r.Input);
            Ui.KeyValue("Format", r.Kind);
            if (r.Utc != null) Ui.KeyValue("UTC", r.Utc);
            if (r.Age != null) Ui.KeyValue("Age", r.Age);
            if (r.Duration != null) Ui.KeyValue("Duration", r.Duration);
            if (r.Kind == "DateToFileTime") Ui.KeyValue("FILETIME", r.Raw.ToString());
            Ui.KeyValue("Meaning", r.Meaning);
            if (r.AttributeNote != null) { Ui.Section("About this attribute"); foreach (var l in Ui.Wrap(r.AttributeNote, 76)) Console.WriteLine("  " + l); }
            Ui.Explain("Windows stores most AD timestamps as FILETIME: a 64-bit count of 100-nanosecond intervals since 1 January 1601 UTC. " +
                       "Policy durations are negative numbers of the same unit. whenCreated/whenChanged use LDAP Generalized Time (yyyyMMddHHmmss.0Z).",
                       "w32tm /ntte <value>        (FILETIME -> date, built into Windows)",
                       "[DateTime]::FromFileTimeUtc(<value>)   (PowerShell)");
            return 0;
        }

        // ================================================================== switch (dSHeuristics)
        private static int Switch(Args a, bool json)
        {
            string sub = (a.At(1) ?? "list").ToLowerInvariant();
            if (sub == "list")
            {
                if (json) { Ui.WriteJson(DsHeuristics.Catalog.Select(d => new { d.Positions, d.Name, d.Summary, d.Reference, d.IsCheckChar }).ToList()); return 0; }
                Ui.Title("dSHeuristics switches known to ADLens");
                foreach (var d in DsHeuristics.Catalog) Console.WriteLine("  " + d.Positions.PadRight(6) + " " + d.Name.PadRight(50) + (d.IsCheckChar ? " (check character)" : ""));
                Ui.Explain("dSHeuristics is one Unicode string on " + DsHeuristics.Location + ". Each character position is an independent " +
                           "forest-wide switch. Every 10th character is a check digit (1, 2, 3 ...) that DCs verify on write. A missing character means '0'.",
                           "ADLens.exe switch explain <name|posN>");
                return 0;
            }
            if (sub == "explain")
            {
                string sel = a.At(2);
                if (sel == null) throw new ArgumentException("Which switch? e.g. 'ADLens.exe switch explain pos7'.");
                var d = DsHeuristics.Find(sel);
                if (d == null) throw new ArgumentException("Unknown switch '" + sel + "'.");
                if (json) { Ui.WriteJson(new { d.Positions, d.Name, d.Summary, d.Reference, d.IsCheckChar, Default = d.Interpret(null).Meaning }); return 0; }
                Ui.Title("Position " + d.Positions + ": " + d.Name);
                Ui.KeyValue("What it controls", d.Summary);
                Ui.KeyValue("Default", d.Interpret(null).Meaning);
                Ui.KeyValue("Reference", d.Reference);
                var kb = Knowledge.ForSwitch(d.Position);
                if (kb != null && !Ui.Brief)
                {
                    Ui.Section("In depth");
                    foreach (var line in Knowledge.Format(kb).Split('\n')) foreach (var w in Ui.Wrap(line, 76)) Console.WriteLine("  " + w);
                }
                if (!d.IsCheckChar)
                {
                    Ui.Section("Example values");
                    foreach (var s in d.Length == 2 ? new[] { "00", "01", "02" } : new[] { "0", "1", "2", "3" })
                    { var m = d.Interpret(s); Ui.RiskLine(m.Risk, "'" + s + "'  " + m.Meaning); }
                }
                return 0;
            }
            if (sub == "get")
            {
                string value = a.Has("value") ? a.Get("value") : ReadForest(a).DsHeuristics;
                var rep = DsHeuristics.Decode(value);
                if (json) { Ui.WriteJson(rep); return rep.ValidationErrors.Count > 0 ? 3 : 0; }
                Ui.Title("dSHeuristics - forest hidden switches");
                Ui.KeyValue("Value", value ?? "(attribute not set: every switch is at its default)");
                Ui.KeyValue("Length", rep.Length + " characters (ADLens knows " + DsHeuristics.KnownLength + ")");
                if (value != null) Ui.KeyValue("Ruler", Ruler(value.Length));
                Ui.Section(a.Has("notset") ? "All positions" : "Positions present in the string");
                foreach (var s in rep.Slots.Where(s => s.IsSet || a.Has("notset")))
                    Ui.RiskLine(s.Risk, s.Positions.PadRight(6) + " " + s.Name.PadRight(48) + " " + (s.RawValue == null ? "-" : "'" + s.RawValue + "'").PadRight(5) + " " + s.Meaning);
                Ui.Section("Findings");
                if (rep.NonDefault.Count == 0 && rep.ValidationErrors.Count == 0 && rep.UnknownPositions.Count == 0)
                    Ui.RiskLine(Risk.None, "Every switch is at a default or low-impact value.");
                foreach (var s in rep.NonDefault) Ui.RiskLine(s.Risk, "pos " + s.Positions + " " + s.Name + ": " + s.Meaning);
                foreach (var e in rep.ValidationErrors) Ui.RiskLine(Risk.High, e);
                foreach (var u in rep.UnknownPositions) Ui.RiskLine(Risk.Info, u);
                Ui.Explain("Each character is read on its own; positions past the end of the string count as '0'. " +
                           "Use 'ADLens.exe switch explain <name>' for one switch and 'ADLens.exe switch plan' to build a safe change.",
                           "Get-ADObject \"CN=Directory Service,CN=Windows NT,CN=Services,$((Get-ADRootDSE).configurationNamingContext)\" -Properties dSHeuristics");
                return rep.ValidationErrors.Count > 0 ? 3 : 0;
            }
            if (sub == "plan")
            {
                string sel = a.At(2), newVal = a.At(3);
                if (sel == null || newVal == null) throw new ArgumentException("Usage: ADLens.exe switch plan <name|posN> <newValue> [--current <str>]");
                DsHeuristics.Plan(null, sel, newVal);   // validate the request before touching LDAP
                string current = a.Has("current") ? a.Get("current") : ReadForest(a).DsHeuristics;
                var p = DsHeuristics.Plan(current, sel, newVal);
                if (json) { Ui.WriteJson(p); return 0; }
                Ui.Title("Change plan: " + p.Setting + "  '" + p.OldSettingValue + "' -> '" + p.NewSettingValue + "'");
                Ui.KeyValue("Current value", p.OldValue ?? "(not set)");
                Ui.KeyValue("New value", p.NewValue);
                Ui.KeyValue("Ruler", Ruler(p.NewValue.Length));
                Ui.Section("Effect");
                Ui.RiskLine(p.NewMeaning.Risk, p.NewMeaning.Meaning);
                Ui.Section("Before you apply");
                foreach (var w in p.Warnings) Ui.Warn(w);
                Ui.Section("Apply (PowerShell with the AD module, as an Enterprise Admin)");
                Console.WriteLine("  " + p.ApplyCommand);
                Ui.Section("Rollback");
                Console.WriteLine("  " + p.RollbackCommand);
                Ui.Explain("ADLens rebuilds the full string so that every other switch keeps its character, pads missing positions with '0' " +
                           "and sets the 10th/20th/30th check characters. It never writes to the directory: you review and run the command.");
                return 0;
            }
            return Usage("Unknown switch sub-command '" + sub + "'.");
        }

        private static string Ruler(int length)
        {
            var c = new char[length];
            for (int i = 0; i < length; i++) c[i] = (i + 1) % 10 == 0 ? (char)('0' + ((i + 1) / 10) % 10) : (i + 1) % 5 == 0 ? '+' : '.';
            return new string(c);
        }

        // ================================================================== forest
        private static int Forest(Args a, bool json)
        {
            string sub = (a.At(1) ?? "info").ToLowerInvariant();
            if (sub != "info") return Usage("Unknown forest sub-command '" + sub + "'.");
            var snap = ReadForest(a);
            if (a.Get("save") != null) { File.WriteAllText(a.Get("save"), Ui.ToSnapshot(snap)); if (!json) Ui.Dim("Snapshot saved to " + a.Get("save")); }
            var facts = ForestInterpreter.Interpret(snap);
            if (a.Get("html") != null)
            {
                File.WriteAllText(a.Get("html"), HtmlReport.Forest(snap, facts, Branding.Version, DateTime.UtcNow));
                if (!json) Ui.Good("HTML report written to " + Path.GetFullPath(a.Get("html")));
            }
            if (json) { Ui.WriteJson(new { Snapshot = snap, Facts = facts }); return 0; }

            Ui.Title("Forest overview  (" + (snap.DcName ?? "snapshot") + ", " + snap.DefaultNamingContext + ")");
            foreach (var g in facts.GroupBy(f => f.Area))
            {
                Ui.Section(g.Key);
                foreach (var f in g)
                {
                    Ui.RiskLine(f.Risk, f.Name.PadRight(34) + " " + f.Value);
                    if (!Ui.Brief && g.Key != "LDAP query policy") Ui.Dim(new string(' ', 10) + f.Explain);
                }
            }
            Ui.Explain("Everything above was read with LDAP search requests only (rootDSE, the Directory Service object, the schema head, " +
                       "CN=Optional Features and the Default Query Policy). Nothing was changed.",
                       "Get-ADForest | Select ForestMode,SchemaMaster",
                       "Get-ADOptionalFeature -Filter * | Select Name,EnabledScopes");
            return 0;
        }

        internal static ForestSnapshot ReadForest(Args a)
        {
            if (a.Get("snapshot") != null) return Ui.FromSnapshot<ForestSnapshot>(File.ReadAllText(a.Get("snapshot")));
            using (var ldap = new LdapSession(a.Get("server"), CliCreds.FromArgs(a))) return ForestReader.Read(ldap);
        }
    }
}
