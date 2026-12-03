// ADLens - Ui.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Web.Script.Serialization;
using ADLens.Core;

namespace ADLens.Cli
{
    /// <summary>Tiny dependency-free argument parser: positional words plus --name value / --flag options.</summary>
    internal sealed class Args
    {
        private static readonly HashSet<string> Flags = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { "json", "brief", "no-color", "help", "all", "notset", "all-dcs", "who", "ops", "noisy", "demo", "smartcard" };

        public readonly List<string> Positional = new List<string>();
        public readonly Dictionary<string, string> Options = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        public static Args Parse(string[] argv)
        {
            var a = new Args();
            for (int i = 0; i < argv.Length; i++)
            {
                string t = argv[i];
                if (t == "-h" || t == "/?") { a.Options["help"] = null; continue; }
                if (t.StartsWith("--") && t.Length > 2)
                {
                    string name = t.Substring(2), value = null;
                    int eq = name.IndexOf('=');
                    if (eq > 0) { value = name.Substring(eq + 1); name = name.Substring(0, eq); }
                    else if (!Flags.Contains(name) && i + 1 < argv.Length) value = argv[++i];
                    a.Options[name] = value;
                    continue;
                }
                a.Positional.Add(t);
            }
            return a;
        }

        public bool Has(string name) { return Options.ContainsKey(name); }
        public string Get(string name) { string v; return Options.TryGetValue(name, out v) ? v : null; }
        public string At(int i) { return i < Positional.Count ? Positional[i] : null; }
        public int Int(string name, int fallback) { int v; return int.TryParse(Get(name), out v) ? v : fallback; }
    }

    /// <summary>All console output goes through here so text and JSON modes stay consistent.</summary>
    internal static class Ui
    {
        public static bool Brief;
        public static bool NoColor = Console.IsOutputRedirected || Environment.GetEnvironmentVariable("NO_COLOR") != null;

        public static void WriteJson(object value) { Console.WriteLine(JsonOut.Write(value)); }

        // Snapshot files use the in-box JavaScriptSerializer: exact round-trip, no extra libraries.
        private static JavaScriptSerializer Ser() { return new JavaScriptSerializer { MaxJsonLength = int.MaxValue }; }
        public static string ToSnapshot(object value) { return Ser().Serialize(value); }
        public static T FromSnapshot<T>(string text) { return Ser().Deserialize<T>(text); }

        public static void Title(string text)
        {
            Color(ConsoleColor.Cyan, () => Console.WriteLine(text));
            Console.WriteLine(new string('-', Math.Min(text.Length, 78)));
        }

        public static void Section(string text)
        {
            Console.WriteLine();
            Color(ConsoleColor.White, () => Console.WriteLine(text));
        }

        public static void KeyValue(string key, string value) { Console.WriteLine("  " + key.PadRight(22) + " " + value); }

        public static void RiskLine(Risk risk, string text)
        {
            Console.Write("  ");
            Tag(risk);
            Console.WriteLine(" " + text);
        }

        public static void Tag(Risk risk)
        {
            string label; ConsoleColor c;
            switch (risk)
            {
                case Risk.High: label = "[HIGH]"; c = ConsoleColor.Red; break;
                case Risk.Medium: label = "[MED ]"; c = ConsoleColor.Yellow; break;
                case Risk.Low: label = "[LOW ]"; c = ConsoleColor.DarkCyan; break;
                case Risk.Info: label = "[INFO]"; c = ConsoleColor.Gray; break;
                default: label = "[ OK ]"; c = ConsoleColor.DarkGreen; break;
            }
            Color(c, () => Console.Write(label));
        }

        /// <summary>"Explain mode": how it works inside AD, and the native command that proves it.</summary>
        public static void Explain(string howItWorks, params string[] commands)
        {
            if (Brief) return;
            Section("How it works");
            foreach (var line in Wrap(howItWorks, 76)) Dim("  " + line);
            var cmds = commands.Where(c => !string.IsNullOrWhiteSpace(c)).ToArray();
            if (cmds.Length == 0) return;
            Section("Check it yourself");
            foreach (var c in cmds) { var cc = c; Color(ConsoleColor.DarkYellow, () => Console.WriteLine("  " + cc)); }
        }

        public static void Dim(string text) { Color(ConsoleColor.DarkGray, () => Console.WriteLine(text)); }
        public static void Error(string text) { Color(ConsoleColor.Red, () => Console.Error.WriteLine("error: " + text)); }
        public static void Warn(string text) { Color(ConsoleColor.Yellow, () => Console.WriteLine("  ! " + text)); }
        public static void Good(string text) { Color(ConsoleColor.Green, () => Console.WriteLine(text)); }

        private static void Color(ConsoleColor c, Action write)
        {
            if (NoColor) { write(); return; }
            var old = Console.ForegroundColor;
            Console.ForegroundColor = c;
            try { write(); } finally { Console.ForegroundColor = old; }
        }

        public static IEnumerable<string> Wrap(string text, int width)
        {
            var line = new StringBuilder();
            foreach (var word in text.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (line.Length + word.Length + 1 > width && line.Length > 0) { yield return line.ToString(); line.Clear(); }
                if (line.Length > 0) line.Append(' ');
                line.Append(word);
            }
            if (line.Length > 0) yield return line.ToString();
        }

        public static string Cut(string s, int max)
        {
            if (s == null) return "";
            return s.Length <= max ? s : s.Substring(0, max - 3) + "...";
        }
    }
}
