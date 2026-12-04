// ADLens - Program.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
// Entry point: the window by default, or a command (decode, switch, forest, meta, scan, exposure, reference) for the console and scripts.
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using ADLens.Cli;
using ADLens.Gui;

namespace ADLens
{
    internal static class Program
    {
        private static readonly HashSet<string> Commands = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { "help", "version", "decode", "switch", "forest", "meta", "scan", "exposure", "reference", "/?", "-h", "--help", "-?" };

        /// <summary>True when ADLens runs a command in a console (used by --user to choose the password prompt).</summary>
        public static bool ConsoleMode;

        [STAThread]
        private static int Main(string[] args)
        {
            if (args.Length > 0 && Commands.Contains(args[0]))
            {
                ConsoleMode = true;
                AttachToConsole();
                if (args[0].StartsWith("/") || args[0].StartsWith("-")) args = new[] { "help" };
                return CliApp.Run(args);
            }

            string ico = Opt(args, "makeicon");
            if (!string.IsNullOrEmpty(ico)) { WriteIcon(ico); return 0; }

            try { NativeMethods.SetProcessDPIAware(); } catch { }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.ThreadException += (s, e) => MessageBox.Show(e.Exception.ToString(), Branding.Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
            var form = new MainForm();
            if (Opt(args, "demo") != null)
            {
                form.Shown += (s, e) =>
                {
                    form.LoadDemo();
                    string snap = Opt(args, "snap");
                    if (!string.IsNullOrEmpty(snap)) { form.SaveScreenshots(Environment.ExpandEnvironmentVariables(snap)); form.Close(); }
                };
            }
            Application.Run(form);
            return 0;
        }

        /// <summary>Reads /name or /name:value (also -name). Returns null when absent, "" when present without a value.</summary>
        private static string Opt(string[] args, string name)
        {
            foreach (var a in args)
            {
                if (a.Length < 2 || (a[0] != '/' && a[0] != '-')) continue;
                string s = a.TrimStart('/', '-');
                int i = s.IndexOfAny(new[] { ':', '=' });
                string key = i > 0 ? s.Substring(0, i) : s;
                if (string.Equals(key, name, StringComparison.OrdinalIgnoreCase)) return i > 0 ? s.Substring(i + 1).Trim('"') : "";
            }
            return null;
        }

        /// <summary>ADLens.exe is a window application; for commands it writes to the console that started it.</summary>
        private static void AttachToConsole()
        {
            try
            {
                if (NativeMethods.AttachConsole(-1))
                {
                    var o = new StreamWriter(Console.OpenStandardOutput()) { AutoFlush = true };
                    Console.SetOut(o);
                    var e = new StreamWriter(Console.OpenStandardError()) { AutoFlush = true };
                    Console.SetError(e);
                    Console.WriteLine();
                }
            }
            catch { }
        }

        /// <summary>Build helper: writes the application icon (PNG-compressed ICO) from the logo drawn in code.</summary>
        private static void WriteIcon(string path)
        {
            int[] sizes = { 16, 24, 32, 48, 64, 128, 256 };
            var pngs = new List<byte[]>();
            foreach (int s in sizes)
                using (var bmp = Theme.Logo(s))
                using (var ms = new MemoryStream()) { bmp.Save(ms, System.Drawing.Imaging.ImageFormat.Png); pngs.Add(ms.ToArray()); }
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path)));
            using (var w = new BinaryWriter(File.Create(path)))
            {
                w.Write((short)0); w.Write((short)1); w.Write((short)sizes.Length);
                int offset = 6 + 16 * sizes.Length;
                for (int i = 0; i < sizes.Length; i++)
                {
                    w.Write((byte)(sizes[i] >= 256 ? 0 : sizes[i])); w.Write((byte)(sizes[i] >= 256 ? 0 : sizes[i]));
                    w.Write((byte)0); w.Write((byte)0); w.Write((short)1); w.Write((short)32);
                    w.Write(pngs[i].Length); w.Write(offset);
                    offset += pngs[i].Length;
                }
                foreach (var p in pngs) w.Write(p);
            }
            using (var big = Theme.Logo(256)) big.Save(Path.ChangeExtension(path, ".png"), System.Drawing.Imaging.ImageFormat.Png);
        }
    }

    internal static class NativeMethods
    {
        [DllImport("kernel32.dll")] public static extern bool AttachConsole(int pid);
        [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    }
}
