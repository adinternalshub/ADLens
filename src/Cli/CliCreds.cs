// ADLens - CliCreds.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
using System;
using ADLens.Gui;
using ADLens.Live;

namespace ADLens.Cli
{
    /// <summary>
    /// --user DOMAIN\\name (or name@domain): ADLens asks for the password in its own secure dialog - never on the
    /// command line and never through runas. Without --user the current logon is used.
    /// </summary>
    internal static class CliCreds
    {
        public static Creds FromArgs(Args a)
        {
            if (a.Has("smartcard"))
            {
                var c = CredPrompt.Show(IntPtr.Zero, "Choose the account ADLens should use (smart card + PIN, Windows Hello or password). Nothing is stored.");
                if (c == null) throw new InvalidOperationException("No credential was chosen.");
                return c;
            }
            string u = a.Get("user");
            if (string.IsNullOrEmpty(u)) return null;
            var parts = Creds.SplitUser(u);
            System.Windows.Forms.Application.EnableVisualStyles();
            using (var dlg = new CredentialDialog(new Creds(parts[0], parts[1], null)))
            {
                dlg.TopMost = true;
                if (dlg.ShowDialog() != System.Windows.Forms.DialogResult.OK || dlg.Result == null)
                    throw new InvalidOperationException("No password was entered for " + parts[0] + "\\" + parts[1] + ".");
                return dlg.Result;
            }
        }
    }
}
