// ADLens - CredPrompt.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
// Windows Security credential dialog (CredUI): password, smart card + PIN, or Windows Hello - without runas.
using System;
using System.Runtime.InteropServices;
using System.Security;
using System.Text;

namespace ADLens.Live
{
    public static class CredPrompt
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct CREDUI_INFO
        {
            public int cbSize;
            public IntPtr hwndParent;
            public string pszMessageText;
            public string pszCaptionText;
            public IntPtr hbmBanner;
        }

        [DllImport("credui.dll", CharSet = CharSet.Unicode)]
        private static extern int CredUIPromptForWindowsCredentials(ref CREDUI_INFO info, int authError, ref uint authPackage, IntPtr inBuffer, uint inSize,
                                                                    out IntPtr outBuffer, out uint outSize, ref bool save, int flags);

        [DllImport("credui.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CredUnPackAuthenticationBuffer(int flags, IntPtr buffer, uint size, StringBuilder user, ref int userLen,
                                                                  StringBuilder domain, ref int domainLen, StringBuilder password, ref int passwordLen);

        [DllImport("ole32.dll")] private static extern void CoTaskMemFree(IntPtr ptr);

        private const int CRED_PACK_PROTECTED_CREDENTIALS = 0x1;
        private const int ERROR_CANCELLED = 1223;

        /// <summary>
        /// Shows the Windows Security dialog with every credential provider the PC offers (password, smart card, Windows Hello).
        /// For a smart card Windows returns a marshaled certificate credential ("@@...") and the PIN; the Kerberos SSP then
        /// logs on with the certificate (PKINIT). Returns null when the user cancels.
        /// </summary>
        public static Creds Show(IntPtr owner, string message)
        {
            var info = new CREDUI_INFO { cbSize = Marshal.SizeOf(typeof(CREDUI_INFO)), hwndParent = owner,
                                         pszCaptionText = ADLens.Branding.Title, pszMessageText = message };
            uint package = 0; IntPtr outBuf; uint outSize; bool save = false;
            int rc = CredUIPromptForWindowsCredentials(ref info, 0, ref package, IntPtr.Zero, 0, out outBuf, out outSize, ref save, 0);
            if (rc == ERROR_CANCELLED) return null;
            if (rc != 0) throw new InvalidOperationException("The Windows Security dialog failed (error " + rc + ").");
            try
            {
                int u = 514, d = 256, p = 514;
                var user = new StringBuilder(u); var dom = new StringBuilder(d); var pass = new StringBuilder(p);
                if (!CredUnPackAuthenticationBuffer(CRED_PACK_PROTECTED_CREDENTIALS, outBuf, outSize, user, ref u, dom, ref d, pass, ref p))
                    throw new InvalidOperationException("Could not read the credential from the Windows Security dialog (error " + Marshal.GetLastWin32Error() + ").");
                var secure = new SecureString();
                for (int i = 0; i < pass.Length; i++) secure.AppendChar(pass[i]);
                secure.MakeReadOnly();
                for (int i = 0; i < pass.Length; i++) pass[i] = '\0';
                string name = user.ToString(), domain = dom.ToString();
                if (domain.Length == 0 && !name.StartsWith("@@"))
                {
                    var parts = Creds.SplitUser(name);
                    domain = parts[0]; name = parts[1];
                }
                return new Creds(domain, name, secure);
            }
            finally
            {
                if (outBuf != IntPtr.Zero) { for (int i = 0; i < outSize; i++) Marshal.WriteByte(outBuf, i, 0); CoTaskMemFree(outBuf); }
            }
        }
    }
}
