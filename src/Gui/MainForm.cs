// ADLens - MainForm.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
// Windows Forms front-end: Replication Time Machine, Switch Explorer, Forest overview, Decoders, About.
using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security;
using System.Threading.Tasks;
using System.Windows.Forms;
using ADLens.Core;
using ADLens.Live;

namespace ADLens.Gui
{
    /// <summary>ADInternals Hub tool palette, fonts, the ADLens logo (drawn with GDI+, no image files) and control factories.</summary>
    internal static class Theme
    {
        public static readonly Color Window = Color.FromArgb(246, 248, 250);
        public static readonly Color Line = Color.FromArgb(221, 227, 233);
        public static readonly Color Ink = Color.FromArgb(22, 34, 46);
        public static readonly Color Ink2 = Color.FromArgb(77, 93, 108);
        public static readonly Color Ink3 = Color.FromArgb(122, 138, 153);
        public static readonly Color Brand = Color.FromArgb(15, 108, 124);
        public static readonly Color Brand2 = Color.FromArgb(11, 58, 92);
        public static readonly Color BrandSoft = Color.FromArgb(227, 241, 243);
        public static readonly Color Amber = Color.FromArgb(245, 165, 36);
        public static readonly Color Red = Color.FromArgb(196, 43, 28);

        public static readonly Font Ui = UiFont(9f);
        public static readonly Font UiBold = UiFont(9f, FontStyle.Bold);
        public static readonly Font Big = UiFont(13f, FontStyle.Bold);
        public static readonly Font Title = UiFont(15f, FontStyle.Bold);
        public static readonly Font Mono = MonoFont(9.5f);

        public static Font UiFont(float size, FontStyle style = FontStyle.Regular)
        {
            try { return new Font("Segoe UI", size, style); } catch { return new Font(FontFamily.GenericSansSerif, size, style); }
        }

        public static Font MonoFont(float size)
        {
            foreach (var n in new[] { "Cascadia Mono", "Consolas" })
            {
                try { var f = new Font(n, size); if (f.Name == n) return f; f.Dispose(); } catch { }
            }
            return new Font(FontFamily.GenericMonospace, size);
        }

        public static GraphicsPath Rounded(RectangleF r, float radius)
        {
            var p = new GraphicsPath();
            float d = Math.Max(1f, Math.Min(radius * 2, Math.Min(r.Width, r.Height)));
            p.AddArc(r.X, r.Y, d, d, 180, 90);
            p.AddArc(r.Right - d, r.Y, d, d, 270, 90);
            p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            p.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
            p.CloseFigure();
            return p;
        }

        public static Bitmap Logo(int size)
        {
            var bmp = new Bitmap(size, size);
            using (var g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);
                DrawLogo(g, new RectangleF(0, 0, size, size));
            }
            return bmp;
        }

        /// <summary>The ADLens logo: a teal tile with a directory tree, one node seen through a lens (amber), and the lens handle.</summary>
        public static void DrawLogo(Graphics g, RectangleF box)
        {
            float k = box.Width / 64f;
            Func<float, float> X = v => box.X + v * k;
            Func<float, float> Y = v => box.Y + v * k;
            using (var path = Rounded(new RectangleF(X(2), Y(2), 60 * k, 60 * k), 15 * k))
            using (var br = new LinearGradientBrush(new PointF(X(2), Y(2)), new PointF(X(62), Y(62)), Color.FromArgb(20, 137, 155), Brand2))
                g.FillPath(br, path);
            using (var link = new Pen(Color.FromArgb(200, 255, 255, 255), 3f * k) { StartCap = LineCap.Round, EndCap = LineCap.Round })
            {
                g.DrawLine(link, X(19), Y(17), X(12), Y(33));
                g.DrawLine(link, X(19), Y(17), X(34), Y(31));
                g.DrawLine(link, X(12), Y(33), X(13), Y(47));
            }
            using (var w = new SolidBrush(Color.White)) g.FillEllipse(w, X(13.5f), Y(11.5f), 11 * k, 11 * k);
            using (var w = new SolidBrush(Color.FromArgb(215, 255, 255, 255)))
            {
                g.FillEllipse(w, X(7.5f), Y(28.5f), 9 * k, 9 * k);
                g.FillEllipse(w, X(9f), Y(43f), 8 * k, 8 * k);
            }
            using (var lens = new SolidBrush(Color.FromArgb(55, 255, 255, 255))) g.FillEllipse(lens, X(25), Y(22), 26 * k, 26 * k);
            using (var pen = new Pen(Color.White, 4f * k)) g.DrawEllipse(pen, X(25), Y(22), 26 * k, 26 * k);
            using (var a = new SolidBrush(Amber)) g.FillEllipse(a, X(32.5f), Y(29.5f), 11 * k, 11 * k);
            using (var pen = new Pen(Color.White, 5.5f * k) { StartCap = LineCap.Round, EndCap = LineCap.Round }) g.DrawLine(pen, X(47.5f), Y(44.5f), X(55), Y(52));
        }

        public static Color RiskBack(Risk r)
        {
            switch (r)
            {
                case Risk.High: return Color.FromArgb(253, 236, 234);
                case Risk.Medium: return Color.FromArgb(255, 243, 221);
                case Risk.Low: return Color.FromArgb(232, 241, 251);
                case Risk.Info: return Color.FromArgb(244, 246, 248);
                default: return Color.White;
            }
        }

        public static string RiskText(Risk r) { return r == Risk.None ? "OK" : r.ToString().ToUpperInvariant(); }

        public static ListView List(params string[] columns)
        {
            var lv = new ListView { View = View.Details, FullRowSelect = true, HideSelection = false, MultiSelect = false,
                                    Dock = DockStyle.Fill, Font = Ui, BorderStyle = BorderStyle.FixedSingle };
            foreach (var c in columns)
            {
                int bar = c.IndexOf('|');
                lv.Columns.Add(bar > 0 ? c.Substring(0, bar) : c, bar > 0 ? int.Parse(c.Substring(bar + 1)) : 120);
            }
            DoubleBuffer(lv);
            return lv;
        }

        public static ListViewItem Row(Risk risk, object tag, params string[] cells)
        {
            return new ListViewItem(cells) { BackColor = RiskBack(risk), Tag = tag };
        }

        public static Button Button(string text, EventHandler onClick, bool primary = false)
        {
            var b = new Button { Text = text, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, FlatStyle = FlatStyle.Flat,
                                 Font = UiBold, Padding = new Padding(8, 2, 8, 2), Margin = new Padding(3, 2, 3, 2), Cursor = Cursors.Hand,
                                 UseVisualStyleBackColor = false };
            if (primary)
            {
                b.BackColor = Amber; b.ForeColor = Color.FromArgb(29, 19, 0);
                b.FlatAppearance.BorderColor = Color.FromArgb(224, 149, 26);
                b.FlatAppearance.MouseOverBackColor = Color.FromArgb(255, 180, 58);
            }
            else
            {
                b.BackColor = Color.White; b.ForeColor = Ink;
                b.FlatAppearance.BorderColor = Line;
                b.FlatAppearance.MouseOverBackColor = Color.FromArgb(241, 245, 248);
            }
            b.Click += onClick;
            return b;
        }

        public static Label Label(string text, bool bold = false)
        {
            return new Label { Text = text, AutoSize = true, Font = bold ? UiBold : Ui, ForeColor = Ink, Margin = new Padding(6, 7, 2, 0) };
        }

        public static FlowLayoutPanel Toolbar()
        {
            return new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(6, 6, 6, 4), WrapContents = true, BackColor = Window };
        }

        /// <summary>A small card: caption on top, big value below.</summary>
        public static Label[] Card(FlowLayoutPanel host, string caption)
        {
            var p = new Panel { Width = 172, Height = 56, BackColor = Color.White, Margin = new Padding(4), BorderStyle = BorderStyle.FixedSingle };
            var k = new Label { Text = caption, Font = Ui, ForeColor = Ink3, Location = new Point(8, 5), AutoSize = true };
            var v = new Label { Text = "-", Font = Big, ForeColor = Brand2, Location = new Point(8, 23), AutoSize = true };
            p.Controls.Add(k); p.Controls.Add(v);
            host.Controls.Add(p);
            return new[] { k, v };
        }

        public static void DoubleBuffer(Control c)
        {
            var prop = typeof(Control).GetProperty("DoubleBuffered", BindingFlags.Instance | BindingFlags.NonPublic);
            if (prop != null) prop.SetValue(c, true, null);
        }

        /// <summary>Sizes columns from the measured text (header and up to 400 rows), so it also works before the tab is shown.</summary>
        public static void FitColumns(ListView lv, int lastMin = 200)
        {
            if (lv.Columns.Count == 0) return;
            lv.BeginUpdate();
            int used = 0;
            for (int i = 0; i < lv.Columns.Count; i++)
            {
                int w = TextRenderer.MeasureText(lv.Columns[i].Text, UiBold).Width + 20;
                int n = 0;
                foreach (ListViewItem it in lv.Items)
                {
                    if (++n > 400) break;
                    if (i < it.SubItems.Count) w = Math.Max(w, TextRenderer.MeasureText(it.SubItems[i].Text, lv.Font).Width + 16);
                }
                lv.Columns[i].Width = Math.Min(560, w);
                if (i < lv.Columns.Count - 1) used += lv.Columns[i].Width;
            }
            var last = lv.Columns[lv.Columns.Count - 1];
            int room = lv.ClientSize.Width - used - 4;
            last.Width = Math.Max(Math.Max(last.Width, lastMin), room);
            lv.EndUpdate();
        }
    }

    internal interface IHelpPage { void ShowHelp(); }

    /// <summary>
    /// Main window: header (logo, connection, account), one tab per tool, the "How it works" panel and a status bar.
    /// Everything reads with the current logon unless an account is chosen with "Account..." (no runas).
    /// </summary>
    internal sealed class MainForm : Form
    {
        private readonly TextBox _server;
        private readonly Label _account;
        private readonly Label _explainTitle;
        private readonly TextBox _explainBody;
        private readonly TextBox _explainCmd;
        private readonly ToolStripStatusLabel _status;
        private readonly ToolStripProgressBar _progress;
        private readonly TabControl _tabs;
        private readonly RiskPage _risk;
        private readonly ExposurePage _exposure;
        private readonly MetaPage _meta;
        private readonly SwitchPage _switch;
        private readonly ForestPage _forest;
        private readonly DecodePage _decode;

        public Creds Creds { get; private set; }
        public string Server { get { var s = _server.Text.Trim(); return s.Length == 0 ? null : s; } }

        public MainForm()
        {
            Text = Branding.Title + " " + Branding.Version;
            Font = Theme.Ui;
            BackColor = Theme.Window;
            Size = new Size(1320, 880);
            MinimumSize = new Size(980, 660);
            StartPosition = FormStartPosition.CenterScreen;
            AutoScaleMode = AutoScaleMode.Font;
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }

            // ---- header: logo, product, connection ----
            var header = new Panel { Dock = DockStyle.Top, Height = 70, BackColor = Theme.Brand2 };
            Theme.DoubleBuffer(header);
            header.Paint += (s, e) =>
            {
                e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
                using (var br = new LinearGradientBrush(header.ClientRectangle, Theme.Brand2, Theme.Brand, 0f)) e.Graphics.FillRectangle(br, header.ClientRectangle);
                Theme.DrawLogo(e.Graphics, new RectangleF(14, 9, 52, 52));
            };
            var title = new Label { Text = Branding.Title, Font = Theme.Title, ForeColor = Color.White, AutoSize = true, Location = new Point(76, 10), BackColor = Color.Transparent };
            var sub = new Label { Text = "See inside Active Directory, safely  ·  read-only  ·  no runas, no elevation  ·  " + Branding.Team,
                                  ForeColor = Color.FromArgb(200, 225, 235), AutoSize = true, Location = new Point(78, 42), BackColor = Color.Transparent };
            var conn = new FlowLayoutPanel { Dock = DockStyle.Right, AutoSize = true, BackColor = Color.Transparent, Padding = new Padding(0, 20, 12, 0), WrapContents = false };
            conn.Controls.Add(new Label { Text = "Domain controller:", ForeColor = Color.White, AutoSize = true, Margin = new Padding(3, 6, 3, 0) });
            _server = new TextBox { Width = 190, Font = Theme.Ui };
            new ToolTip().SetToolTip(_server, "Leave empty: Windows picks a DC of your domain (DC Locator).\nType a DNS name, not an IP address: Kerberos needs the name (Protected Users / PAW accounts cannot use NTLM).");
            conn.Controls.Add(_server);
            conn.Controls.Add(Theme.Button("Account...", OnAccount));
            _account = new Label { ForeColor = Color.FromArgb(255, 214, 140), AutoSize = true, Margin = new Padding(6, 6, 3, 0) };
            conn.Controls.Add(_account);
            header.Controls.Add(conn); header.Controls.Add(title); header.Controls.Add(sub);
            UpdateAccountLabel();

            // ---- "How it works" panel ----
            var explain = new Panel { Dock = DockStyle.Bottom, Height = 150, BackColor = Theme.BrandSoft, Padding = new Padding(10, 6, 10, 6) };
            _explainTitle = new Label { Dock = DockStyle.Top, Height = 20, Font = Theme.UiBold, ForeColor = Theme.Brand, Text = "How it works" };
            _explainBody = new TextBox { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, BorderStyle = BorderStyle.None,
                                         BackColor = Theme.BrandSoft, ForeColor = Theme.Ink, ScrollBars = ScrollBars.Vertical, Font = Theme.Ui };
            var cmdRow = new Panel { Dock = DockStyle.Bottom, Height = 28 };
            var cmdLabel = new Label { Text = "Check it yourself:", Dock = DockStyle.Left, Width = 116, TextAlign = ContentAlignment.MiddleLeft, Font = Theme.UiBold, ForeColor = Theme.Brand2 };
            _explainCmd = new TextBox { Dock = DockStyle.Fill, ReadOnly = true, Font = Theme.Mono, BackColor = Color.White };
            var copy = Theme.Button("Copy", (s, e) => { if (_explainCmd.Text.Length > 0) Clipboard.SetText(_explainCmd.Text); Status("Command copied to the clipboard."); });
            copy.Dock = DockStyle.Right;
            cmdRow.Controls.Add(_explainCmd); cmdRow.Controls.Add(cmdLabel); cmdRow.Controls.Add(copy);
            explain.Controls.Add(_explainBody); explain.Controls.Add(cmdRow); explain.Controls.Add(_explainTitle);
            var splitter = new Splitter { Dock = DockStyle.Bottom, Height = 4, BackColor = Theme.Line };

            // ---- status bar ----
            var strip = new StatusStrip { BackColor = Color.White };
            _status = new ToolStripStatusLabel { Spring = true, TextAlign = ContentAlignment.MiddleLeft, Text = "Ready. Nothing is ever written to Active Directory." };
            _progress = new ToolStripProgressBar { Style = ProgressBarStyle.Marquee, Visible = false, Width = 140 };
            var site = new ToolStripStatusLabel { Text = Branding.Website.Replace("https://", "").TrimEnd('/') + "  ·  v" + Branding.Version, ForeColor = Theme.Ink3 };
            strip.Items.Add(_status); strip.Items.Add(_progress); strip.Items.Add(site);

            // ---- tabs ----
            _tabs = new TabControl { Dock = DockStyle.Fill, Font = Theme.UiBold, Padding = new Point(14, 5) };
            _risk = new RiskPage(this); _meta = new MetaPage(this); _switch = new SwitchPage(this); _forest = new ForestPage(this); _decode = new DecodePage(this);
            _exposure = new ExposurePage(this);
            AddTab("Risk Scan", _risk);
            AddTab("Attribute Exposure", _exposure);
            AddTab("Replication Time Machine", _meta);
            AddTab("Switch Explorer (dSHeuristics)", _switch);
            AddTab("Forest overview", _forest);
            AddTab("Decoders", _decode);
            AddTab("About", new AboutPage(this));
            _tabs.SelectedIndexChanged += (s, e) => ShowPageHelp();

            Controls.Add(_tabs); Controls.Add(splitter); Controls.Add(explain); Controls.Add(header); Controls.Add(strip);
            Shown += (s, e) => ShowPageHelp();
        }

        private void AddTab(string text, Control page)
        {
            page.Dock = DockStyle.Fill;
            page.Font = Theme.Ui;
            var tp = new TabPage(text) { BackColor = Theme.Window, Padding = new Padding(4) };
            tp.Controls.Add(page);
            _tabs.TabPages.Add(tp);
        }

        private void ShowPageHelp()
        {
            var page = _tabs.SelectedTab == null ? null : _tabs.SelectedTab.Controls.OfType<IHelpPage>().FirstOrDefault();
            if (page != null) page.ShowHelp();
        }

        public void Explain(string title, string body, string command = null)
        {
            _explainTitle.Text = title;
            _explainBody.Text = (body ?? "").Replace("\r\n", "\n").Replace("\n", Environment.NewLine);
            _explainCmd.Text = command ?? "";
        }

        public void Status(string text) { _status.Text = text; }

        /// <summary>Runs slow work (LDAP, event log) on a background thread so the window stays responsive.</summary>
        public async Task<T> Run<T>(string busyText, Func<T> work)
        {
            UseWaitCursor = true; _progress.Visible = true; _status.Text = busyText;
            try { return await Task.Run(work); }
            finally { UseWaitCursor = false; _progress.Visible = false; }
        }

        public void ShowError(Exception ex)
        {
            while (ex is AggregateException && ex.InnerException != null) ex = ex.InnerException;
            string msg = ex.Message;
            if (ex.GetType().Name == "LdapException")
                msg = "LDAP connection failed: " + ex.Message + "\n\nCheck that this PC is domain-joined, type the DC's DNS name (not an IP - Kerberos-only accounts such as Protected Users cannot use NTLM), or choose another account with 'Account...'.";
            else if (ex is UnauthorizedAccessException) msg = "Access denied: " + ex.Message;
            _status.Text = "Error: " + ex.Message;
            MessageBox.Show(this, msg, Branding.Title, MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }

        private void OnAccount(object sender, EventArgs e)
        {
            using (var dlg = new CredentialDialog(Creds))
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                Creds = dlg.Result;
                UpdateAccountLabel();
                Status(Creds == null ? "Using your own logon." : "Using " + Creds.Display + " for LDAP and event log reads.");
            }
        }

        private void UpdateAccountLabel()
        {
            _account.Text = Creds == null ? "as " + Environment.UserDomainName + "\\" + Environment.UserName : "as " + Creds.Display;
        }

        public LdapSession Open() { return new LdapSession(Server, Creds); }

        /// <summary>/demo: fill every page with the built-in lab sample.</summary>
        public void LoadDemo()
        {
            _risk.LoadDemo(); _exposure.LoadDemo(); _meta.LoadDemo(); _switch.LoadDemo(); _forest.LoadDemo(); _decode.LoadDemo();
            Text = Branding.Title + " " + Branding.Version + "  (demo data)";
            Status("Demo data from a lab forest. Nothing was read from your network.");
        }

        /// <summary>/demo /snap:folder - saves a PNG of every tab (used for the README screenshots).</summary>
        public void SaveScreenshots(string folder)
        {
            Directory.CreateDirectory(folder);
            TopMost = true; Activate();
            string[] names = { "1-risk-scan", "7-attribute-exposure", "2-time-machine", "3-switch-explorer", "4-forest", "5-decoders", "6-about" };
            for (int i = 0; i < _tabs.TabCount && i < names.Length; i++)
            {
                _tabs.SelectedIndex = i;
                if (i == 0) _risk.SelectFirst();
                if (i == 1) _exposure.SelectFirst();
                if (i == 2) _meta.SelectFirstRisky();
                Application.DoEvents(); Refresh(); System.Threading.Thread.Sleep(200); Application.DoEvents();
                Rectangle area = Bounds;
                using (var bmp = new Bitmap(area.Width, area.Height))
                {
                    using (var g = Graphics.FromImage(bmp)) g.CopyFromScreen(area.Location, Point.Empty, area.Size);
                    bmp.Save(Path.Combine(folder, "adlens-" + names[i] + ".png"), System.Drawing.Imaging.ImageFormat.Png);
                }
            }
        }
    }

    /// <summary>Asks for another account inside the tool, so runas is never needed.</summary>
    internal sealed class CredentialDialog : Form
    {
        private readonly TextBox _user = new TextBox { Width = 260 };
        private readonly TextBox _pass = new TextBox { Width = 260, UseSystemPasswordChar = true };
        public Creds Result { get; private set; }

        public CredentialDialog(Creds current)
        {
            Text = Branding.Title + " - use another account"; Font = Theme.Ui; FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false; MinimizeBox = false; StartPosition = FormStartPosition.CenterParent;
            ClientSize = new Size(430, 222); AutoScaleMode = AutoScaleMode.Font; BackColor = Color.White;
            Controls.Add(new Label { Text = "ADLens will use this account for LDAP and event log reads. No runas, no elevation.\nSmart-card-only admin (PAW)? Use the smart card button below - no password needed.",
                                     Location = new Point(14, 12), AutoSize = true, ForeColor = Theme.Ink2 });
            Controls.Add(new Label { Text = "Account:", Location = new Point(14, 64), AutoSize = true });
            _user.Location = new Point(110, 61); _user.Text = current == null ? Environment.UserDomainName + "\\" : current.Display;
            Controls.Add(_user);
            Controls.Add(new Label { Text = "Password:", Location = new Point(14, 98), AutoSize = true });
            _pass.Location = new Point(110, 95);
            Controls.Add(_pass);
            var card = new Button { Text = "Smart card / Windows Hello...", Location = new Point(110, 178), AutoSize = true };
            card.Click += (s, e) =>
            {
                try
                {
                    var c = CredPrompt.Show(Handle, "Choose the account ADLens should use (password, smart card + PIN, or Windows Hello). Nothing is stored.");
                    if (c == null) return;
                    Result = c; DialogResult = DialogResult.OK; Close();
                }
                catch (Exception ex) { MessageBox.Show(this, ex.Message, Branding.Title); }
            };
            Controls.Add(card);
            var ok = new Button { Text = "Use account", Location = new Point(110, 144), AutoSize = true, DialogResult = DialogResult.OK };
            var mine = new Button { Text = "Use my logon", Location = new Point(215, 144), AutoSize = true, DialogResult = DialogResult.OK };
            var cancel = new Button { Text = "Cancel", Location = new Point(325, 144), AutoSize = true, DialogResult = DialogResult.Cancel };
            ok.Click += (s, e) =>
            {
                string u = _user.Text.Trim();
                if (u.Length == 0 || u.EndsWith("\\")) { DialogResult = DialogResult.None; MessageBox.Show(this, "Type the account as DOMAIN\\name or name@domain."); return; }
                var parts = Creds.SplitUser(u);
                var ss = new SecureString();
                foreach (char c in _pass.Text) ss.AppendChar(c);
                ss.MakeReadOnly();
                _pass.Text = "";
                Result = new Creds(parts[0], parts[1], ss);
            };
            mine.Click += (s, e) => { Result = null; };
            Controls.Add(ok); Controls.Add(mine); Controls.Add(cancel);
            AcceptButton = ok; CancelButton = cancel;
            Shown += (s, e) => { if (current != null) _pass.Focus(); };
        }
    }
}
