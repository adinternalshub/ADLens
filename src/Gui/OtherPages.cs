// ADLens - OtherPages.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
// Switch Explorer, Forest overview, Decoders and About pages.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using ADLens.Core;
using ADLens.Live;

namespace ADLens.Gui
{
    // =====================================================================================================================
    /// <summary>Switch Explorer: decodes every dSHeuristics position and builds safe change plans (never writes).</summary>
    internal sealed class SwitchPage : UserControl, IHelpPage
    {
        private readonly MainForm _f;
        private readonly TextBox _value = new TextBox { Width = 340, Font = Theme.Mono };
        private readonly Label _ruler = new Label { AutoSize = true, Font = Theme.Mono, ForeColor = Theme.Ink3, Margin = new Padding(6, 7, 2, 0) };
        private readonly Label _findings = new Label { AutoSize = true, Font = Theme.UiBold, Margin = new Padding(8, 7, 2, 0) };
        private readonly ListView _list = Theme.List("Pos|55", "Switch|320", "Value|60", "Meaning|560", "Risk|65");
        private readonly ComboBox _newVal = new ComboBox { Width = 70, DropDownStyle = ComboBoxStyle.DropDown, Font = Theme.Mono };
        private readonly Label _planFor = new Label { AutoSize = true, Font = Theme.UiBold, Margin = new Padding(6, 7, 2, 0), Text = "Select a switch above." };
        private readonly TextBox _planNew = new TextBox { Width = 330, ReadOnly = true, Font = Theme.Mono, BackColor = Color.White };
        private readonly TextBox _apply = new TextBox { Dock = DockStyle.Fill, ReadOnly = true, Font = Theme.Mono, BackColor = Color.White };
        private readonly TextBox _rollback = new TextBox { Dock = DockStyle.Fill, ReadOnly = true, Font = Theme.Mono, BackColor = Color.White };
        private readonly Label _warn = new Label { Dock = DockStyle.Fill, ForeColor = Color.FromArgb(138, 86, 0) };
        private string _current;

        public SwitchPage(MainForm f)
        {
            _f = f;
            var bar = Theme.Toolbar();
            bar.Controls.Add(Theme.Button("Read from forest", OnRead, true));
            bar.Controls.Add(Theme.Label("or paste a value:"));
            bar.Controls.Add(_value);
            bar.Controls.Add(Theme.Button("Decode", (s, e) => Decode(_value.Text.Trim())));
            bar.Controls.Add(_ruler);
            bar.Controls.Add(_findings);
            _value.KeyDown += (s, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; Decode(_value.Text.Trim()); } };

            var plan = new GroupBox { Text = "Change plan (ADLens never writes - review and run the command yourself)", Dock = DockStyle.Bottom, Height = 168, Font = Theme.UiBold, Padding = new Padding(8) };
            var t = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 3, RowCount = 4, Font = Theme.Ui };
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 110)); t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100)); t.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 80));
            for (int i = 0; i < 4; i++) t.RowStyles.Add(new RowStyle(SizeType.Absolute, 32));
            var row0 = new FlowLayoutPanel { Dock = DockStyle.Fill, WrapContents = false };
            row0.Controls.Add(_planFor); row0.Controls.Add(Theme.Label("new value:")); row0.Controls.Add(_newVal);
            row0.Controls.Add(Theme.Button("Build plan", OnPlan, true)); row0.Controls.Add(Theme.Label("result:")); row0.Controls.Add(_planNew);
            t.Controls.Add(Theme.Label("Switch:", true), 0, 0); t.Controls.Add(row0, 1, 0); t.SetColumnSpan(row0, 2);
            t.Controls.Add(Theme.Label("Apply:", true), 0, 1); t.Controls.Add(_apply, 1, 1); t.Controls.Add(CopyBtn(_apply), 2, 1);
            t.Controls.Add(Theme.Label("Rollback:", true), 0, 2); t.Controls.Add(_rollback, 1, 2); t.Controls.Add(CopyBtn(_rollback), 2, 2);
            t.Controls.Add(Theme.Label("Notes:", true), 0, 3); t.Controls.Add(_warn, 1, 3); t.SetColumnSpan(_warn, 2);
            plan.Controls.Add(t);

            _list.SelectedIndexChanged += OnSelect;
            Controls.Add(_list); Controls.Add(plan); Controls.Add(bar);
            Decode(null);
        }

        private Button CopyBtn(TextBox box)
        {
            return Theme.Button("Copy", (s, e) => { if (box.Text.Length > 0) { Clipboard.SetText(box.Text); _f.Status("Copied."); } });
        }

        public void ShowHelp()
        {
            _f.Explain("Switch Explorer: dSHeuristics",
                "dSHeuristics is one Unicode string on " + DsHeuristics.Location + ". Each character position is an independent forest-wide switch " +
                "(anonymous LDAP, List Object mode, AdminSDHolder exclusions, UPN/SPN uniqueness, Windows Server 2025 confidential-attribute encryption...). " +
                "Every 10th character is a check digit (1, 2, 3) that DCs verify on write; a missing character means '0'.\n" +
                "Select a switch to see what it does. 'Build plan' creates the new string - keeping every other character - plus the apply and rollback commands.",
                "Get-ADObject \"CN=Directory Service,CN=Windows NT,CN=Services,$((Get-ADRootDSE).configurationNamingContext)\" -Properties dSHeuristics");
        }

        public void LoadDemo() { _value.Text = Demo.DsHeuristicsValue; Decode(Demo.DsHeuristicsValue); }

        private async void OnRead(object sender, EventArgs e)
        {
            try
            {
                string server = _f.Server; var creds = _f.Creds;
                var v = await _f.Run("Reading dSHeuristics...", () => { using (var l = new LdapSession(server, creds)) return ForestReader.Read(l).DsHeuristics; });
                _value.Text = v ?? "";
                Decode(v);
                _f.Status(v == null ? "dSHeuristics is not set: every switch is at its default." : "dSHeuristics read: " + v);
            }
            catch (Exception ex) { _f.ShowError(ex); }
        }

        private void Decode(string value)
        {
            _current = string.IsNullOrEmpty(value) ? null : value;
            var rep = DsHeuristics.Decode(_current);
            _ruler.Text = _current == null ? "" : Ruler(_current.Length);
            _list.BeginUpdate(); _list.Items.Clear();
            foreach (var s in rep.Slots)
            {
                var it = Theme.Row(s.Risk, s, s.Positions, s.Name, s.RawValue ?? "-", s.Meaning, Theme.RiskText(s.Risk));
                if (!s.IsSet) it.ForeColor = Theme.Ink3;
                _list.Items.Add(it);
            }
            foreach (var u in rep.UnknownPositions) _list.Items.Add(Theme.Row(Risk.Info, null, "?", "(unknown position)", "", u, "INFO"));
            _list.EndUpdate();
            Theme.FitColumns(_list, 80);
            int high = rep.NonDefault.Count(x => x.Risk == Risk.High), med = rep.NonDefault.Count(x => x.Risk == Risk.Medium);
            _findings.Text = rep.ValidationErrors.Count > 0 ? "INVALID: " + rep.ValidationErrors[0]
                : rep.NonDefault.Count == 0 ? "No findings: every switch is at a default or low-impact value."
                : rep.NonDefault.Count + " non-default switch(es): " + high + " high, " + med + " medium.";
            _findings.ForeColor = rep.ValidationErrors.Count > 0 || high > 0 ? Theme.Red : med > 0 ? Color.FromArgb(138, 86, 0) : Color.FromArgb(16, 124, 65);
        }

        private static string Ruler(int length)
        {
            var c = new char[length];
            for (int i = 0; i < length; i++) c[i] = (i + 1) % 10 == 0 ? (char)('0' + ((i + 1) / 10) % 10) : (i + 1) % 5 == 0 ? '+' : '.';
            return "ruler " + new string(c);
        }

        private void OnSelect(object sender, EventArgs e)
        {
            if (_list.SelectedItems.Count == 0) return;
            var slot = _list.SelectedItems[0].Tag as HeuristicSlot;
            if (slot == null) return;
            var d = DsHeuristics.Find(slot.Name);
            var samples = d.Length == 2 ? new[] { "00", "01", "02" } : new[] { "0", "1", "2", "3" };
            var kb = Knowledge.ForSwitch(d.Position);
            _f.Explain("Position " + d.Positions + ": " + d.Name,
                (kb != null ? Knowledge.Format(kb) + "\n" : d.Summary + "\n") + "Now: " + slot.Meaning + "\nDefault: " + d.Interpret(null).Meaning + "\nReference: " + d.Reference +
                (d.IsCheckChar ? "" : "\nExample values:  " + string.Join("   |   ", samples.Select(x => "'" + x + "' " + d.Interpret(x).Meaning))),
                "Get-ADObject \"CN=Directory Service,CN=Windows NT,CN=Services,$((Get-ADRootDSE).configurationNamingContext)\" -Properties dSHeuristics");
            _planFor.Text = d.IsCheckChar ? d.Name + " (set automatically)" : "pos " + d.Positions + " " + d.Name;
            _newVal.Items.Clear(); if (!d.IsCheckChar) _newVal.Items.AddRange(samples);
            _newVal.Text = d.IsCheckChar ? "" : (slot.RawValue == null || slot.RawValue.StartsWith("0") ? samples[d.Length == 2 ? 1 : 1] : samples[0]);
            _newVal.Enabled = !d.IsCheckChar;
        }

        private void OnPlan(object sender, EventArgs e)
        {
            if (_list.SelectedItems.Count == 0 || !(_list.SelectedItems[0].Tag is HeuristicSlot)) { MessageBox.Show(this, "Select a switch in the list first."); return; }
            var slot = (HeuristicSlot)_list.SelectedItems[0].Tag;
            try
            {
                var p = DsHeuristics.Plan(_current, slot.Name, _newVal.Text);
                _planNew.Text = p.NewValue;
                _apply.Text = p.ApplyCommand;
                _rollback.Text = p.RollbackCommand;
                _warn.Text = string.Join("  ", p.Warnings);
                _f.Explain("Plan: " + p.Setting + " '" + p.OldSettingValue + "' -> '" + p.NewSettingValue + "'",
                    "Effect: " + p.NewMeaning.Meaning + "\nCurrent value: " + (p.OldValue ?? "(not set)") + "\nNew value:     " + p.NewValue +
                    "\nEvery other character is kept, missing positions are filled with '0' and the check characters are set. " +
                    "Run the command as an Enterprise Admin, in a lab first.", p.ApplyCommand);
            }
            catch (Exception ex) { MessageBox.Show(this, ex.Message, Branding.Title, MessageBoxButtons.OK, MessageBoxIcon.Information); }
        }
    }

    // =====================================================================================================================
    /// <summary>Forest overview: levels, schema, lifetimes, optional features, LDAP policy and dSHeuristics findings.</summary>
    internal sealed class ForestPage : UserControl, IHelpPage
    {
        private readonly MainForm _f;
        private readonly ListView _list = Theme.List("Setting|300", "Value|320", "Risk|65");
        private readonly Label[] _cForest, _cDomain, _cSchema, _cTomb, _cFind;
        private ForestSnapshot _snap;

        public ForestPage(MainForm f)
        {
            _f = f;
            var bar = Theme.Toolbar();
            bar.Controls.Add(Theme.Button("Read forest", OnRead, true));
            bar.Controls.Add(Theme.Button("Load snapshot...", OnLoad));
            bar.Controls.Add(Theme.Button("Save snapshot...", OnSave));
            bar.Controls.Add(Theme.Button("Export HTML report...", OnHtml));
            var cards = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(4), BackColor = Theme.Window };
            _cForest = Theme.Card(cards, "Forest functional level");
            _cDomain = Theme.Card(cards, "Domain functional level");
            _cSchema = Theme.Card(cards, "Schema version");
            _cTomb = Theme.Card(cards, "Tombstone lifetime");
            _cFind = Theme.Card(cards, "Medium / High findings");
            _list.ShowGroups = true;
            _list.SelectedIndexChanged += (s, e) =>
            {
                if (_list.SelectedItems.Count == 0) return;
                var fact = (ForestFact)_list.SelectedItems[0].Tag;
                _f.Explain(fact.Name, fact.Value + "\n" + fact.Explain, "Get-ADForest | Select ForestMode,SchemaMaster; Get-ADOptionalFeature -Filter * | Select Name,EnabledScopes");
            };
            Controls.Add(_list); Controls.Add(cards); Controls.Add(bar);
        }

        public void ShowHelp()
        {
            _f.Explain("Forest overview",
                "One screen with the facts that decide what your forest can do: functional levels (rootDSE), schema version (objectVersion on the schema head), " +
                "tombstone and deleted-object lifetimes, optional features such as Recycle Bin and PAM, the Default Query Policy limits and dSHeuristics findings. " +
                "Everything is read with LDAP search requests only. A schema version above 91 is reported as newer than Windows Server 2025 (a preview build?).",
                "Get-ADForest | Select ForestMode,SchemaMaster");
        }

        public void LoadDemo() { Show(Demo.Forest()); }

        private async void OnRead(object sender, EventArgs e)
        {
            try
            {
                string server = _f.Server; var creds = _f.Creds;
                Show(await _f.Run("Reading forest facts...", () => { using (var l = new LdapSession(server, creds)) return ForestReader.Read(l); }));
                _f.Status("Forest read from " + _snap.DcName + ". Read-only; nothing was changed.");
            }
            catch (Exception ex) { _f.ShowError(ex); }
        }

        private void Show(ForestSnapshot s)
        {
            _snap = s;
            var facts = ForestInterpreter.Interpret(s);
            _cForest[1].Text = ForestInterpreter.FunctionalLevelName(s.ForestFunctionality).Replace("Windows Server ", "WS ");
            _cDomain[1].Text = ForestInterpreter.FunctionalLevelName(s.DomainFunctionality).Replace("Windows Server ", "WS ");
            _cSchema[1].Text = s.SchemaObjectVersion == null ? "-" : s.SchemaObjectVersion.ToString();
            _cTomb[1].Text = s.TombstoneLifetime == null ? "60 (default)" : s.TombstoneLifetime + " days";
            int risky = facts.Count(x => x.Risk >= Risk.Medium);
            _cFind[1].Text = risky.ToString(); _cFind[1].ForeColor = risky > 0 ? Theme.Red : Theme.Brand2;
            _list.BeginUpdate(); _list.Items.Clear(); _list.Groups.Clear();
            foreach (var g in facts.GroupBy(x => x.Area))
            {
                var grp = new ListViewGroup(g.Key, g.Key);
                _list.Groups.Add(grp);
                foreach (var fact in g) { var it = Theme.Row(fact.Risk, fact, fact.Name, fact.Value, Theme.RiskText(fact.Risk)); it.Group = grp; _list.Items.Add(it); }
            }
            _list.EndUpdate();
            Theme.FitColumns(_list, 80);
        }

        private void OnLoad(object sender, EventArgs e)
        {
            using (var dlg = new OpenFileDialog { Filter = "ADLens forest snapshot (*.json)|*.json" })
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                try { Show(new JavaScriptSerializer().Deserialize<ForestSnapshot>(File.ReadAllText(dlg.FileName))); }
                catch (Exception ex) { _f.ShowError(ex); }
            }
        }

        private void OnSave(object sender, EventArgs e)
        {
            if (_snap == null) { MessageBox.Show(this, "Read the forest first."); return; }
            using (var dlg = new SaveFileDialog { Filter = "ADLens forest snapshot (*.json)|*.json", FileName = "forest-snapshot.json" })
                if (dlg.ShowDialog(this) == DialogResult.OK) { File.WriteAllText(dlg.FileName, new JavaScriptSerializer().Serialize(_snap)); _f.Status("Saved " + dlg.FileName); }
        }

        private void OnHtml(object sender, EventArgs e)
        {
            if (_snap == null) { MessageBox.Show(this, "Read the forest first."); return; }
            using (var dlg = new SaveFileDialog { Filter = "HTML report (*.html)|*.html", FileName = "forest-report.html" })
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                File.WriteAllText(dlg.FileName, HtmlReport.Forest(_snap, ForestInterpreter.Interpret(_snap), Branding.Version, DateTime.UtcNow));
                _f.Status("Report written to " + dlg.FileName);
                try { Process.Start(dlg.FileName); } catch { }
            }
        }
    }

    // =====================================================================================================================
    /// <summary>Decoders: type a number to see its flags, or tick flags to build the number. Also AD time values.</summary>
    internal sealed class DecodePage : UserControl, IHelpPage
    {
        private readonly MainForm _f;
        private readonly ComboBox _decoder = new ComboBox { Width = 380, DropDownStyle = ComboBoxStyle.DropDownList };
        private readonly TextBox _input = new TextBox { Width = 380, Font = Theme.MonoFont(14f) };
        private readonly Label _out = new Label { AutoSize = true, Font = Theme.Mono, ForeColor = Theme.Ink, Margin = new Padding(3, 8, 3, 3) };
        private readonly ComboBox _timeAttr = new ComboBox { Width = 380, DropDownStyle = ComboBoxStyle.DropDownList };
        private readonly CheckedListBox _bits = new CheckedListBox { Dock = DockStyle.Fill, CheckOnClick = true, Font = Theme.Mono, IntegralHeight = false, BorderStyle = BorderStyle.FixedSingle };
        private readonly TextBox _filters = new TextBox { Dock = DockStyle.Bottom, Height = 90, Multiline = true, ReadOnly = true, Font = Theme.Mono, BackColor = Color.White, ScrollBars = ScrollBars.Vertical };
        private readonly Label _timeLbl;
        private bool _sync;

        public DecodePage(MainForm f)
        {
            _f = f;
            var left = new FlowLayoutPanel { Dock = DockStyle.Left, Width = 410, FlowDirection = FlowDirection.TopDown, WrapContents = false, Padding = new Padding(10), BackColor = Theme.Window };
            left.Controls.Add(Theme.Label("Decoder", true));
            foreach (var s in FlagCatalog.All) _decoder.Items.Add(s.Title + "  (" + s.Attribute + ")");
            _decoder.Items.Add("AD time value (FILETIME, interval, Generalized Time, date)");
            left.Controls.Add(_decoder);
            left.Controls.Add(Theme.Label("Value  (decimal, 0x hex, or negative 32-bit)", true));
            left.Controls.Add(_input);
            _timeLbl = Theme.Label("Attribute (for the exact meaning of 0 and notes)", true);
            left.Controls.Add(_timeLbl);
            _timeAttr.Items.AddRange(new object[] { "(none)", "pwdLastSet", "lastLogonTimestamp", "lastLogon", "accountExpires", "lockoutTime", "badPasswordTime",
                                                    "maxPwdAge", "minPwdAge", "lockoutDuration", "lockOutObservationWindow", "whenChanged", "whenCreated" });
            _timeAttr.SelectedIndex = 0;
            left.Controls.Add(_timeAttr);
            left.Controls.Add(_out);

            var right = new Panel { Dock = DockStyle.Fill, Padding = new Padding(6) };
            var hint = new Label { Dock = DockStyle.Top, Height = 22, Text = "Tick or untick flags to build the number - the value on the left follows.", ForeColor = Theme.Ink2 };
            right.Controls.Add(_bits); right.Controls.Add(_filters); right.Controls.Add(hint);

            _decoder.SelectedIndexChanged += (s, e) => OnDecoderChanged();
            _input.TextChanged += (s, e) => { if (!_sync) Recalc(); };
            _timeAttr.SelectedIndexChanged += (s, e) => Recalc();
            _bits.ItemCheck += (s, e) => { if (_sync || !_bits.IsHandleCreated) return; _bits.BeginInvoke(new Action(FromChecks)); };
            _bits.SelectedIndexChanged += (s, e) =>
            {
                var set = CurrentSet(); if (set == null || _bits.SelectedIndex < 0) return;
                var b = set.Bits[_bits.SelectedIndex];
                var kb = Knowledge.ForFlag(set.Id, b.Name);
                _f.Explain(b.Name + "  (" + b.Hex + ")  -  risk " + Theme.RiskText(b.Risk),
                           (kb != null ? Knowledge.Format(kb) : b.Meaning + (b.Note == null ? "" : "\n" + b.Note)) +
                           "\nFind every object with this bit:  " + ValueParser.BitAndFilter(set.Attribute, b.Value), set.NativeCommand);
            };
            Controls.Add(right); Controls.Add(left);
            _decoder.SelectedIndex = 0;
            _input.Text = "66048";
        }

        public void ShowHelp()
        {
            var set = CurrentSet();
            if (set != null) _f.Explain(set.Title, set.Explain, set.NativeCommand);
            else _f.Explain("AD time values", "Windows stores most AD timestamps as FILETIME: a 64-bit count of 100-nanosecond intervals since 1 January 1601 UTC. " +
                            "Policy durations are negative numbers of the same unit. whenCreated/whenChanged use LDAP Generalized Time (yyyyMMddHHmmss.0Z). " +
                            "Type a date to get the FILETIME for an LDAP filter.", "w32tm /ntte <value>");
        }

        public void LoadDemo() { _decoder.SelectedIndex = 0; _input.Text = "4260352"; }

        private FlagSet CurrentSet() { return _decoder.SelectedIndex >= 0 && _decoder.SelectedIndex < FlagCatalog.All.Length ? FlagCatalog.All[_decoder.SelectedIndex] : null; }

        private void OnDecoderChanged()
        {
            var set = CurrentSet();
            _bits.Visible = _filters.Visible = set != null;
            _timeAttr.Visible = _timeLbl.Visible = set == null;
            _bits.Items.Clear();
            if (set != null) foreach (var b in set.Bits) _bits.Items.Add(("0x" + b.Value.ToString("X8")) + "  " + ("[" + Theme.RiskText(b.Risk) + "]").PadRight(8) + " " + b.Name.PadRight(36) + " " + b.Meaning);
            _sync = true; _input.Text = set == null ? DateTime.UtcNow.ToString("yyyy-MM-dd") : "0"; _sync = false;
            Recalc(); ShowHelp();
        }

        private void Recalc()
        {
            var set = CurrentSet();
            string text = _input.Text.Trim();
            if (set == null)
            {
                try
                {
                    var r = AdTime.Decode(text, _timeAttr.SelectedIndex > 0 ? (string)_timeAttr.SelectedItem : null);
                    _out.Text = "Format:   " + r.Kind + (r.Utc != null ? "\nUTC:      " + r.Utc : "") + (r.Age != null ? "\nAge:      " + r.Age : "") +
                                (r.Duration != null ? "\nDuration: " + r.Duration : "") + (r.Kind == "DateToFileTime" ? "\nFILETIME: " + r.Raw : "") +
                                "\n\n" + Wrap(r.Meaning) + (r.AttributeNote != null ? "\n\n" + Wrap(r.AttributeNote) : "");
                }
                catch (Exception ex) { _out.Text = text.Length == 0 ? "" : ex.Message; }
                return;
            }
            ulong v;
            if (!ValueParser.TryParseFlags(text, out v)) { _out.Text = text.Length == 0 ? "" : "Not a number."; return; }
            var res = FlagDecoder.Decode(set, v, text);
            _out.Text = "Decimal:  " + res.Value + "\nHex:      " + res.Hex + "\nBinary:   " + Convert.ToString((long)res.Value, 2) +
                        "\nFlags:    " + res.SetFlags.Count + "   highest risk: " + Theme.RiskText(res.HighestRisk) +
                        (res.UnknownBits != 0 ? "\nUnknown bits: 0x" + res.UnknownBits.ToString("X") : "");
            _out.ForeColor = res.HighestRisk == Risk.High ? Theme.Red : Theme.Ink;
            _filters.Text = res.LdapFilters.Count == 0 ? "No Medium/High flags." : "Find every object with the same risky flag:" + Environment.NewLine + string.Join(Environment.NewLine, res.LdapFilters);
            _sync = true;
            for (int i = 0; i < set.Bits.Length; i++) _bits.SetItemChecked(i, (v & set.Bits[i].Value) == set.Bits[i].Value);
            _sync = false;
        }

        private void FromChecks()
        {
            if (_sync) return;
            var set = CurrentSet(); if (set == null) return;
            ulong v;
            ValueParser.TryParseFlags(_input.Text, out v);
            ulong known = set.Bits.Aggregate(0UL, (a, b) => a | b.Value);
            ulong nv = v & ~known;
            for (int i = 0; i < set.Bits.Length; i++) if (_bits.GetItemChecked(i)) nv |= set.Bits[i].Value;
            _sync = true; _input.Text = nv.ToString(); _sync = false;
            Recalc();
        }

        private static string Wrap(string s) { return string.Join("\n", Ui2.Wrap(s, 52)); }
    }

    internal static class Ui2
    {
        public static IEnumerable<string> Wrap(string text, int width)
        {
            var line = new System.Text.StringBuilder();
            foreach (var word in text.Split(' '))
            {
                if (line.Length + word.Length + 1 > width && line.Length > 0) { yield return line.ToString(); line.Clear(); }
                if (line.Length > 0) line.Append(' ');
                line.Append(word);
            }
            if (line.Length > 0) yield return line.ToString();
        }
    }

    // =====================================================================================================================
    /// <summary>About: product identity, how it works, requirements, author, links, licence and release notes.</summary>
    internal sealed class AboutPage : UserControl, IHelpPage
    {
        private readonly MainForm _f;

        public AboutPage(MainForm f)
        {
            _f = f;
            AutoScroll = true;
            BackColor = Theme.Window;
            var card = new Panel { BackColor = Color.White, Location = new Point(16, 16), Width = 1040, BorderStyle = BorderStyle.FixedSingle };
            var logo = new PictureBox { Image = Theme.Logo(96), Size = new Size(96, 96), Location = new Point(20, 20) };
            card.Controls.Add(logo);
            int x = 136, y = 22;
            Func<string, Font, Color, int, Label> add = (text, font, color, width) =>
            {
                int h = TextRenderer.MeasureText(text, font, new Size(width, 0), TextFormatFlags.WordBreak).Height + 2;
                var l = new Label { Text = text, Font = font, ForeColor = color, Location = new Point(x, y), AutoSize = false, Size = new Size(width, h), UseMnemonic = false };
                card.Controls.Add(l);
                y += h + 6;
                return l;
            };
            add(Branding.Title + " " + Branding.Version, Theme.UiFont(16f, FontStyle.Bold), Theme.Ink, 880);
            add(Branding.Classification + "  ·  build " + Branding.BuildDate + "  ·  " + Branding.Binary, Theme.Ui, Theme.Ink2, 880);
            add(Branding.Tagline, Theme.UiBold, Theme.Brand, 880);
            y += 6;
            add(Branding.Summary, Theme.Ui, Theme.Ink, 880);
            add("How it works", Theme.UiBold, Theme.Brand2, 880);
            foreach (var s in Branding.HowItWorks) add("•  " + s, Theme.Ui, Theme.Ink, 880);
            add("Requirements", Theme.UiBold, Theme.Brand2, 880);
            add(Branding.Requirements, Theme.Ui, Theme.Ink, 880);
            y += 8;

            var grid = new TableLayoutPanel { Location = new Point(x, y), AutoSize = true, ColumnCount = 2 };
            Action<string, Control> row = (k, v) =>
            {
                grid.Controls.Add(new Label { Text = k, Font = Theme.UiBold, ForeColor = Theme.Ink2, AutoSize = true, Margin = new Padding(0, 4, 24, 4) });
                grid.Controls.Add(v);
            };
            Func<string, Label> val = t => new Label { Text = t, AutoSize = true, UseMnemonic = false, ForeColor = Theme.Ink, Margin = new Padding(0, 4, 0, 4) };
            Func<string, string, LinkLabel> link = (t, url) =>
            {
                var l = new LinkLabel { Text = t, AutoSize = true, LinkColor = Theme.Brand, Margin = new Padding(0, 4, 0, 4) };
                l.LinkClicked += (s, e) => { try { Process.Start(url); } catch { } };
                return l;
            };
            row("Tool", val(Branding.Binary));
            row("Version", val(Branding.Version + " (build " + Branding.BuildDate + ")"));
            row("Author", val(Branding.Author + " - " + Branding.AuthorRole));
            row("Team", val(Branding.Team));
            row("Website", link(Branding.Website, Branding.Website));
            row("Project", link(Branding.Project.Replace("https://", ""), Branding.Project));
            row("Contact", link(Branding.Email, "mailto:" + Branding.Email + "?subject=" + Uri.EscapeDataString(Branding.Title + " " + Branding.Version)));
            row("License", val(Branding.License));
            card.Controls.Add(grid);
            y += grid.PreferredSize.Height + 12;
            add(Branding.Copyright, Theme.Ui, Theme.Ink2, 880);
            add("Release notes", Theme.UiBold, Theme.Brand2, 880);
            foreach (var rn in Branding.ReleaseNotes) add(rn[0] + "  (" + rn[1] + ")  " + rn[2], Theme.Ui, Theme.Ink, 880);
            card.Height = y + 20;
            Controls.Add(card);
        }

        public void ShowHelp()
        {
            _f.Explain(Branding.Title + " " + Branding.Version, Branding.Tagline + ".\n" + Branding.Copyright + "\n" + Branding.Website + "  ·  " + Branding.Project,
                       "ADLens.exe help");
        }
    }
}
