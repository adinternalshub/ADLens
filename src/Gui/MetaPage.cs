// ADLens - MetaPage.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using ADLens.Core;
using ADLens.Core.Replication;
using ADLens.Live;

namespace ADLens.Gui
{
    /// <summary>Replication Time Machine: who changed what, where and when - with a click-to-ask "who" lookup.</summary>
    internal sealed class MetaPage : UserControl, IHelpPage
    {
        private readonly MainForm _f;
        private readonly TextBox _id = new TextBox { Width = 330 };
        private readonly CheckBox _allDcs = new CheckBox { Text = "Compare all DCs", AutoSize = true, Margin = new Padding(8, 6, 3, 0) };
        private readonly CheckBox _noisy = new CheckBox { Text = "Show logon bookkeeping", AutoSize = true, Margin = new Padding(8, 6, 3, 0) };
        private readonly ComboBox _attr = new ComboBox { Width = 200, DropDownStyle = ComboBoxStyle.DropDown };
        private readonly NumericUpDown _days = new NumericUpDown { Width = 60, Minimum = 0, Maximum = 3650, Value = 0 };
        private readonly NumericUpDown _window = new NumericUpDown { Width = 50, Minimum = 1, Maximum = 120, Value = 2 };
        private readonly Button _whoBtn;
        private readonly Label[] _cRead, _cAttrs, _cValues, _cShown, _cRisky, _cLast, _cConv;
        private readonly TabControl _inner = new TabControl { Dock = DockStyle.Fill };
        private readonly ListView _timeline = Theme.List("When (UTC)|140", "Attribute|170", "Change|220", "Ver|45", "Originating DC|170", "Org. USN|80", "Local USN|80", "Risk|60", "Why|320");
        private readonly ListView _ops = Theme.List("When (UTC)|140", "Originating DC|170", "Org. USN|80", "Written together in one transaction|520", "Risk|60");
        private readonly ListView _compare = Theme.List("Attribute / value|300");
        private readonly ListView _insights = Theme.List("Risk|60", "Insight|900");
        private readonly ListView _whoList = Theme.List("Time (UTC)|140", "Event|55", "Who|200", "What|200", "Value|420");
        private readonly TextBox _whoText = new TextBox { Dock = DockStyle.Bottom, Height = 150, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Font = Theme.Mono, BackColor = Color.White };

        private List<ObjectMetadata> _dcs;
        private List<Insight> _notes = new List<Insight>();
        private MetaReport _report;

        public MetaPage(MainForm f)
        {
            _f = f;
            BackColor = Theme.Window;

            var bar1 = Theme.Toolbar();
            bar1.Controls.Add(Theme.Label("Object:", true));
            bar1.Controls.Add(_id);
            new ToolTip().SetToolTip(_id, "sAMAccountName (user, group, computer$), UPN, distinguished name or objectGUID");
            bar1.Controls.Add(Theme.Button("Analyze", OnAnalyze, true));
            bar1.Controls.Add(_allDcs);
            bar1.Controls.Add(Theme.Button("Load snapshot...", OnLoad));
            bar1.Controls.Add(Theme.Button("Save snapshot...", OnSave));
            bar1.Controls.Add(Theme.Button("Export HTML report...", OnHtml));
            _id.KeyDown += (s, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; OnAnalyze(s, e); } };

            var bar2 = Theme.Toolbar();
            bar2.Controls.Add(Theme.Label("Attribute:"));
            bar2.Controls.Add(_attr);
            bar2.Controls.Add(Theme.Label("Last days (0 = all):"));
            bar2.Controls.Add(_days);
            bar2.Controls.Add(_noisy);
            bar2.Controls.Add(Theme.Label("   Who-window ± minutes:"));
            bar2.Controls.Add(_window);
            _whoBtn = Theme.Button("Who did the selected change?", OnWho, true);
            _whoBtn.Enabled = false;
            bar2.Controls.Add(_whoBtn);
            _attr.Items.Add("(all)"); _attr.Text = "(all)";
            _attr.SelectedIndexChanged += (s, e) => Render();
            _attr.KeyDown += (s, e) => { if (e.KeyCode == Keys.Enter) Render(); };
            _days.ValueChanged += (s, e) => Render();
            _noisy.CheckedChanged += (s, e) => Render();

            var cards = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(4), BackColor = Theme.Window };
            _cRead = Theme.Card(cards, "Read from");
            _cAttrs = Theme.Card(cards, "Attributes with history");
            _cValues = Theme.Card(cards, "Linked values (removed)");
            _cShown = Theme.Card(cards, "Changes shown");
            _cRisky = Theme.Card(cards, "Medium / High changes");
            _cLast = Theme.Card(cards, "Last change");
            _cConv = Theme.Card(cards, "Not replicated / conflicts");

            AddInner("Timeline", _timeline);
            AddInner("Operations", _ops);
            AddInner("Cross-DC comparison", _compare);
            AddInner("Insights", _insights);
            var whoPage = AddInner("Who did it", _whoList);
            whoPage.Controls.Add(_whoText);

            _timeline.SelectedIndexChanged += OnTimelineSelect;
            _insights.SelectedIndexChanged += (s, e) =>
            {
                if (_insights.SelectedItems.Count == 0) return;
                var i = (Insight)_insights.SelectedItems[0].Tag;
                _f.Explain("Insight", i.Text);
            };
            _compare.SelectedIndexChanged += (s, e) =>
            {
                if (_compare.SelectedItems.Count == 0) return;
                var r = (CompareRow)_compare.SelectedItems[0].Tag;
                _f.Explain("Cross-DC: " + r.Attribute, r.Status + ": " + r.Detail +
                    "\nEach DC keeps its own copy. The highest version is the newest change; a DC with a lower version (or none) has not received it yet. " +
                    "The same version with a different originating time or DC should never happen once replication converges (USN rollback, lingering objects).",
                    "repadmin /showobjmeta * \"" + (_dcs == null ? "<dn>" : _dcs[0].ObjectDn) + "\"");
            };

            Controls.Add(_inner);
            Controls.Add(cards);
            Controls.Add(bar2);
            Controls.Add(bar1);
        }

        /// <summary>/demo: Domain Admins as seen by two lab DCs.</summary>
        public void LoadDemo()
        {
            _id.Text = Demo.GroupDn;
            _allDcs.Checked = true;
            SetData(Demo.DomainAdmins(), new List<Insight>());
        }

        /// <summary>For screenshots: select the newest Medium/High change so the explain panel shows a real example.</summary>
        public void SelectFirstRisky()
        {
            foreach (ListViewItem it in _timeline.Items)
                if (((TimelineEvent)it.Tag).Risk >= Risk.High) { it.Selected = true; it.EnsureVisible(); _timeline.Focus(); break; }
        }

        private TabPage AddInner(string text, Control c)
        {
            var tp = new TabPage(text) { Padding = new Padding(3) };
            tp.Controls.Add(c);
            _inner.TabPages.Add(tp);
            return tp;
        }

        public void ShowHelp()
        {
            _f.Explain("Replication Time Machine",
                "Every attribute of every object carries a hidden replication stamp: version, originating time, originating DC and originating USN. " +
                "Linked attributes such as 'member' keep one stamp per value, so every add and remove is visible, even for removed members.\n" +
                "Type a user, group, computer$ or DN and press Analyze. 'Compare all DCs' reads the object from every DC of its domain to find changes " +
                "that have not replicated yet. Select a change and press 'Who did the selected change?' to ask the originating DC's Security log.",
                "repadmin /showobjmeta <dc> \"<distinguished name>\"");
        }

        private async void OnAnalyze(object sender, EventArgs e)
        {
            string id = _id.Text.Trim();
            if (id.Length == 0) { MessageBox.Show(this, "Type a user, group, computer$ name, DN or GUID first."); _id.Focus(); return; }
            bool all = _allDcs.Checked;
            string server = _f.Server; var creds = _f.Creds;
            try
            {
                var result = await _f.Run("Reading replication metadata of " + id + "...", () =>
                {
                    var notes = new List<Insight>();
                    var dcs = new List<ObjectMetadata>();
                    using (var ldap = new LdapSession(server, creds))
                    {
                        var r = MetaReader.Resolve(ldap, id);
                        if (!all) dcs.Add(MetaReader.Read(ldap, r[0], r[1]));
                        else
                            foreach (var dc in MetaReader.DomainControllers(ldap, r[0]))
                            {
                                try { using (var s = new LdapSession(dc, creds)) dcs.Add(MetaReader.Read(s, r[0], r[1])); }
                                catch (Exception ex) { notes.Add(new Insight(Risk.Medium, "Could not read " + dc + ": " + ex.Message + " (offline DC or firewall?)")); }
                            }
                    }
                    return Tuple.Create(dcs, notes);
                });
                if (result.Item1.Count == 0) throw new InvalidOperationException("No DC could be read.");
                SetData(result.Item1, result.Item2);
                _f.Status("Read " + _dcs[0].ObjectDn + " from " + _dcs.Count + " DC(s). Read-only; nothing was changed.");
            }
            catch (Exception ex) { _f.ShowError(ex); }
        }

        private void SetData(List<ObjectMetadata> dcs, List<Insight> notes)
        {
            _dcs = dcs; _notes = notes;
            var attrs = dcs[0].Attributes.Select(a => a.Attribute).Concat(dcs[0].Values.Select(v => v.Attribute)).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x).ToArray();
            _attr.BeginUpdate(); _attr.Items.Clear(); _attr.Items.Add("(all)"); _attr.Items.AddRange(attrs); _attr.EndUpdate();
            _attr.Text = "(all)";
            _whoList.Items.Clear(); _whoText.Text = "";
            BuildCompareColumns();
            Render();
        }

        private void BuildCompareColumns()
        {
            _compare.Columns.Clear();
            _compare.Columns.Add("Attribute / value", 300);
            foreach (var d in _dcs) _compare.Columns.Add(d.Server.Split('.')[0], 110);
            _compare.Columns.Add("Status", 90);
            _compare.Columns.Add("Detail", 420);
        }

        private void Render()
        {
            if (_dcs == null) return;
            string attr = _attr.Text.Trim();
            if (attr.Length == 0 || attr == "(all)") attr = null;
            DateTime now = DateTime.UtcNow;
            DateTime? since = _days.Value == 0 ? (DateTime?)null : now.AddDays(-(double)_days.Value);
            _report = ReplAnalyzer.BuildReport(_dcs, attr, since, !_noisy.Checked, now, _notes, Branding.Version);
            var p = _report.Primary;

            _cRead[1].Text = _dcs.Count == 1 ? p.Server.Split('.')[0] : _dcs.Count + " DCs";
            _cAttrs[1].Text = p.Attributes.Count.ToString();
            _cValues[1].Text = p.Values.Count + " (" + p.Values.Count(v => !v.IsPresent()) + ")";
            _cShown[1].Text = _report.Timeline.Count.ToString();
            _cRisky[1].Text = _report.Timeline.Count(t => t.Risk >= Risk.Medium).ToString();
            _cRisky[1].ForeColor = _report.Timeline.Any(t => t.Risk == Risk.High) ? Theme.Red : Theme.Brand2;
            var meaningful = _report.Timeline.Where(t => !ReplAnalyzer.IsNoisy(t.Attribute)).ToList();
            _cLast[1].Text = meaningful.Count == 0 ? "-" : ADLens.Core.Text.Ago(now - meaningful.Max(t => t.When));
            _cConv[1].Text = _report.Compare == null ? "(1 DC)" : _report.Compare.Count(c => c.Status != CompareStatus.Converged).ToString();

            _timeline.BeginUpdate(); _timeline.Items.Clear();
            foreach (var t in _report.Timeline)
            {
                string change = t.ValueDn == null ? "changed" : (t.Kind == "value added" ? "+ " : "- ") + DsaName.FirstRdnValue(t.ValueDn);
                _timeline.Items.Add(Theme.Row(t.Risk, t, ADLens.Core.Text.Utc(t.When).Replace(" UTC", ""), t.Attribute, change, t.Version.ToString(), t.Dc,
                                              t.OriginatingUsn.ToString(), t.LocalUsn.ToString(), Theme.RiskText(t.Risk), t.Why ?? ""));
            }
            _timeline.EndUpdate();

            _ops.BeginUpdate(); _ops.Items.Clear();
            foreach (var o in _report.Operations)
                _ops.Items.Add(Theme.Row(o.Risk, o, ADLens.Core.Text.Utc(o.When).Replace(" UTC", ""), o.Dc, o.OriginatingUsn.ToString(), string.Join(", ", o.Items), Theme.RiskText(o.Risk)));
            _ops.EndUpdate();

            _compare.BeginUpdate(); _compare.Items.Clear();
            if (_report.Compare != null)
                foreach (var r in _report.Compare)
                {
                    var cells = new List<string> { r.ValueDn == null ? r.Attribute : r.Attribute + "  " + DsaName.FirstRdnValue(r.ValueDn) };
                    foreach (var d in _dcs) { CompareCell c; r.PerDc.TryGetValue(d.Server, out c); cells.Add(c == null ? "-" : "v" + c.Version); }
                    cells.Add(r.Status.ToString()); cells.Add(r.Detail);
                    var it = Theme.Row(r.Risk, r, cells.ToArray());
                    if (r.Status == CompareStatus.Converged) it.ForeColor = Theme.Ink3;
                    _compare.Items.Add(it);
                }
            else _compare.Items.Add(new ListViewItem("Tick 'Compare all DCs' and press Analyze (or load a snapshot with several DCs)."));
            _compare.EndUpdate();

            _insights.BeginUpdate(); _insights.Items.Clear();
            foreach (var i in _report.Insights) _insights.Items.Add(Theme.Row(i.Risk, i, Theme.RiskText(i.Risk), i.Text));
            _insights.EndUpdate();

            Theme.FitColumns(_timeline); Theme.FitColumns(_ops); Theme.FitColumns(_compare); Theme.FitColumns(_insights, 600);
            _whoBtn.Enabled = _report.Timeline.Count > 0;
        }

        private TimelineEvent Selected()
        {
            return _timeline.SelectedItems.Count > 0 ? (TimelineEvent)_timeline.SelectedItems[0].Tag
                 : _report != null ? _report.Timeline.FirstOrDefault() : null;
        }

        private void OnTimelineSelect(object sender, EventArgs e)
        {
            if (_timeline.SelectedItems.Count == 0 || _dcs == null) return;
            var t = (TimelineEvent)_timeline.SelectedItems[0].Tag;
            string what = t.ValueDn == null ? t.Attribute + " was changed (version " + t.Version + ")."
                : (t.Kind == "value added" ? "Value ADDED to " : "Value REMOVED from ") + t.Attribute + ": " + t.ValueDn + " (value version " + t.Version + ").";
            _f.Explain(t.Attribute + "  " + ADLens.Core.Text.Utc(t.When),
                what + "\nOriginating DC: " + t.Dc + " (the DC where this change was first written). Originating USN " + t.OriginatingUsn +
                " is that DC's own counter; local USN " + t.LocalUsn + " is where the change arrived on " + _dcs[0].Server + ".\n" +
                (t.Why != null ? "Why it matters: " + t.Why + "\n" : "") +
                "Press 'Who did the selected change?' to search " + t.DcServer + "'s Security log around this time.",
                "repadmin /showobjmeta " + _dcs[0].Server + " \"" + _dcs[0].ObjectDn + "\"");
        }

        private async void OnWho(object sender, EventArgs e)
        {
            var t = Selected();
            if (t == null || _dcs == null) return;
            var p = _dcs[0];
            string host = t.DcServer;
            string server = _f.Server; var c0 = _f.Creds;
            try { host = await _f.Run("Finding the DNS name of " + t.DcServer + "...", () => { using (var l = new LdapSession(server, c0)) return MetaReader.HostOfDsa(l, t.DsaDn) ?? t.DcServer; }); }
            catch { host = t.DcServer; }   // offline snapshot or DC gone: fall back to the short name
            var q = WhoChanged.Build(p.ObjectDn, t.Attribute, t.Version, host, t.When, TimeSpan.FromMinutes((double)_window.Value));
            _report.Who = q; _report.WhoResults = null; _report.WhoError = null;
            _inner.SelectedIndex = 4;
            _whoList.Items.Clear();
            ShowWhoText(q, null);
            var creds = _f.Creds;
            try
            {
                var res = await _f.Run("Asking " + host + "'s Security log (events " + string.Join(", ", q.Events.Select(x => x.Id)) + ")...",
                                       () => EventLogWho.Run(q, p.ObjectDn, p.SamAccountName, creds));
                _report.WhoResults = res;
                foreach (var w in res)
                    _whoList.Items.Add(Theme.Row(Risk.Info, w, ADLens.Core.Text.Utc(w.Time).Replace(" UTC", ""), w.EventId.ToString(), w.Who,
                                                 (w.Operation ?? "") + " " + (w.Attribute ?? ""), w.Value ?? ""));
                if (res.Count == 0) _report.WhoError = "No matching events in the window. Auditing may be off, the log may have rolled over, or widen the window.";
                Theme.FitColumns(_whoList);
                _f.Status(res.Count + " matching event(s) on " + host + ".");
            }
            catch (UnauthorizedAccessException)
            {
                _report.WhoError = EventLogWho.AccessDeniedHelp(host, creds);
            }
            catch (Exception ex)
            {
                _report.WhoError = "Could not query the Security log on " + host + ": " + ex.Message;
            }
            ShowWhoText(q, _report.WhoError);
        }

        private void ShowWhoText(WhoQuery q, string error)
        {
            var nl = Environment.NewLine;
            _whoText.Text = (error != null ? "!! " + error + nl + nl : "") +
                "Asked: " + q.Dc + "  window " + ADLens.Core.Text.Utc(q.From) + " .. " + ADLens.Core.Text.Utc(q.To) + nl +
                "Events: " + string.Join(", ", q.Events.Select(x => x.Id + " " + x.Meaning)) + nl + nl +
                "Run it yourself (any domain-joined PC, no runas):" + nl + q.PowerShell + nl + nl +
                string.Join(nl, q.Prerequisites.Select(x => "- " + x));
        }

        private void OnLoad(object sender, EventArgs e)
        {
            using (var dlg = new OpenFileDialog { Filter = "ADLens metadata snapshot (*.json)|*.json", Multiselect = true, Title = "Load one or more snapshots" })
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                try
                {
                    var ser = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
                    var dcs = dlg.FileNames.SelectMany(fn => ser.Deserialize<MetaSnapshot>(File.ReadAllText(fn)).Dcs).ToList();
                    if (dcs.Count == 0) throw new InvalidOperationException("The file holds no metadata.");
                    _id.Text = dcs[0].ObjectDn;
                    SetData(dcs, new List<Insight>());
                    _f.Status("Loaded " + dcs.Count + " DC view(s) from file.");
                }
                catch (Exception ex) { _f.ShowError(ex); }
            }
        }

        private void OnSave(object sender, EventArgs e)
        {
            if (_dcs == null) { MessageBox.Show(this, "Analyze an object first."); return; }
            using (var dlg = new SaveFileDialog { Filter = "ADLens metadata snapshot (*.json)|*.json", FileName = DsaName.FirstRdnValue(_dcs[0].ObjectDn) + "-meta.json" })
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                File.WriteAllText(dlg.FileName, new JavaScriptSerializer { MaxJsonLength = int.MaxValue }.Serialize(new MetaSnapshot { Dcs = _dcs }));
                _f.Status("Saved " + dlg.FileName);
            }
        }

        private void OnHtml(object sender, EventArgs e)
        {
            if (_report == null) { MessageBox.Show(this, "Analyze an object first."); return; }
            using (var dlg = new SaveFileDialog { Filter = "HTML report (*.html)|*.html", FileName = DsaName.FirstRdnValue(_report.Primary.ObjectDn) + "-report.html" })
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                File.WriteAllText(dlg.FileName, HtmlReport.Meta(_report));
                _f.Status("Report written to " + dlg.FileName);
                try { Process.Start(dlg.FileName); } catch { }
            }
        }
    }
}
