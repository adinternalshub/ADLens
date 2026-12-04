// ADLens - ExposurePage.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Windows.Forms;
using ADLens.Core;
using ADLens.Live;

namespace ADLens.Gui
{
    /// <summary>Attribute Exposure: every attribute of the schema, which broad groups can read it, and the sensitive ones first.</summary>
    internal sealed class ExposurePage : UserControl, IHelpPage
    {
        private readonly MainForm _f;
        private readonly Label[] _cAttrs, _cConf, _cSens, _cCustom, _cPre, _cRun;
        private readonly ListView _rows = Theme.List("Risk|70", "Attribute|230", "Confidential|85", "Property set|150", "Readable by (broad groups)|260", "You could read|95", "Verdict|420");
        private readonly ListView _where = Theme.List("Group|220", "Permission|300", "Set on|560");
        private readonly CheckBox _all = new CheckBox { Text = "Show every attribute", AutoSize = true, Margin = new Padding(10, 7, 4, 0) };
        private readonly TextBox _filter = new TextBox { Width = 180, Margin = new Padding(6, 5, 4, 0) };
        private ExposureData _data;

        public ExposurePage(MainForm f)
        {
            _f = f;
            var bar = Theme.Toolbar();
            bar.Controls.Add(Theme.Button("Scan attributes", OnScan, true));
            bar.Controls.Add(Theme.Button("Export HTML report...", OnHtml));
            bar.Controls.Add(_all);
            bar.Controls.Add(Theme.Label("Find:"));
            bar.Controls.Add(_filter);
            bar.Controls.Add(Theme.Label("Run it as a normal user to see what any user can read. Values are never read."));
            _all.CheckedChanged += (s, e) => Fill();
            _filter.TextChanged += (s, e) => Fill();

            var cards = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(4), BackColor = Theme.Window };
            _cAttrs = Theme.Card(cards, "Attributes in schema");
            _cConf = Theme.Card(cards, "Confidential");
            _cSens = Theme.Card(cards, "Sensitive exposed");
            _cCustom = Theme.Card(cards, "Custom, may hold secrets");
            _cPre = Theme.Card(cards, "Pre-Win2000 members");
            _cRun = Theme.Card(cards, "Scanned as");

            var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, BackColor = Theme.Line };
            bool sized = false;
            split.Layout += (s, e) => { if (!sized && split.Height > 200) { split.SplitterDistance = split.Height * 3 / 5; sized = true; } };
            split.Panel1.Controls.Add(_rows);
            split.Panel2.Controls.Add(_where);
            _rows.SelectedIndexChanged += OnRow;
            _rows.Resize += (s, e) => Theme.FitColumns(_rows, 200);
            _where.Resize += (s, e) => Theme.FitColumns(_where);
            Controls.Add(split); Controls.Add(cards); Controls.Add(bar);
            Show(null);
        }

        public void ShowHelp()
        {
            var i = Knowledge.Intro("exp");
            _f.Explain("Attribute exposure", i.Body + "\nSelect an attribute to see every broad group that can read it and where the permission is set.",
                       "ADLens.exe exposure --all --html exposure.html");
        }

        public void LoadDemo() { Show(Demo.ExposureSample()); }

        private async void OnScan(object sender, EventArgs e)
        {
            string server = _f.Server; var creds = _f.Creds;
            try
            {
                var d = await _f.Run("Reading the schema and permissions (read-only)...", () =>
                {
                    using (var l = new LdapSession(server, creds))
                        return ExposureReader.Read(l, creds, m => { try { BeginInvoke(new Action(() => _f.Status(m))); } catch { } });
                });
                Show(d);
                _f.Status("Exposure scan finished: " + d.Attributes.Count + " attributes, " + d.ContainersChecked + " permission lists. Nothing was changed.");
            }
            catch (Exception ex) { _f.ShowError(ex); }
        }

        private List<ExposureRow> CurrentRows()
        {
            var rows = Exposure.Rows(_data, _all.Checked || _filter.Text.Trim().Length > 0);
            string q = _filter.Text.Trim();
            if (q.Length > 0) rows = rows.Where(r => ADLens.Core.Text.Has(r.Attr.Name, q) || ADLens.Core.Text.Has(r.ReadableText, q) || ADLens.Core.Text.Has(r.PropertySetName, q)).ToList();
            return rows;
        }

        private void Show(ExposureData d)
        {
            _data = d;
            var rows = Exposure.Rows(d, false);
            _cAttrs[1].Text = d == null ? "-" : d.Attributes.Count.ToString();
            _cConf[1].Text = d == null ? "-" : d.Attributes.Count(a => a.Confidential).ToString();
            int sens = rows.Count(r => r.Sensitive != null && r.Risk >= Risk.Medium);
            _cSens[1].Text = d == null ? "-" : sens.ToString(); _cSens[1].ForeColor = sens > 0 ? Theme.Red : Theme.Brand2;
            _cCustom[1].Text = d == null ? "-" : rows.Count(r => r.Sensitive == null && r.Risk >= Risk.Low).ToString();
            _cPre[1].Text = d == null ? "-" : d.PreWin2000.Count.ToString();
            _cRun[1].Text = d == null ? "-" : (d.RunAsPrivileged == true ? "admin" : d.RunAsPrivileged == false ? "normal user" : "other account");
            Fill();
        }

        private void Fill()
        {
            _rows.BeginUpdate(); _rows.Items.Clear(); _where.Items.Clear();
            if (_data == null)
                _rows.Items.Add(new ListViewItem(new[] { "", "Press 'Scan attributes' (read-only). Try ADLens.exe /demo for sample data.", "", "", "", "", "" }));
            else
                foreach (var r in CurrentRows().Take(5000))
                    _rows.Items.Add(Theme.Row(r.Risk, r, Theme.RiskText(r.Risk), r.Attr.Name + (r.Attr.Custom ? "  (custom)" : ""), r.Attr.Confidential ? "yes" : "",
                                              r.PropertySetName ?? "", r.ReadableText, r.YourCount == null ? "" : r.YourCount.ToString(), r.Verdict ?? ""));
            _rows.EndUpdate();
            Theme.FitColumns(_rows, 200);
        }

        private void OnRow(object sender, EventArgs e)
        {
            if (_rows.SelectedItems.Count == 0) return;
            var r = _rows.SelectedItems[0].Tag as ExposureRow;
            if (r == null) return;
            _where.BeginUpdate(); _where.Items.Clear();
            foreach (var g in r.ReadableBy) _where.Items.Add(Theme.Row(Risk.None, g, g.Principal, Exposure.Describe(g, _data), g.Where));
            if (r.ReadableBy.Count == 0) _where.Items.Add(new ListViewItem(new[] { "", "No broad group can read it (from the permissions ADLens could read).", "" }));
            _where.EndUpdate();
            Theme.FitColumns(_where);
            string body = "Verdict: " + r.Verdict +
                          "\nConfidential: " + (r.Attr.Confidential ? "yes - reading it needs read property AND control access" : "no - 'read all properties' is enough") +
                          (r.PropertySetName != null ? "\nProperty set: " + r.PropertySetName + " (permissions on this set cover the attribute)" : "") +
                          (r.Attr.Constructed ? "\nConstructed: calculated by the DC when asked; it cannot be used in a search filter." : "") +
                          (r.Attr.Custom ? "\nCustom: added to the schema by an application, not part of Microsoft's base schema." : "") +
                          (r.YourCount != null ? "\nYou could read it on " + r.YourCount + " object(s) as " + _data.RunAs + " (counted; the values were not read)." : "");
            if (r.Sensitive != null) body += "\n\nWhy it matters: " + r.Sensitive.Why + "\nRecommendation: " + r.Sensitive.Rec;
            var g0 = r.ReadableBy.FirstOrDefault(g => !g.Where.StartsWith("default"));
            _f.Explain(r.Attr.Name, body, g0 != null ? "dsacls \"" + g0.Where + "\"" : "ADLens.exe exposure --attr " + r.Attr.Name);
        }

        private void OnHtml(object sender, EventArgs e)
        {
            if (_data == null) { MessageBox.Show(this, "Run a scan first."); return; }
            using (var dlg = new SaveFileDialog { Filter = "HTML report (*.html)|*.html", FileName = "attribute-exposure.html" })
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                File.WriteAllText(dlg.FileName, HtmlReport.Exposure(_data, Exposure.Rows(_data, _all.Checked), Branding.Version, DateTime.UtcNow));
                _f.Status("Report written to " + dlg.FileName);
                try { Process.Start(dlg.FileName); } catch { }
            }
        }

        public void SelectFirst() { if (_rows.Items.Count > 0) { _rows.Items[0].Selected = true; _rows.Focus(); } }
    }
}
