// ADLens - RiskPage.cs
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
using ADLens.Live;

namespace ADLens.Gui
{
    /// <summary>Risk Scan: read-only checks of the whole domain, each with why it matters, a recommendation, a fix and the reference link.</summary>
    internal sealed class RiskPage : UserControl, IHelpPage
    {
        private readonly MainForm _f;
        private readonly Label[] _cHigh, _cMed, _cLow, _cInfo, _cObj, _cWhen;
        private readonly ListView _findings = Theme.List("Risk|70", "Area|90", "Finding|520", "Count|60");
        private readonly ListView _objects = Theme.List("Name|200", "Detail|300", "Distinguished name|500");
        private readonly LinkLabel _ref = new LinkLabel { Dock = DockStyle.Top, Height = 20, LinkColor = Theme.Brand, Padding = new Padding(4, 0, 0, 0) };
        private ScanData _data;
        private List<Finding> _list;

        public RiskPage(MainForm f)
        {
            _f = f;
            var bar = Theme.Toolbar();
            bar.Controls.Add(Theme.Button("Scan domain", OnScan, true));
            bar.Controls.Add(Theme.Button("Load scan...", OnLoad));
            bar.Controls.Add(Theme.Button("Save scan...", OnSave));
            bar.Controls.Add(Theme.Button("Export HTML report...", OnHtml));
            bar.Controls.Add(Theme.Label("Read-only. Uses your logon (or 'Account...'). Large domains take a minute."));

            var cards = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(4), BackColor = Theme.Window };
            _cHigh = Theme.Card(cards, "High");
            _cMed = Theme.Card(cards, "Medium");
            _cLow = Theme.Card(cards, "Low");
            _cInfo = Theme.Card(cards, "Info");
            _cObj = Theme.Card(cards, "Objects flagged");
            _cWhen = Theme.Card(cards, "Scanned");

            var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, BackColor = Theme.Line };
            bool sized = false;
            split.Layout += (s, e) => { if (!sized && split.Height > 200) { split.SplitterDistance = split.Height / 2; sized = true; } };
            split.Panel1.Controls.Add(_findings);
            var bottom = new Panel { Dock = DockStyle.Fill, BackColor = Color.White };
            bottom.Controls.Add(_objects); bottom.Controls.Add(_ref);
            split.Panel2.Controls.Add(bottom);
            _ref.LinkClicked += (s, e) => { if (_ref.Tag != null) try { Process.Start((string)_ref.Tag); } catch { } };

            _findings.SelectedIndexChanged += OnFinding;
            _findings.Resize += (s, e) => Theme.FitColumns(_findings, 60);
            _objects.Resize += (s, e) => Theme.FitColumns(_objects);
            _objects.SelectedIndexChanged += OnObject;
            Controls.Add(split); Controls.Add(cards); Controls.Add(bar);
            Show(null);
        }

        public void ShowHelp()
        {
            _f.Explain("Risk Scan",
                "Scans the whole domain with read-only, paged LDAP searches: risky userAccountControl flags (no pre-authentication, password not required, reversible " +
                "encryption, unconstrained delegation on non-DCs, DES), accounts that allow DES or only RC4, Kerberoastable accounts, delegation and RBCD, sIDHistory, " +
                "passwords stored in userPassword, unsupported operating systems, stale accounts; then the domain policy (MachineAccountQuota, lockout, password length), " +
                "the krbtgt password age, the trusts and the forest settings (Recycle Bin, tombstone lifetime, dSHeuristics), and attribute exposure (sensitive attributes " +
                "readable by broad groups, Pre-Windows 2000 Compatible Access, passwords in description, gMSA retrievers, DC audit policy).\n" +
                "Select a finding to see why it matters, the recommendation and a fix command. ADLens never runs the fix - review it and run it yourself.",
                "ADLens.exe scan --html scan.html");
        }

        public void LoadDemo() { Show(Demo.Scan()); }

        private async void OnScan(object sender, EventArgs e)
        {
            string server = _f.Server; var creds = _f.Creds;
            try
            {
                var d = await _f.Run("Scanning the domain (read-only)...", () =>
                {
                    using (var l = new LdapSession(server, creds))
                        return ScanReader.Read(l, 5000, m => { try { BeginInvoke(new Action(() => _f.Status(m))); } catch { } }, creds);
                });
                Show(d);
                _f.Status("Scan finished: " + _list.Count + " finding(s). Nothing was changed.");
            }
            catch (Exception ex) { _f.ShowError(ex); }
        }

        private void Show(ScanData d)
        {
            _data = d;
            _list = d == null ? new List<Finding>() : RiskScan.Evaluate(d);
            _cHigh[1].Text = _list.Count(x => x.Risk == Risk.High).ToString(); _cHigh[1].ForeColor = _list.Any(x => x.Risk == Risk.High) ? Theme.Red : Theme.Brand2;
            _cMed[1].Text = _list.Count(x => x.Risk == Risk.Medium).ToString();
            _cLow[1].Text = _list.Count(x => x.Risk == Risk.Low).ToString();
            _cInfo[1].Text = _list.Count(x => x.Risk == Risk.Info).ToString();
            _cObj[1].Text = _list.Sum(x => x.Objects.Count).ToString();
            _cWhen[1].Text = d == null ? "-" : ADLens.Core.Text.Ago(DateTime.UtcNow - d.CollectedUtc);
            _findings.BeginUpdate(); _findings.Items.Clear();
            foreach (var x in _list) _findings.Items.Add(Theme.Row(x.Risk, x, Theme.RiskText(x.Risk), x.Area, x.Title, x.Count + (x.Truncated ? "+" : "")));
            if (d == null) _findings.Items.Add(new ListViewItem(new[] { "", "", "Press 'Scan domain' (read-only), or 'Load scan...'. Try ADLens.exe /demo for sample data.", "" }));
            _findings.EndUpdate();
            Theme.FitColumns(_findings, 60);
            _objects.Items.Clear(); _ref.Text = ""; _ref.Tag = null;
        }

        private Finding Current() { return _findings.SelectedItems.Count == 0 ? null : _findings.SelectedItems[0].Tag as Finding; }

        private void OnFinding(object sender, EventArgs e)
        {
            var x = Current();
            if (x == null) return;
            _ref.Text = x.ReferenceUrl == null ? x.Objects.Count + " object(s)" : x.Objects.Count + " object(s)   \u00B7   open the reference guide: " + x.KbKey;
            _ref.Tag = x.ReferenceUrl;
            _objects.BeginUpdate(); _objects.Items.Clear();
            foreach (var o in x.Objects.Take(5000)) _objects.Items.Add(Theme.Row(Risk.None, o, o.Name ?? "", o.Detail ?? "", o.Dn ?? ""));
            _objects.EndUpdate();
            Theme.FitColumns(_objects);
            var kb = Knowledge.Get(x.KbKey);
            _f.Explain(Theme.RiskText(x.Risk) + ": " + x.Title,
                "Why it matters: " + x.Why + "\nRecommendation: " + x.Recommendation + (kb == null ? "" : "\n\n" + Knowledge.Format(kb)),
                RiskScan.FixFor(x, x.Objects.Count == 1 ? x.Objects[0] : null));
        }

        private void OnObject(object sender, EventArgs e)
        {
            var x = Current();
            if (x == null || _objects.SelectedItems.Count == 0) return;
            var o = (ScanObject)_objects.SelectedItems[0].Tag;
            _f.Explain(o.Name + "  -  " + x.Title, "Object: " + o.Dn + (o.Detail == null ? "" : "\nDetail: " + o.Detail) +
                       "\nWhy it matters: " + x.Why + "\nRecommendation: " + x.Recommendation + "\nThe command below is a suggestion: review it, then run it as an admin.",
                       RiskScan.FixFor(x, o));
        }

        private void OnLoad(object sender, EventArgs e)
        {
            using (var dlg = new OpenFileDialog { Filter = "ADLens scan (*.json)|*.json" })
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                try { Show(new JavaScriptSerializer { MaxJsonLength = int.MaxValue }.Deserialize<ScanData>(File.ReadAllText(dlg.FileName))); }
                catch (Exception ex) { _f.ShowError(ex); }
            }
        }

        private void OnSave(object sender, EventArgs e)
        {
            if (_data == null) { MessageBox.Show(this, "Run a scan first."); return; }
            using (var dlg = new SaveFileDialog { Filter = "ADLens scan (*.json)|*.json", FileName = "risk-scan.json" })
                if (dlg.ShowDialog(this) == DialogResult.OK)
                { File.WriteAllText(dlg.FileName, new JavaScriptSerializer { MaxJsonLength = int.MaxValue }.Serialize(_data)); _f.Status("Saved " + dlg.FileName); }
        }

        private void OnHtml(object sender, EventArgs e)
        {
            if (_data == null) { MessageBox.Show(this, "Run a scan first."); return; }
            using (var dlg = new SaveFileDialog { Filter = "HTML report (*.html)|*.html", FileName = "risk-scan-report.html" })
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                File.WriteAllText(dlg.FileName, HtmlReport.Scan(_data, _list, Branding.Version, DateTime.UtcNow));
                _f.Status("Report written to " + dlg.FileName);
                try { Process.Start(dlg.FileName); } catch { }
            }
        }

        public void SelectFirst() { if (_findings.Items.Count > 0) { _findings.Items[0].Selected = true; _findings.Focus(); } }
    }
}
