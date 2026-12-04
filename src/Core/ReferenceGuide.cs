// ADLens - ReferenceGuide.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
// Generates docs/REFERENCE.md from the knowledge base and the tool's own catalogs ("ADLens.exe reference").
using System;
using System.Linq;
using System.Text;

namespace ADLens.Core
{
    public static class ReferenceGuide
    {
        private static string Md(string s) { return (s ?? "").Replace("|", "\\|"); }

        private static void Entry(StringBuilder sb, KbEntry e, string heading, string riskText, string extra = null)
        {
            if (e == null) return;
            sb.Append("<a id=\"").Append(e.Anchor).Append("\"></a>\n\n### ").Append(heading).Append("\n\n");
            if (riskText != null) sb.Append("**Risk when set:** ").Append(riskText).Append("\n\n");
            sb.Append("- **What it is:** ").Append(e.What).Append('\n');
            sb.Append("- **What it changes:** ").Append(e.Changes).Append('\n');
            sb.Append("- **Impact:** ").Append(e.Impact).Append('\n');
            sb.Append("- **When admins change it:** ").Append(e.WhenChanged).Append('\n');
            sb.Append("- **Recommendation:** ").Append(e.Recommendation).Append('\n');
            if (extra != null) sb.Append("- ").Append(extra).Append('\n');
            sb.Append('\n');
        }

        private static void IntroBlock(StringBuilder sb, KbIntro i)
        {
            sb.Append(i.Body).Append("\n\n| | |\n|---|---|\n| **Attribute** | ").Append(Md(i.Attribute)).Append(" |\n| **Read it** | `").Append(Md(i.Read))
              .Append("` |\n| **Change it** | ").Append(Md(i.Write)).Append(" |\n\n");
        }

        private static readonly string[][] Sections =
        {
            new[] { "dsh", "dSHeuristics" }, new[] { "uac", "userAccountControl" }, new[] { "enc", "msDS-SupportedEncryptionTypes" },
            new[] { "trust", "trustAttributes" }, new[] { "sf", "searchFlags" }, new[] { "sys", "systemFlags" }, new[] { "time", "AD time values" },
            new[] { "repl", "Replication metadata" }, new[] { "exp", "Attribute exposure" }, new[] { "scan", "Risk Scan checks" },
        };

        public static string Markdown()
        {
            var sb = new StringBuilder();
            sb.Append("<p align=\"center\"><img src=\"icon.png\" alt=\"ADInternals Lens\" width=\"96\"></p>\n\n");
            sb.Append("# ").Append(ADLens.Branding.Title).Append(" - Reference Guide\n\n");
            sb.Append("**Every switch, flag and time value that ADLens decodes - what it is, what it changes, its impact, when admins change it, and what we recommend.**\n\n");
            sb.Append("Version ").Append(ADLens.Branding.Version).Append(" &middot; ").Append(ADLens.Branding.Author).Append(" &middot; [").Append(ADLens.Branding.Team).Append("](")
              .Append(ADLens.Branding.Website).Append(") &middot; [").Append(ADLens.Branding.Project.Replace("https://", "")).Append("](").Append(ADLens.Branding.Project).Append(")\n\n");
            sb.Append("> This guide is generated from the same knowledge base that ADLens shows in its explain panels and uses for Risk Scan recommendations ")
              .Append("(`ADLens.exe reference --out docs\\REFERENCE.md`), so the tool and the guide always agree.\n\n");

            sb.Append("## How to read this guide\n\n");
            sb.Append("Each entry answers five questions:\n\n");
            sb.Append("| Heading | Answers |\n|---|---|\n| **What it is** | The setting in plain words |\n| **What it changes** | What the DC or the KDC does differently |\n")
              .Append("| **Impact** | What this means for security and operations |\n| **When admins change it** | The real-world reasons people set it |\n")
              .Append("| **Recommendation** | What we suggest, and how to fix it |\n\n");
            sb.Append("Risk levels used by ADLens: **HIGH** - fix soon; **MEDIUM** - plan a fix; **LOW** - hygiene; **INFO** - good to know; **OK** - normal.\n\n");
            sb.Append("## Contents\n\n");
            foreach (var s in Sections) sb.Append("- [").Append(s[1]).Append("](#sec-").Append(s[0]).Append(")\n");
            sb.Append('\n');

            // ---- dSHeuristics
            var di = Knowledge.Intro("dsh");
            sb.Append("<a id=\"sec-dsh\"></a>\n\n## ").Append(di.Title).Append("\n\n");
            IntroBlock(sb, di);
            sb.Append("| Pos | Switch | What it controls |\n|---|---|---|\n");
            foreach (var d in DsHeuristics.Catalog)
                sb.Append("| ").Append(d.Positions).Append(" | [").Append(d.Name).Append("](#dsh-").Append(d.Position).Append(") | ").Append(Md(d.Summary)).Append(" |\n");
            sb.Append('\n');
            foreach (var d in DsHeuristics.Catalog)
            {
                var worst = new[] { "0", "1", "2", "3", "7", "f" }.Select(v => d.Length == 2 ? v + "0" : v).Select(v => d.Interpret(v).Risk).Max();
                Entry(sb, Knowledge.ForSwitch(d.Position), "Position " + d.Positions + " - " + d.Name, d.IsCheckChar ? null : (worst == Risk.None ? "OK" : worst.ToString().ToUpperInvariant() + " (for the riskiest value)"),
                      "**Reference:** " + d.Reference);
            }

            // ---- flag sets
            foreach (var set in new[] { FlagCatalog.UserAccountControl, FlagCatalog.SupportedEncryptionTypes, FlagCatalog.TrustAttributes, FlagCatalog.SearchFlags, FlagCatalog.SystemFlags })
            {
                string key = Knowledge.Prefix(set.Id);
                var intro = Knowledge.Intro(key);
                sb.Append("<a id=\"sec-").Append(key).Append("\"></a>\n\n## ").Append(intro.Title).Append("\n\n");
                IntroBlock(sb, intro);
                sb.Append("| Hex | Decimal | Flag | Risk | Meaning |\n|---|---|---|---|---|\n");
                foreach (var b in set.Bits)
                    sb.Append("| `").Append(b.Hex).Append("` | ").Append(b.Value).Append(" | [").Append(b.Name).Append("](#").Append(key).Append('-').Append(b.Name.ToLowerInvariant())
                      .Append(") | ").Append(b.Risk == Risk.None ? "OK" : b.Risk.ToString().ToUpperInvariant()).Append(" | ").Append(Md(b.Meaning)).Append(" |\n");
                sb.Append('\n');
                bool filterable = set.Id == "uac" || set.Id == "enctypes" || set.Id == "trust";
                foreach (var b in set.Bits)
                    Entry(sb, Knowledge.ForFlag(set.Id, b.Name), b.Name + " (" + b.Hex + " = " + b.Value + ")", b.Risk == Risk.None ? "OK" : b.Risk.ToString().ToUpperInvariant(),
                          filterable ? "**Find every object with it:** `" + ValueParser.BitAndFilter(set.Attribute, b.Value) + "`" : null);
            }

            // ---- time values
            var ti = Knowledge.Intro("time");
            sb.Append("<a id=\"sec-time\"></a>\n\n## ").Append(ti.Title).Append("\n\n");
            IntroBlock(sb, ti);
            foreach (var a in new[] { "pwdLastSet", "accountExpires", "lastLogon", "lastLogonTimestamp", "badPasswordTime", "lockoutTime", "maxPwdAge", "minPwdAge", "lockoutDuration", "lockOutObservationWindow", "whenCreated", "whenChanged" })
                Entry(sb, Knowledge.Get("time." + a), a, null);

            // ---- replication
            var ri = Knowledge.Intro("repl");
            sb.Append("<a id=\"sec-repl\"></a><a id=\"repl\"></a>\n\n## ").Append(ri.Title).Append("\n\n");
            IntroBlock(sb, ri);

            // ---- attribute exposure
            var xi = Knowledge.Intro("exp");
            sb.Append("<a id=\"sec-exp\"></a>\n\n## ").Append(xi.Title).Append("\n\n");
            IntroBlock(sb, xi);
            sb.Append("Sensitive attributes ADLens watches (values are never read; ADLens only counts how many objects hold one). The risk below is the rating when the attribute is " +
                      "**populated and readable by a broad group**; see *How exposure is rated* for the two-stage rating:\n\n| Attribute | Area | Risk if populated and readable by broad groups | Why |\n|---|---|---|---|\n");
            foreach (var x in Exposure.Catalog)
                sb.Append("| `").Append(x.Name).Append("` | ").Append(x.Category).Append(" | ").Append(x.Risk.ToString().ToUpperInvariant()).Append(" | ").Append(Md(x.Why)).Append(" |\n");
            sb.Append('\n');
            foreach (var k in new[] { "exp.rating", "exp.sensitive", "exp.dcsync", "exp.confidential", "exp.prewin2000", "exp.description", "exp.audit" })
            {
                var e = Knowledge.Get(k);
                Entry(sb, e, k == "exp.rating" ? "How exposure is rated (condition + validated impact)" : k == "exp.dcsync" ? "Replication rights (DCSync)" : k == "exp.sensitive" ? "Sensitive attributes readable by broad groups" : k == "exp.confidential" ? "Custom attributes that may hold secrets (confidential bit)" :
                             k == "exp.prewin2000" ? "Pre-Windows 2000 Compatible Access" : k == "exp.description" ? "Passwords in description / info" : "Audit Directory Service Changes", null);
            }

            // ---- risk scan
            sb.Append("<a id=\"sec-scan\"></a>\n\n## Risk Scan checks\n\n");
            sb.Append("`ADLens.exe scan` (or the **Risk Scan** tab) runs these read-only checks. Every LDAP check is a paged subtree search of the domain partition.\n\n");
            sb.Append("| Risk | Area | Check | LDAP filter | Reference |\n|---|---|---|---|---|\n");
            foreach (var r in RiskScan.LdapRules)
                sb.Append("| ").Append(r.Risk.ToString().ToUpperInvariant()).Append(" | ").Append(r.Area).Append(" | ").Append(Md(r.Title)).Append(" | `").Append(Md(r.Filter)).Append("` | ")
                  .Append(r.KbKey == null ? "-" : "[" + r.KbKey + "](#" + r.KbKey.Replace('.', '-').ToLowerInvariant() + ")").Append(" |\n");
            sb.Append("\nChecks from the domain policy, the krbtgt account, the trusts and the forest settings:\n\n");
            sb.Append("| Risk | Check |\n|---|---|\n")
              .Append("| MEDIUM | `ms-DS-MachineAccountQuota` above 0 (any user can create computer accounts) |\n")
              .Append("| MEDIUM | Account lockout threshold 0 |\n| LOW / MEDIUM | Minimum password length below 14 / below 8 |\n")
              .Append("| MEDIUM | krbtgt password older than 180 days |\n| MEDIUM | AD Recycle Bin not enabled |\n| LOW | Tombstone lifetime below 180 days |\n")
              .Append("| LOW | Domain functional level below Windows Server 2016 |\n| per switch | Any dSHeuristics switch with a MEDIUM or HIGH value ([dSHeuristics](#sec-dsh)) |\n")
              .Append("| HIGH | External trust without SID filtering ([QUARANTINED_DOMAIN](#trust-quarantined_domain)) |\n")
              .Append("| MEDIUM | Forest trust accepting SID history ([TREAT_AS_EXTERNAL](#trust-treat_as_external)) |\n")
              .Append("| HIGH | TGT delegation enabled across a trust ([CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION](#trust-cross_organization_enable_tgt_delegation)) |\n")
              .Append("| MEDIUM | Trust using RC4 only ([USES_RC4_ENCRYPTION](#trust-uses_rc4_encryption)) |\n")
              .Append("| INFO | Outbound trust without selective authentication ([CROSS_ORGANIZATION](#trust-cross_organization)) |\n")
              .Append("| HIGH / MEDIUM | Sensitive attribute readable by a broad group ([attribute exposure](#exp-sensitive)) |\n")
              .Append("| MEDIUM / LOW | Custom attribute that may hold secrets, not confidential ([confidential bit](#exp-confidential)) |\n")
              .Append("| MEDIUM / HIGH | Authenticated Users / Everyone / Anonymous in Pre-Windows 2000 Compatible Access ([details](#exp-prewin2000)) |\n")
              .Append("| MEDIUM | description or info that looks like a password ([details](#exp-description)) |\n")
              .Append("| HIGH | gMSA password retrievable by a broad group ([details](#exp-sensitive)) |\n")
              .Append("| MEDIUM | Audit Directory Service Changes not enabled in the DC GPOs ([details](#exp-audit)) |\n\n");

            sb.Append("---\n\n").Append(ADLens.Branding.Copyright).Append("  \n").Append(ADLens.Branding.Title).Append(" by ").Append(ADLens.Branding.Author).Append(" - ")
              .Append(ADLens.Branding.Website).Append("\n\n*Generated by ").Append(ADLens.Branding.Binary).Append(" ").Append(ADLens.Branding.Version).Append(". ")
              .Append("Sources: [MS-ADTS] (dSHeuristics, flag tables), [MS-KILE] (encryption types), Microsoft Learn and KB articles named in each entry.*\n");
            return sb.ToString();
        }
    }
}
