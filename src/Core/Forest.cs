// ADLens - Forest.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
using System;
using System.Collections.Generic;
using System.Linq;

namespace ADLens.Core
{
    /// <summary>Raw forest facts. Filled by the live LDAP reader or loaded from a snapshot file.</summary>
    public sealed class ForestSnapshot
    {
        public ForestSnapshot() { OptionalFeatures = new List<OptionalFeature>(); LdapAdminLimits = new List<string>(); CollectedUtc = DateTime.UtcNow; }
        public string DcName { get; set; }
        public string DefaultNamingContext { get; set; }
        public string ConfigurationNamingContext { get; set; }
        public string SchemaNamingContext { get; set; }
        public int? ForestFunctionality { get; set; }
        public int? DomainFunctionality { get; set; }
        public int? DomainControllerFunctionality { get; set; }
        public int? SchemaObjectVersion { get; set; }
        public string DsHeuristics { get; set; }
        public int? TombstoneLifetime { get; set; }
        public int? DeletedObjectLifetime { get; set; }
        public List<OptionalFeature> OptionalFeatures { get; set; }
        public List<string> LdapAdminLimits { get; set; }
        public DateTime CollectedUtc { get; set; }
    }

    public sealed class OptionalFeature
    {
        public string Name { get; set; }
        public string Guid { get; set; }
        public bool Enabled { get; set; }
    }

    public sealed class ForestFact
    {
        public ForestFact(string area, string name, string value, string explain, Risk risk = Risk.None)
        { Area = area; Name = name; Value = value; Explain = explain; Risk = risk; }
        public string Area { get; private set; }
        public string Name { get; private set; }
        public string Value { get; private set; }
        public string Explain { get; private set; }
        public Risk Risk { get; private set; }
    }

    public static class ForestInterpreter
    {
        /// <summary>msDS-Behavior-Version / *Functionality values ([MS-ADTS] 6.1.4.2).</summary>
        public static string FunctionalLevelName(int? level)
        {
            if (level == null) return "unknown";
            switch (level.Value)
            {
                case 0: return "Windows 2000";
                case 1: return "Windows Server 2003 interim";
                case 2: return "Windows Server 2003";
                case 3: return "Windows Server 2008";
                case 4: return "Windows Server 2008 R2";
                case 5: return "Windows Server 2012";
                case 6: return "Windows Server 2012 R2";
                case 7: return "Windows Server 2016";
                case 10: return "Windows Server 2025";
                default: return "level " + level + " (not in the ADLens catalog: newer or preview build?)";
            }
        }

        /// <summary>objectVersion on CN=Schema.</summary>
        public static string SchemaVersionName(int? v)
        {
            if (v == null) return "unknown";
            switch (v.Value)
            {
                case 13: return "Windows 2000 Server";
                case 30: return "Windows Server 2003";
                case 31: return "Windows Server 2003 R2";
                case 44: return "Windows Server 2008";
                case 47: return "Windows Server 2008 R2";
                case 56: return "Windows Server 2012";
                case 69: return "Windows Server 2012 R2";
                case 87: return "Windows Server 2016";
                case 88: return "Windows Server 2019 / 2022";
                case 91: return "Windows Server 2025";
                default: return v > 91 ? v + " (newer than Windows Server 2025: preview build?)" : v + " (not in the ADLens catalog)";
            }
        }

        public static List<ForestFact> Interpret(ForestSnapshot s)
        {
            var f = new List<ForestFact>
            {
                new ForestFact("Levels", "Forest functional level", s.ForestFunctionality + " = " + FunctionalLevelName(s.ForestFunctionality),
                    "Lowest DC OS allowed in the forest; unlocks forest-wide features. rootDSE forestFunctionality."),
                new ForestFact("Levels", "Domain functional level", s.DomainFunctionality + " = " + FunctionalLevelName(s.DomainFunctionality),
                    "Lowest DC OS allowed in this domain. rootDSE domainFunctionality."),
                new ForestFact("Levels", "This DC's level", s.DomainControllerFunctionality + " = " + FunctionalLevelName(s.DomainControllerFunctionality),
                    "OS level of the DC that answered. rootDSE domainControllerFunctionality."),
                new ForestFact("Schema", "Schema version", s.SchemaObjectVersion + " = " + SchemaVersionName(s.SchemaObjectVersion),
                    "objectVersion on the schema partition head; raised by adprep /forestprep."),
            };

            f.Add(new ForestFact("Lifetimes", "tombstoneLifetime",
                s.TombstoneLifetime == null ? "not set (60 days default)" : s.TombstoneLifetime + " days",
                "How long deleted objects stay as tombstones. Never restore a backup older than this (lingering objects).",
                s.TombstoneLifetime != null && s.TombstoneLifetime < 60 ? Risk.Medium : Risk.None));
            f.Add(new ForestFact("Lifetimes", "msDS-DeletedObjectLifetime",
                s.DeletedObjectLifetime == null ? "not set (uses tombstoneLifetime)" : s.DeletedObjectLifetime + " days",
                "With Recycle Bin on: how long a deleted object can still be restored with all attributes."));

            foreach (var of in s.OptionalFeatures)
                f.Add(new ForestFact("Optional features", of.Name, of.Enabled ? "ENABLED" : "available, not enabled",
                    "Optional feature" + (of.Guid == null ? "" : " " + of.Guid) + ". Enabling is one-way: it cannot be turned off.",
                    of.Enabled ? Risk.None : Risk.Info));

            foreach (var lim in s.LdapAdminLimits.OrderBy(x => x))
            {
                int eq = lim.IndexOf('=');
                f.Add(new ForestFact("LDAP query policy", eq > 0 ? lim.Substring(0, eq) : lim, eq > 0 ? lim.Substring(eq + 1) : "",
                    "From CN=Default Query Policy (lDAPAdminLimits). Per-DC policies can override it."));
            }

            var heur = DsHeuristics.Decode(s.DsHeuristics);
            f.Add(new ForestFact("dSHeuristics", "Value", s.DsHeuristics ?? "(not set: all defaults)",
                "Forest-wide hidden switches. Run 'adlens switch get' for the full decode.",
                heur.NonDefault.Count == 0 ? Risk.None : heur.NonDefault.Max(x => x.Risk)));
            foreach (var nd in heur.NonDefault)
                f.Add(new ForestFact("dSHeuristics", "pos " + nd.Positions + " " + nd.Name, nd.RawValue ?? "", nd.Meaning, nd.Risk));
            foreach (var u in heur.UnknownPositions)
                f.Add(new ForestFact("dSHeuristics", "unknown position", "", u, Risk.Info));
            return f;
        }
    }
}
