// ADLens - Branding.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
// Product identity. Change naming, version and contact texts here only.
namespace ADLens
{
    public static class Branding
    {
        public const string Name = "ADLens";
        public const string Binary = "ADLens.exe";
        public const string Title = "ADInternals Lens";
        public const string Version = "1.2.1";
        public const string BuildDate = "2026-12-04";
        public const string Classification = "Open source (MIT License)";
        public const string Author = "Jinish Kunjilikkattil";
        public const string AuthorRole = "Active Directory Engineer & Researcher";
        public const string Team = "ADInternals Hub";
        public const string Website = "https://adinternalshub.com/";
        public const string Project = "https://github.com/adinternalshub/ADLens";
        public const string Email = "support@adinternalshub.com";
        public const string License = "MIT License";
        public const string Copyright = "Copyright (c) 2026 Jinish Kunjilikkattil. Released under the MIT License. See LICENSE for details.";

        public const string Tagline = "See inside Active Directory, safely - hidden switches, bit flags and the replication history of every object";

        public const string Summary =
            "ADInternals Lens reads what Active Directory keeps hidden and explains it in plain English. The Risk Scan checks the whole domain " +
            "read-only for risky account flags, weak Kerberos encryption, delegation, trusts and forest settings, with a recommendation and fix for " +
            "each finding. The Replication Time Machine " +
            "shows who changed what, where and when for any user, group or computer - attribute by attribute and group member by group " +
            "member - compares the object on every domain controller to find changes that have not replicated, and asks the originating " +
            "DC's Security log who made the change. The Switch Explorer decodes the forest-wide dSHeuristics string and builds safe change " +
            "plans. Decoders turn userAccountControl, Kerberos encryption types, searchFlags, systemFlags, trustAttributes and AD time " +
            "values into names. Every result shows how it works inside AD and the native command that proves it.";

        public static readonly string[] HowItWorks = new string[]
        {
            "Reads with LDAP search requests only, signed and sealed, as the signed-in user, an account you type in, or a smart card / Windows Hello credential - no RSAT, no PowerShell modules, PAW friendly.",
            "Replication history comes from the constructed attributes msDS-ReplAttributeMetaData and msDS-ReplValueMetaData, read with ranged retrieval.",
            "The cross-DC view reads the same object from every DC that holds its domain partition and compares version and originating stamp.",
            "'Who did it' queries only the originating DC's Security log, in a short time window, for the event IDs that match the changed attribute.",
            "The Risk Scan runs paged LDAP searches with bitwise filters and reads the domain policy, krbtgt, trusts and forest settings; fixes are only suggested.",
            "Every switch, flag and time value is explained in the reference guide (docs/REFERENCE.md), generated from the same knowledge base the tool uses.",
            "Writes HTML reports and JSON snapshots. It changes nothing in the directory and nothing on the domain controllers."
        };

        public const string Requirements =
            "Windows 10/11 or Windows Server 2012 R2 and later with .NET Framework 4.5 or later. Runs as a normal user - no elevation, no runas. " +
            "Any authenticated domain account can read the directory data. 'Who did it' needs read access to the Security log of the originating " +
            "DC (Event Log Readers) and Remote Event Log Management (RPC); event 5136 also needs 'Audit Directory Service Changes' and a SACL.";

        public static readonly string[][] ReleaseNotes = new string[][]
        {
            new string[] { "1.2.1", "2027-01-01", "Packaging and citation release. No change to what the tool does. Added a privacy policy (PRIVACY.md), CITATION.cff with the author ORCID iD, a code signing policy, winget and Scoop manifests, one-line install instructions, and SHA-256 hashes in every release. Each release is now archived on Zenodo with a DOI." },
            new string[] { "1.2.0", "2026-12-04", "Attribute Exposure: for every attribute in the schema, which broad groups (Everyone, Authenticated Users, Domain Users, Pre-Windows 2000 Compatible Access, Anonymous) can read it, judged from the real permissions; sensitive attributes (LAPS, BitLocker, gMSA, userPassword, credential roaming) first; counts what the scanning account could read without reading values. New Risk Scan checks: Pre-Windows 2000 Compatible Access members, passwords in description/info, gMSA retrievers, custom secret-like attributes without the confidential bit, Audit Directory Service Changes in the DC GPOs. Time Machine: tampering signs (future time stamps, risky changes from DCs that no longer exist)." },
            new string[] { "1.0.0", "2026-12-03", "First release: Risk Scan (domain-wide, read-only, with recommendations and fix commands), reference guide for every switch and flag, Replication Time Machine (timeline, operations, cross-DC comparison, who-did-it from the Security log, HTML report, JSON snapshots), Switch Explorer for dSHeuristics with safe change plans, forest overview, flag and time decoders, window and command-line modes in one executable, alternate account without runas." }
        };
    }
}
