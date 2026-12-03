// ADLens - Flags.cs
// Project: ADLens | Author: Jinish Kunjilikkattil | https://adinternalshub.com/ | MIT License
using System;
using System.Collections.Generic;
using System.Linq;

namespace ADLens.Core
{
    /// <summary>One bit inside a bit-flag attribute such as userAccountControl.</summary>
    public sealed class FlagBit
    {
        public FlagBit(ulong value, string name, string meaning, Risk risk = Risk.None, string note = null)
        {
            Value = value; Name = name; Meaning = meaning; Risk = risk; Note = note;
        }
        public ulong Value { get; private set; }
        public string Name { get; private set; }
        public string Meaning { get; private set; }
        public Risk Risk { get; private set; }
        public string Note { get; private set; }
        public string Hex { get { return "0x" + Value.ToString("X"); } }
    }

    /// <summary>The dictionary for one bit-flag attribute.</summary>
    public sealed class FlagSet
    {
        public string Id; public string[] Aliases; public string Attribute; public string Title;
        public string Explain; public string NativeCommand; public FlagBit[] Bits;
    }

    public sealed class FlagDecodeResult
    {
        public string Decoder { get; set; }
        public string Attribute { get; set; }
        public string Input { get; set; }
        public ulong Value { get; set; }
        public string Hex { get; set; }
        public List<FlagBit> SetFlags { get; set; }
        public ulong UnknownBits { get; set; }
        public Risk HighestRisk { get; set; }
        public List<string> LdapFilters { get; set; }
        public string Explain { get; set; }
        public string NativeCommand { get; set; }
    }

    /// <summary>Built-in flag dictionaries. Sources: [MS-ADTS] 2.2 flag tables, [MS-KILE] 2.2.7.</summary>
    public static class FlagCatalog
    {
        private static FlagBit B(ulong v, string n, string m, Risk r = Risk.None, string note = null) { return new FlagBit(v, n, m, r, note); }

        public static readonly FlagSet UserAccountControl = new FlagSet
        {
            Id = "uac", Aliases = new[] { "useraccountcontrol" }, Attribute = "userAccountControl",
            Title = "User Account Control flags",
            Explain = "userAccountControl is a 32-bit number where each bit switches an account behaviour on or off. " +
                      "ADUC shows it as check boxes; the directory stores only the sum of the bits. Some bits " +
                      "(LOCKOUT, PASSWORD_EXPIRED, PASSWD_CANT_CHANGE) are not really stored here: read " +
                      "msDS-User-Account-Control-Computed or the ACL instead.",
            NativeCommand = "Get-ADUser <name> -Properties userAccountControl,'msDS-User-Account-Control-Computed'",
            Bits = new[]
            {
                B(0x1, "SCRIPT", "A logon script runs (legacy flag)."),
                B(0x2, "ACCOUNTDISABLE", "The account is disabled.", Risk.Info),
                B(0x8, "HOMEDIR_REQUIRED", "A home folder is required."),
                B(0x10, "LOCKOUT", "Legacy lockout bit.", Risk.Info, "Real lockout state lives in lockoutTime / msDS-User-Account-Control-Computed."),
                B(0x20, "PASSWD_NOTREQD", "The account may have an empty password; policy is not enforced when it is set.", Risk.High),
                B(0x40, "PASSWD_CANT_CHANGE", "User cannot change password.", Risk.Info, "Not enforced by this bit: it is a Deny ACE on 'Change Password'."),
                B(0x80, "ENCRYPTED_TEXT_PWD_ALLOWED", "Password is stored with reversible encryption.", Risk.High),
                B(0x100, "TEMP_DUPLICATE_ACCOUNT", "Local account for a user from another domain (legacy)."),
                B(0x200, "NORMAL_ACCOUNT", "A normal user account."),
                B(0x800, "INTERDOMAIN_TRUST_ACCOUNT", "Trust account for a domain that trusts this domain."),
                B(0x1000, "WORKSTATION_TRUST_ACCOUNT", "Computer account of a member workstation or server."),
                B(0x2000, "SERVER_TRUST_ACCOUNT", "Computer account of a writable domain controller."),
                B(0x10000, "DONT_EXPIRE_PASSWORD", "The password never expires.", Risk.Medium),
                B(0x20000, "MNS_LOGON_ACCOUNT", "Majority Node Set (cluster) logon account."),
                B(0x40000, "SMARTCARD_REQUIRED", "Interactive logon needs a smart card.", Risk.Info, "At domain functional level 2016+ the hidden NT hash can be rolled automatically."),
                B(0x80000, "TRUSTED_FOR_DELEGATION", "Unconstrained Kerberos delegation.", Risk.High, "Normal on DCs. On any other account it is a high-value attack target."),
                B(0x100000, "NOT_DELEGATED", "Account is sensitive and cannot be delegated (good for admins)."),
                B(0x200000, "USE_DES_KEY_ONLY", "Kerberos may use only DES keys.", Risk.High, "DES is disabled by default since Windows 7 / Server 2008 R2."),
                B(0x400000, "DONT_REQ_PREAUTH", "Kerberos pre-authentication is not required.", Risk.High, "Exposes the account to AS-REP roasting (offline password guessing)."),
                B(0x800000, "PASSWORD_EXPIRED", "The password has expired.", Risk.Info, "Computed bit: read msDS-User-Account-Control-Computed."),
                B(0x1000000, "TRUSTED_TO_AUTH_FOR_DELEGATION", "Constrained delegation with protocol transition (any authentication).", Risk.Medium),
                B(0x4000000, "PARTIAL_SECRETS_ACCOUNT", "Computer account of a read-only DC (RODC)."),
            }
        };

        public static readonly FlagSet SupportedEncryptionTypes = new FlagSet
        {
            Id = "enctypes", Aliases = new[] { "msds-supportedencryptiontypes", "etypes", "kerberos" },
            Attribute = "msDS-SupportedEncryptionTypes", Title = "Kerberos supported encryption types",
            Explain = "Tells the KDC which Kerberos encryption types the account accepts for tickets and session keys. " +
                      "If the attribute is empty (0) the KDC uses its own default (DefaultDomainSupportedEncTypes on the DC).",
            NativeCommand = "Get-ADObject <dn> -Properties 'msDS-SupportedEncryptionTypes'",
            Bits = new[]
            {
                B(0x1, "DES_CBC_CRC", "DES with CRC checksum.", Risk.High, "DES is broken and disabled by default."),
                B(0x2, "DES_CBC_MD5", "DES with MD5 checksum.", Risk.High, "DES is broken and disabled by default."),
                B(0x4, "RC4_HMAC", "RC4 (key = NT hash).", Risk.Medium, "Legacy. Plan your move to AES-only."),
                B(0x8, "AES128_CTS_HMAC_SHA1_96", "AES 128-bit."),
                B(0x10, "AES256_CTS_HMAC_SHA1_96", "AES 256-bit."),
                B(0x20, "AES256_CTS_HMAC_SHA1_96_SK", "Use an AES-256 session key even when the ticket uses RC4."),
                B(0x10000, "FAST_SUPPORTED", "Supports Kerberos armoring (FAST)."),
                B(0x20000, "COMPOUND_IDENTITY_SUPPORTED", "Supports compound identity (device claims)."),
                B(0x40000, "CLAIMS_SUPPORTED", "Supports claims (Dynamic Access Control)."),
                B(0x80000, "RESOURCE_SID_COMPRESSION_DISABLED", "Resource SID compression is disabled."),
            }
        };

        public static readonly FlagSet SearchFlags = new FlagSet
        {
            Id = "searchflags", Aliases = new[] { "search" }, Attribute = "searchFlags", Title = "Schema attribute searchFlags",
            Explain = "searchFlags on an attributeSchema object controls indexing, ANR, tombstone retention, " +
                      "confidentiality, auditing and the RODC filtered attribute set for that attribute.",
            NativeCommand = "Get-ADObject -SearchBase (Get-ADRootDSE).schemaNamingContext -LDAPFilter '(lDAPDisplayName=<attr>)' -Properties searchFlags",
            Bits = new[]
            {
                B(0x1, "fATTINDEX", "The attribute is indexed."),
                B(0x2, "fPDNTATTINDEX", "Index per container (parent + value)."),
                B(0x4, "fANR", "Part of Ambiguous Name Resolution searches."),
                B(0x8, "fPRESERVEONDELETE", "Value is kept when the object becomes a tombstone."),
                B(0x10, "fCOPY", "Copied when a user is copied in the UI (hint only)."),
                B(0x20, "fTUPLEINDEX", "Tuple index for medial (*abc*) searches."),
                B(0x40, "fSUBTREEATTINDEX", "Subtree index for VLV searches."),
                B(0x80, "fCONFIDENTIAL", "Confidential: reading needs CONTROL_ACCESS.", Risk.Info),
                B(0x100, "fNEVERVALUEAUDIT", "Value changes are never audited.", Risk.Low),
                B(0x200, "fRODCFilteredAttribute", "In the RODC filtered attribute set (not replicated to RODCs).", Risk.Info),
                B(0x400, "fEXTENDEDLINKTRACKING", "Extra link tracking for this linked attribute."),
                B(0x800, "fBASEONLY", "Returned only by base-scope searches."),
                B(0x1000, "fPARTITIONSECRET", "Treated as a secret of the partition."),
            }
        };

        public static readonly FlagSet SystemFlags = new FlagSet
        {
            Id = "systemflags", Aliases = new[] { "sysflags" }, Attribute = "systemFlags", Title = "systemFlags (schema and configuration objects)",
            Explain = "systemFlags describes how the system treats an object or schema attribute. The low bits (0x1-0x20) " +
                      "are shown with their attribute-schema meaning; on crossRef objects the same bits mean FLAG_CR_NTDS_NC / " +
                      "FLAG_CR_NTDS_DOMAIN / FLAG_CR_NTDS_NOT_GC_REPLICATED. LDAP returns a signed number, so negative input is accepted.",
            NativeCommand = "Get-ADObject <dn> -Properties systemFlags",
            Bits = new[]
            {
                B(0x1, "FLAG_ATTR_NOT_REPLICATED", "Attribute is not replicated (each DC has its own value)."),
                B(0x2, "FLAG_ATTR_REQ_PARTIAL_SET_MEMBER", "Attribute is forced into the Global Catalog (PAS)."),
                B(0x4, "FLAG_ATTR_IS_CONSTRUCTED", "Constructed attribute: computed on read, not stored."),
                B(0x8, "FLAG_ATTR_IS_OPERATIONAL", "Operational attribute: returned only when asked for by name."),
                B(0x10, "FLAG_SCHEMA_BASE_OBJECT", "Part of the base schema shipped with Windows."),
                B(0x20, "FLAG_ATTR_IS_RDN", "Can be used as an RDN attribute."),
                B(0x02000000, "FLAG_DISALLOW_MOVE_ON_DELETE", "Not moved to Deleted Objects when deleted."),
                B(0x04000000, "FLAG_DOMAIN_DISALLOW_MOVE", "Cannot be moved inside the domain."),
                B(0x08000000, "FLAG_DOMAIN_DISALLOW_RENAME", "Cannot be renamed inside the domain."),
                B(0x10000000, "FLAG_CONFIG_ALLOW_LIMITED_MOVE", "Limited move allowed in the configuration partition."),
                B(0x20000000, "FLAG_CONFIG_ALLOW_MOVE", "Can be moved in the configuration partition."),
                B(0x40000000, "FLAG_CONFIG_ALLOW_RENAME", "Can be renamed in the configuration partition."),
                B(0x80000000, "FLAG_DISALLOW_DELETE", "System object: cannot be deleted.", Risk.Info),
            }
        };

        public static readonly FlagSet TrustAttributes = new FlagSet
        {
            Id = "trust", Aliases = new[] { "trustattributes" }, Attribute = "trustAttributes", Title = "Trust attributes (trustedDomain objects)",
            Explain = "trustAttributes on a trustedDomain object (CN=System) defines the trust type and its security boundaries: " +
                      "SID filtering, selective authentication, TGT delegation and encryption.",
            NativeCommand = "Get-ADTrust -Filter * | Select Name,Direction,TrustAttributes",
            Bits = new[]
            {
                B(0x1, "NON_TRANSITIVE", "The trust is not transitive."),
                B(0x2, "UPLEVEL_ONLY", "Only Windows 2000 and later clients can use the trust."),
                B(0x4, "QUARANTINED_DOMAIN", "SID filtering is enabled (good for external trusts)."),
                B(0x8, "FOREST_TRANSITIVE", "Forest trust."),
                B(0x10, "CROSS_ORGANIZATION", "Selective authentication is enabled."),
                B(0x20, "WITHIN_FOREST", "Parent-child or tree-root trust inside the same forest."),
                B(0x40, "TREAT_AS_EXTERNAL", "Forest trust treated as external: SID history is allowed across it.", Risk.Medium),
                B(0x80, "USES_RC4_ENCRYPTION", "Trust keys use RC4.", Risk.Medium),
                B(0x100, "USES_AES_KEYS", "Trust keys use AES."),
                B(0x200, "CROSS_ORGANIZATION_NO_TGT_DELEGATION", "TGTs are not delegated across this trust."),
                B(0x400, "PIM_TRUST", "Privileged Identity Management (bastion forest) trust.", Risk.Info),
                B(0x800, "CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION", "TGT delegation (unconstrained) is allowed across this trust.", Risk.Medium),
            }
        };

        public static readonly FlagSet[] All = { UserAccountControl, SupportedEncryptionTypes, SearchFlags, SystemFlags, TrustAttributes };

        public static FlagSet Find(string idOrAlias)
        {
            return All.FirstOrDefault(s => Text.Same(s.Id, idOrAlias) || Text.Same(s.Attribute, idOrAlias) || s.Aliases.Any(a => Text.Same(a, idOrAlias)));
        }
    }

    public static class FlagDecoder
    {
        public static FlagDecodeResult Decode(FlagSet set, string input)
        {
            ulong value;
            if (!ValueParser.TryParseFlags(input, out value))
                throw new FormatException("'" + input + "' is not a number. Use decimal (66048), hex (0x10200) or a signed 32-bit value.");
            return Decode(set, value, input);
        }

        public static FlagDecodeResult Decode(FlagSet set, ulong value, string input)
        {
            var matched = set.Bits.Where(b => (value & b.Value) == b.Value).ToList();
            ulong known = set.Bits.Aggregate(0UL, (acc, b) => acc | b.Value);
            return new FlagDecodeResult
            {
                Decoder = set.Id, Attribute = set.Attribute, Input = input ?? value.ToString(),
                Value = value, Hex = "0x" + value.ToString("X"), SetFlags = matched, UnknownBits = value & ~known,
                HighestRisk = matched.Count == 0 ? Risk.None : matched.Max(b => b.Risk),
                LdapFilters = matched.Where(b => b.Risk >= Risk.Medium).Select(b => b.Name + ": " + ValueParser.BitAndFilter(set.Attribute, b.Value)).ToList(),
                Explain = set.Explain, NativeCommand = set.NativeCommand,
            };
        }

        /// <summary>Names to number, e.g. NORMAL_ACCOUNT,DONT_EXPIRE_PASSWORD gives 66048.</summary>
        public static ulong Encode(FlagSet set, IEnumerable<string> names)
        {
            ulong v = 0;
            foreach (var raw in names)
            {
                var n = raw.Trim();
                if (n.Length == 0) continue;
                var bit = set.Bits.FirstOrDefault(b => Text.Same(b.Name, n));
                if (bit == null) throw new ArgumentException("Unknown flag '" + n + "' for " + set.Attribute + ".");
                v |= bit.Value;
            }
            return v;
        }
    }
}
