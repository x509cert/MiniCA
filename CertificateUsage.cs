using System.Collections.Frozen;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace MiniCa;

internal sealed record EkuChoice(string Name, string Oid, string Label);

internal sealed record KeyUsageChoice(X509KeyUsageFlags Flag, string Name, string Label);

internal static class CertificateUsage
{
    internal const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";
    internal const string ClientAuthOid = "1.3.6.1.5.5.7.3.2";
    internal const string CodeSigningOid = "1.3.6.1.5.5.7.3.3";
    internal const string EmailProtectionOid = "1.3.6.1.5.5.7.3.4";
    internal const string TimeStampingOid = "1.3.6.1.5.5.7.3.8";
    internal const string OcspSigningOid = "1.3.6.1.5.5.7.3.9";
    internal const string AnyEkuOid = "2.5.29.37.0";

    internal static readonly EkuChoice[] EkuChoices =
    [
        new("serverAuth", ServerAuthOid, "TLS server authentication"),
        new("clientAuth", ClientAuthOid, "TLS client authentication"),
        new("codeSigning", CodeSigningOid, "Code signing"),
        new("emailProtection", EmailProtectionOid, "Email protection (S/MIME)"),
        new("timeStamping", TimeStampingOid, "Time stamping"),
        new("ocspSigning", OcspSigningOid, "OCSP response signing"),
        new("any", AnyEkuOid, "Any extended key usage"),
    ];

    internal static readonly KeyUsageChoice[] KuChoices =
    [
        new(X509KeyUsageFlags.DigitalSignature, "digitalSignature", "Digital signature"),
        new(X509KeyUsageFlags.NonRepudiation, "nonRepudiation", "Content commitment (non-repudiation)"),
        new(X509KeyUsageFlags.KeyEncipherment, "keyEncipherment", "Key encipherment"),
        new(X509KeyUsageFlags.DataEncipherment, "dataEncipherment", "Data encipherment"),
        new(X509KeyUsageFlags.KeyAgreement, "keyAgreement", "Key agreement"),
        new(X509KeyUsageFlags.KeyCertSign, "keyCertSign", "Certificate signing (CA)"),
        new(X509KeyUsageFlags.CrlSign, "crlSign", "CRL signing"),
        new(X509KeyUsageFlags.EncipherOnly, "encipherOnly", "Encipher only (requires key agreement)"),
        new(X509KeyUsageFlags.DecipherOnly, "decipherOnly", "Decipher only (requires key agreement)"),
    ];

    private static readonly FrozenDictionary<string, string> EkuOidByName =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["serverAuth"] = ServerAuthOid,
            ["clientAuth"] = ClientAuthOid,
            ["codeSigning"] = CodeSigningOid,
            ["emailProtection"] = EmailProtectionOid,
            ["timeStamping"] = TimeStampingOid,
            ["ocspSigning"] = OcspSigningOid,
            ["any"] = AnyEkuOid,
            ["anyExtendedKeyUsage"] = AnyEkuOid,
        }.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);

    internal static readonly FrozenSet<string> KnownEkuOids =
        EkuChoices.Select(choice => choice.Oid).ToFrozenSet(StringComparer.Ordinal);

    internal static readonly FrozenDictionary<string, EkuChoice> EkuChoiceByName =
        EkuChoices.ToFrozenDictionary(choice => choice.Name, StringComparer.Ordinal);

    internal static readonly FrozenDictionary<string, KeyUsageChoice> KuChoiceByName =
        KuChoices.ToFrozenDictionary(choice => choice.Name, StringComparer.Ordinal);

    private static readonly FrozenDictionary<string, X509KeyUsageFlags> KuFlagByToken =
        new Dictionary<string, X509KeyUsageFlags>(StringComparer.OrdinalIgnoreCase)
        {
            ["digitalSignature"] = X509KeyUsageFlags.DigitalSignature,
            ["sign"] = X509KeyUsageFlags.DigitalSignature,
            ["nonRepudiation"] = X509KeyUsageFlags.NonRepudiation,
            ["contentCommitment"] = X509KeyUsageFlags.NonRepudiation,
            ["keyEncipherment"] = X509KeyUsageFlags.KeyEncipherment,
            ["keyEnc"] = X509KeyUsageFlags.KeyEncipherment,
            ["dataEncipherment"] = X509KeyUsageFlags.DataEncipherment,
            ["keyAgreement"] = X509KeyUsageFlags.KeyAgreement,
            ["keyCertSign"] = X509KeyUsageFlags.KeyCertSign,
            ["certSign"] = X509KeyUsageFlags.KeyCertSign,
            ["crlSign"] = X509KeyUsageFlags.CrlSign,
            ["encipherOnly"] = X509KeyUsageFlags.EncipherOnly,
            ["decipherOnly"] = X509KeyUsageFlags.DecipherOnly,
        }.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);

    internal static readonly FrozenDictionary<string, string> MlDsaNames =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["2.16.840.1.101.3.4.3.17"] = "ML-DSA-44",
            ["2.16.840.1.101.3.4.3.18"] = "ML-DSA-65",
            ["2.16.840.1.101.3.4.3.19"] = "ML-DSA-87",
        }.ToFrozenDictionary(StringComparer.Ordinal);

    internal static readonly FrozenDictionary<string, string> KnownOidNames =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["2.5.29.19"] = "Basic Constraints",
            ["2.5.29.15"] = "Key Usage",
            ["2.5.29.37"] = "Extended Key Usage",
            [AnyEkuOid] = "Any Extended Key Usage",
            ["2.5.29.14"] = "Subject Key Identifier",
            ["2.5.29.35"] = "Authority Key Identifier",
            ["2.5.29.17"] = "Subject Alternative Name",
            ["2.5.29.31"] = "CRL Distribution Points",
            ["1.3.6.1.5.5.7.1.1"] = "Authority Information Access",
            [ServerAuthOid] = "TLS Server Authentication",
            [ClientAuthOid] = "TLS Client Authentication",
            [CodeSigningOid] = "Code Signing",
            [EmailProtectionOid] = "Email Protection",
            [TimeStampingOid] = "Time Stamping",
            [OcspSigningOid] = "OCSP Signing",
            ["1.2.840.113549.1.1.11"] = "sha256WithRSAEncryption",
            ["1.2.840.113549.1.1.12"] = "sha384WithRSAEncryption",
            ["1.2.840.113549.1.1.13"] = "sha512WithRSAEncryption",
            ["1.2.840.10045.4.3.2"] = "ecdsa-with-SHA256",
            ["1.2.840.10045.4.3.3"] = "ecdsa-with-SHA384",
            ["1.2.840.10045.4.3.4"] = "ecdsa-with-SHA512",
        }.ToFrozenDictionary(StringComparer.Ordinal);

    internal static string? MlDsaName(string oid) =>
        MlDsaNames.TryGetValue(oid, out string? name) ? name : null;

    internal static string? KnownOidName(string oid) =>
        KnownOidNames.TryGetValue(oid, out string? name) ? name : null;

    internal static X509KeyUsageFlags ParseKeyUsage(string spec)
    {
        X509KeyUsageFlags flags = X509KeyUsageFlags.None;
        foreach (string token in Utils.SplitList(spec))
        {
            if (!KuFlagByToken.TryGetValue(token, out X509KeyUsageFlags flag))
                throw new CaToolException($"unknown key usage '{token}'.");
            flags |= flag;
        }
        return flags;
    }

    internal static OidCollection ParseEku(string spec)
    {
        var oids = new OidCollection();
        foreach (string token in Utils.SplitList(spec))
        {
            string oid = EkuOidByName.TryGetValue(token, out string? known)
                ? known
                : ValidateRawOid(token);
            oids.Add(new Oid(oid));
        }
        return oids;
    }

    internal static string ValidateRawOid(string token)
    {
        if (token.Length == 0 || !token.All(c => char.IsAsciiDigit(c) || c == '.'))
            throw new CaToolException($"unknown EKU '{token}'.");
        try
        {
            var writer = new AsnWriter(AsnEncodingRules.DER);
            writer.WriteObjectIdentifier(token);
            return token;
        }
        catch (Exception ex) when (ex is ArgumentException or CryptographicException)
        {
            throw new CaToolException($"invalid EKU OID '{token}'.");
        }
    }

    internal static string[] EkuOids(string eku) =>
        [.. ParseEku(eku).Cast<Oid>().Select(oid => oid.Value!).Distinct(StringComparer.Ordinal)];

    internal static bool IsCodeSigningOnly(string? ekuSpec)
    {
        if (string.IsNullOrWhiteSpace(ekuSpec)) return false;
        string[] oids = EkuOids(ekuSpec);
        return oids.Length == 1 && oids[0] == CodeSigningOid;
    }

    internal static string[] KuNames(X509KeyUsageFlags flags) =>
        [.. KuChoices.Where(choice => flags.HasFlag(choice.Flag)).Select(choice => choice.Name)];

    internal static X509KeyUsageFlags EffectiveKeyUsage(CertificateOptions options) =>
        options.KeyUsage is string usage ? ParseKeyUsage(usage) : CertificateEngine.DefaultKeyUsage(options.Role, options.KeyType);

    internal static string DescribeKeyUsage(X509KeyUsageFlags flags) =>
        flags == X509KeyUsageFlags.None
            ? "None"
            : string.Join(Environment.NewLine,
                KuChoices.Where(choice => flags.HasFlag(choice.Flag))
                    .Select(choice => $"{choice.Name}: {choice.Label}"));

    internal static int IssuerLifetimeDays(X509Certificate2 issuer) =>
        (int)Math.Floor((issuer.NotAfter.ToUniversalTime() - DateTime.UtcNow).TotalDays);

    internal static void ValidateIssuer(X509Certificate2 issuer, CertRole childRole)
    {
        if (!issuer.HasPrivateKey)
            throw new CaToolException("The issuer does not contain a private key.");
        var constraints = issuer.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault();
        if (constraints?.CertificateAuthority != true)
            throw new CaToolException("Choose a CA certificate, not a leaf certificate.");
        if (childRole == CertRole.Subordinate && constraints.HasPathLengthConstraint && constraints.PathLengthConstraint == 0)
            throw new CaToolException("This issuer's path length permits leaf certificates only.");
        var usage = issuer.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
        if (usage is not null && !usage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyCertSign))
            throw new CaToolException("The issuer's key usage does not permit certificate signing.");
        if (issuer.NotBefore.ToUniversalTime() > DateTime.UtcNow || IssuerLifetimeDays(issuer) < 1)
            throw new CaToolException("Choose an issuer that is valid now and has at least one day remaining.");
        if (!MLDsa.IsSupported && MlDsaName(issuer.PublicKey.Oid.Value ?? "") is not null)
            throw new CaToolException("This platform cannot use the selected ML-DSA issuer.");
    }

    internal static string[]? IssuerEkuOids(X509Certificate2? issuer) =>
        issuer?.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault()
            ?.EnhancedKeyUsages.Cast<Oid>().Select(oid => oid.Value!).ToArray();

    internal static string? CheckIssuerEkus(string[]? allowed, string? eku)
    {
        if (allowed is null || allowed.Contains(AnyEkuOid, StringComparer.Ordinal)) return null;
        string[] requested = EkuOids(eku ?? "");
        if (requested.Length == 0)
            return "Issuer EKU restrictions require explicit child EKUs. Select purposes allowed by the issuer.";
        string[] denied = [.. requested.Except(allowed, StringComparer.Ordinal)];
        return denied.Length == 0 ? null : $"Issuer EKU restrictions do not permit: {string.Join(", ", denied)}.";
    }

    internal static void ValidateIssuerEkus(X509Certificate2 issuer, string? eku)
    {
        if (CheckIssuerEkus(IssuerEkuOids(issuer), eku) is string error)
            throw new CaToolException(error);
    }

    internal static X509KeyUsageFlags Suggest(CertRole role, KeyType keyType, string eku)
    {
        if (role != CertRole.Leaf)
            return CertificateEngine.DefaultKeyUsage(role, keyType);

        string[] oids = EkuOids(eku);
        X509KeyUsageFlags flags = X509KeyUsageFlags.DigitalSignature;
        if (keyType == KeyType.Rsa &&
            oids.Any(oid => oid is ServerAuthOid or EmailProtectionOid or AnyEkuOid))
            flags |= X509KeyUsageFlags.KeyEncipherment;
        return flags;
    }

    internal static (IReadOnlyList<string> Errors, IReadOnlyList<string> Warnings) Check(
        CertRole role, KeyType keyType, string eku, X509KeyUsageFlags flags)
    {
        List<string> errors = [];
        List<string> warnings = [];
        string[] oids = EkuOids(eku);
        bool isCa = role != CertRole.Leaf;
        if (flags == X509KeyUsageFlags.None)
            errors.Add("Select at least one key usage.");
        if (isCa && !flags.HasFlag(X509KeyUsageFlags.KeyCertSign))
            errors.Add("A CA needs certificate signing (keyCertSign).");
        if (!isCa && flags.HasFlag(X509KeyUsageFlags.KeyCertSign))
            errors.Add("A leaf cannot have certificate signing (keyCertSign). Create a CA instead.");

        const X509KeyUsageFlags encryption = X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DataEncipherment;
        const X509KeyUsageFlags agreement = X509KeyUsageFlags.KeyAgreement |
            X509KeyUsageFlags.EncipherOnly | X509KeyUsageFlags.DecipherOnly;
        if (keyType != KeyType.Rsa && (flags & encryption) != 0)
            errors.Add("ECDSA and ML-DSA keys cannot use key encipherment or data encipherment.");
        if (keyType != KeyType.Ecc && (flags & agreement) != 0)
            errors.Add("RSA and ML-DSA keys cannot use key agreement.");
        if ((flags & (X509KeyUsageFlags.EncipherOnly | X509KeyUsageFlags.DecipherOnly)) != 0 &&
            !flags.HasFlag(X509KeyUsageFlags.KeyAgreement))
            errors.Add("Encipher only and decipher only require key agreement.");
        if (keyType == KeyType.Ecc && flags.HasFlag(X509KeyUsageFlags.KeyAgreement))
            warnings.Add("MiniCA generates ECDSA keys. Key agreement requires a compatible ECDH consumer.");

        // CA EKUs constrain descendant purposes; they do not turn the CA's signing key into a leaf key.
        if (!isCa)
        {
            Require(ServerAuthOid, "TLS server authentication",
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.KeyAgreement);
            Require(ClientAuthOid, "TLS client authentication",
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyAgreement);
            Require(CodeSigningOid, "Code signing", X509KeyUsageFlags.DigitalSignature);
            Require(EmailProtectionOid, "Email protection",
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation |
                X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.KeyAgreement);
            Require(TimeStampingOid, "Time stamping",
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation);
            Require(OcspSigningOid, "OCSP response signing",
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation);
        }
        if (isCa && oids.Length > 0)
            warnings.Add("An EKU on this CA can limit the purposes allowed for certificates it issues.");
        if (!isCa && flags.HasFlag(X509KeyUsageFlags.CrlSign))
            warnings.Add("CRL signing on a leaf is unusual; use it only for a dedicated CRL signer.");
        if (oids.Contains(AnyEkuOid, StringComparer.Ordinal))
            warnings.Add(isCa
                ? "Any extended key usage leaves MiniCA issuance unrestricted. Applications may still require a specific EKU."
                : "Any extended key usage does not guarantee acceptance by applications that require a specific EKU.");
        if (oids.Contains(TimeStampingOid, StringComparer.Ordinal))
            warnings.Add("RFC 3161 time stamping requires a critical, time-stamping-only EKU. MiniCA emits noncritical EKU extensions.");
        if (oids.Any(oid => !KnownEkuOids.Contains(oid)))
            warnings.Add("Custom EKU OIDs need application-specific KU checks; MiniCA cannot infer their requirements.");
        return (errors, warnings);

        void Require(string oid, string purpose, X509KeyUsageFlags permitted)
        {
            if (oids.Contains(oid, StringComparer.Ordinal) && (flags & permitted) == 0)
                errors.Add($"{purpose} needs at least one of: {string.Join(", ", KuNames(permitted))}.");
        }
    }
}
