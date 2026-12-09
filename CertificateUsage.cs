using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace MiniCa;

internal static class CertificateUsage
{
    internal static readonly (string Name, string Label)[] EkuChoices =
    [
        ("serverAuth", "TLS server authentication"),
        ("clientAuth", "TLS client authentication"),
        ("codeSigning", "Code signing"),
        ("emailProtection", "Email protection (S/MIME)"),
        ("timeStamping", "Time stamping"),
        ("ocspSigning", "OCSP response signing"),
        ("any", "Any extended key usage"),
    ];

    internal static readonly (string Name, string Label)[] KuChoices =
    [
        ("digitalSignature", "Digital signature"),
        ("nonRepudiation", "Content commitment (non-repudiation)"),
        ("keyEncipherment", "Key encipherment"),
        ("dataEncipherment", "Data encipherment"),
        ("keyAgreement", "Key agreement"),
        ("keyCertSign", "Certificate signing (CA)"),
        ("crlSign", "CRL signing"),
        ("encipherOnly", "Encipher only (requires key agreement)"),
        ("decipherOnly", "Decipher only (requires key agreement)"),
    ];

    internal static string[] EkuOids(string eku) =>
        Program.ParseEku(eku).Cast<Oid>().Select(oid => oid.Value!).Distinct(StringComparer.Ordinal).ToArray();

    internal static string[] KuNames(X509KeyUsageFlags flags) =>
        KuChoices.Where(choice => flags.HasFlag(Program.ParseKeyUsage(choice.Name))).Select(choice => choice.Name).ToArray();

    internal static X509KeyUsageFlags EffectiveKeyUsage(CertificateOptions options) =>
        options.KeyUsage is string usage ? Program.ParseKeyUsage(usage) : Program.DefaultKeyUsage(options.Role, options.KeyType);

    internal static string DescribeKeyUsage(X509KeyUsageFlags flags) =>
        flags == X509KeyUsageFlags.None ? "None" : string.Join(Environment.NewLine,
            KuNames(flags).Select(name => $"{name}: {KuChoices.First(choice => choice.Name == name).Label}"));

    internal static int IssuerLifetimeDays(X509Certificate2 issuer) =>
        (int)Math.Floor((issuer.NotAfter.ToUniversalTime() - DateTime.UtcNow.AddHours(-1)).TotalDays);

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
        if (!MLDsa.IsSupported && Program.MlDsaName(issuer.PublicKey.Oid.Value ?? "") is not null)
            throw new CaToolException("This platform cannot use the selected ML-DSA issuer.");
    }

    internal static void ValidateIssuerEkus(X509Certificate2 issuer, string? eku)
    {
        var extension = issuer.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();
        if (extension is null) return;
        var allowed = extension.EnhancedKeyUsages.Cast<Oid>()
            .Select(oid => oid.Value!).ToHashSet(StringComparer.Ordinal);
        if (allowed.Contains("2.5.29.37.0")) return;
        string[] requested = EkuOids(eku ?? "");
        if (requested.Length == 0)
            throw new CaToolException("Issuer EKU restrictions require explicit child EKUs. Select purposes allowed by the issuer.");
        string[] denied = requested.Where(oid => !allowed.Contains(oid)).ToArray();
        if (denied.Length > 0)
            throw new CaToolException($"Issuer EKU restrictions do not permit: {string.Join(", ", denied)}.");
    }

    internal static X509KeyUsageFlags Suggest(CertRole role, KeyType keyType, string eku)
    {
        if (role != CertRole.Leaf)
            return Program.DefaultKeyUsage(role, keyType);

        string[] oids = EkuOids(eku);
        X509KeyUsageFlags flags = X509KeyUsageFlags.DigitalSignature;
        if (keyType == KeyType.Rsa &&
            oids.Any(oid => oid is "1.3.6.1.5.5.7.3.1" or "1.3.6.1.5.5.7.3.4" or "2.5.29.37.0"))
            flags |= X509KeyUsageFlags.KeyEncipherment;
        return flags;
    }

    internal static (IReadOnlyList<string> Errors, IReadOnlyList<string> Warnings) Check(
        CertRole role, KeyType keyType, string eku, X509KeyUsageFlags flags)
    {
        var errors = new List<string>();
        var warnings = new List<string>();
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
            Require("1.3.6.1.5.5.7.3.1", "TLS server authentication",
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.KeyAgreement);
            Require("1.3.6.1.5.5.7.3.2", "TLS client authentication",
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyAgreement);
            Require("1.3.6.1.5.5.7.3.3", "Code signing", X509KeyUsageFlags.DigitalSignature);
            Require("1.3.6.1.5.5.7.3.4", "Email protection",
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation |
                X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.KeyAgreement);
            Require("1.3.6.1.5.5.7.3.8", "Time stamping",
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation);
            Require("1.3.6.1.5.5.7.3.9", "OCSP response signing",
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation);
        }
        if (isCa && oids.Length > 0)
            warnings.Add("An EKU on this CA can limit the purposes allowed for certificates it issues.");
        if (!isCa && flags.HasFlag(X509KeyUsageFlags.CrlSign))
            warnings.Add("CRL signing on a leaf is unusual; use it only for a dedicated CRL signer.");
        if (oids.Contains("2.5.29.37.0", StringComparer.Ordinal))
            warnings.Add(isCa
                ? "Any extended key usage leaves MiniCA issuance unrestricted. Applications may still require a specific EKU."
                : "Any extended key usage does not guarantee acceptance by applications that require a specific EKU.");
        if (oids.Contains("1.3.6.1.5.5.7.3.8", StringComparer.Ordinal))
            warnings.Add("RFC 3161 time stamping requires a critical, time-stamping-only EKU. MiniCA emits noncritical EKU extensions.");
        string[] known = EkuChoices.SelectMany(choice => EkuOids(choice.Name)).ToArray();
        if (oids.Any(oid => !known.Contains(oid, StringComparer.Ordinal)))
            warnings.Add("Custom EKU OIDs need application-specific KU checks; MiniCA cannot infer their requirements.");
        return (errors, warnings);

        void Require(string oid, string purpose, X509KeyUsageFlags permitted)
        {
            if (oids.Contains(oid, StringComparer.Ordinal) && (flags & permitted) == 0)
                errors.Add($"{purpose} needs at least one of: {string.Join(", ", KuNames(permitted))}.");
        }
    }
}
