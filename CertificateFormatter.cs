using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace MiniCa;

internal static class CertificateFormatter
{
    internal static string FormatDump(X509Certificate2 cert)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"Version          : v{cert.Version}");
        sb.AppendLine($"Serial Number    : {cert.SerialNumber}");
        sb.AppendLine($"Subject          : {cert.Subject}");
        sb.AppendLine($"Issuer           : {cert.Issuer}");
        sb.AppendLine($"Self-issued      : {(string.Equals(cert.Subject, cert.Issuer, StringComparison.Ordinal) ? "yes" : "no")}");
        sb.AppendLine($"Not Before       : {cert.NotBefore.ToUniversalTime():u}");
        sb.AppendLine($"Not After        : {cert.NotAfter.ToUniversalTime():u}");
        sb.AppendLine($"Signature Alg    : {Describe(cert.SignatureAlgorithm)}");
        sb.AppendLine($"Public Key       : {DescribePublicKey(cert)}");
        sb.AppendLine($"Has Private Key  : {cert.HasPrivateKey}");
        sb.AppendLine($"SHA-256 Thumb    : {cert.GetCertHashString(HashAlgorithmName.SHA256)}");
        sb.AppendLine($"SHA-1 Thumb      : {cert.Thumbprint}");
        sb.AppendLine();
        sb.AppendLine($"Extensions ({cert.Extensions.Count}):");
        foreach (X509Extension ext in cert.Extensions)
            AppendExtension(sb, ext);
        return sb.ToString();
    }

    internal static void AppendExtension(StringBuilder sb, X509Extension ext, bool includeOid = true)
    {
        string oid = ext.Oid?.Value ?? "?";
        string name = ext.Oid?.FriendlyName ?? CertificateUsage.KnownOidName(oid) ?? "Unknown";
        string oidLabel = includeOid ? $"[{oid}] " : "";
        sb.AppendLine($"  {oidLabel}{name}{(ext.Critical ? "  (critical)" : "")}");

        switch (ext)
        {
            case X509BasicConstraintsExtension bc:
                sb.AppendLine($"      CA={bc.CertificateAuthority}" +
                              (bc.HasPathLengthConstraint ? $", pathLen={bc.PathLengthConstraint}" : ""));
                break;
            case X509KeyUsageExtension ku:
                sb.AppendLine($"      {ku.KeyUsages}");
                break;
            case X509EnhancedKeyUsageExtension eku:
                foreach (Oid o in eku.EnhancedKeyUsages.Cast<Oid>())
                    sb.AppendLine($"      {o.FriendlyName ?? CertificateUsage.KnownOidName(o.Value ?? "") ?? o.Value} ({o.Value})");
                break;
            case X509SubjectKeyIdentifierExtension ski:
                sb.AppendLine($"      {ski.SubjectKeyIdentifier}");
                break;
            case X509AuthorityKeyIdentifierExtension aki:
                if (aki.KeyIdentifier is { } kid) sb.AppendLine($"      keyid: {Convert.ToHexString(kid.Span)}");
                if (aki.SerialNumber is { } sn) sb.AppendLine($"      serial: {Convert.ToHexString(sn.Span)}");
                break;
            case X509SubjectAlternativeNameExtension san:
                foreach (string d in san.EnumerateDnsNames()) sb.AppendLine($"      DNS: {d}");
                foreach (IPAddress ip in san.EnumerateIPAddresses()) sb.AppendLine($"      IP: {ip}");
                break;
            default:
                string formatted = ext.Format(multiLine: true).Replace("\r", "", StringComparison.Ordinal).TrimEnd();
                if (formatted.Length > 0)
                {
                    foreach (string line in formatted.Split('\n'))
                    {
                        if (line.Trim().Length > 0)
                            sb.AppendLine($"      {line.TrimEnd()}");
                    }
                }
                else
                {
                    sb.AppendLine($"      {Convert.ToHexString(ext.RawData)}");
                }
                break;
        }
    }

    internal static int? GetSignatureByteLength(X509Certificate2 cert)
    {
        try
        {
            var reader = new AsnReader(cert.RawData, AsnEncodingRules.BER);
            AsnReader certSeq = reader.ReadSequence();
            certSeq.ReadEncodedValue(); // tbsCertificate
            certSeq.ReadEncodedValue(); // signatureAlgorithm
            if (certSeq.TryReadPrimitiveBitString(out _, out ReadOnlyMemory<byte> sigBytes))
                return sigBytes.Length;
            return certSeq.ReadBitString(out _).Length;
        }
        catch (AsnContentException)
        {
            return null;
        }
    }

    internal static string DescribePublicKey(X509Certificate2 cert)
    {
        string algOid = cert.PublicKey.Oid?.Value ?? "?";

        using (RSA? rsa = cert.GetRSAPublicKey())
            if (rsa is not null) return $"RSA {rsa.KeySize}-bit";

        using (ECDsa? ec = cert.GetECDsaPublicKey())
            if (ec is not null)
            {
                string curve = "";
                try
                {
                    ECParameters p = ec.ExportParameters(false);
                    if (p.Curve.IsNamed) curve = p.Curve.Oid.FriendlyName ?? p.Curve.Oid.Value ?? "";
                }
                catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException or NotSupportedException)
                {
                    // Curve metadata is not always exportable across providers.
                }
                return $"ECDSA {ec.KeySize}-bit{(curve.Length > 0 ? $" ({curve})" : "")}";
            }

        try
        {
            using MLDsa? ml = cert.GetMLDsaPublicKey();
            if (ml is not null) return ml.Algorithm.Name;
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException or NotSupportedException)
        {
            // Runtime may lack ML-DSA support; fall through to OID lookup.
        }

        return CertificateUsage.MlDsaName(algOid) ?? $"OID {algOid}";
    }

    internal static string Describe(Oid o)
    {
        string? value = o.Value;
        string? friendly = o.FriendlyName ?? CertificateUsage.MlDsaName(value ?? "") ?? CertificateUsage.KnownOidName(value ?? "");
        return !string.IsNullOrEmpty(friendly) ? $"{friendly} ({value})" : (value ?? "unknown");
    }
}
