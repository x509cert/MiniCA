// minica - a small X.509 certificate authority for testing.
//
// Modes:
//   -Root    create a self-signed Root CA certificate
//   -Subord  create a Subordinate (issuing) CA certificate, signed by -Issuer
//   -Leaf    create an end-entity (leaf) certificate, signed by -Issuer
//   -Dump    print the contents of a certificate or PFX
//
// Key types: RSA, ECC (ECDSA), ML-DSA (FIPS 204).
// Private keys are written to a passphrase-protected PKCS#12 (.pfx) file.
//
// Requires .NET 10. ML-DSA additionally requires a platform crypto provider
// that implements it (recent Windows builds via CNG, or OpenSSL 3.5+).

using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace MiniCa;

internal enum CertRole { Root, Subordinate, Leaf }

internal enum KeyType { Rsa, Ecc, MlDsa }

internal sealed class CaToolException : Exception
{
    public CaToolException(string message) : base(message) { }
}

internal static class Program
{
    private static int Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        try
        {
            var a = ArgMap.Parse(args);

            if (args.Length == 0 || a.Flag("Help", "h", "?"))
            {
                PrintUsage();
                return args.Length == 0 ? 1 : 0;
            }

            if (a.Flag("Dump")) return DoDump(a);
            if (a.Flag("Root")) return DoCreate(a, CertRole.Root);
            if (a.Flag("Subord", "Subordinate")) return DoCreate(a, CertRole.Subordinate);
            if (a.Flag("Leaf", "End")) return DoCreate(a, CertRole.Leaf);

            Console.Error.WriteLine("No mode specified. Use -Root, -Subord, -Leaf, or -Dump (-Help for details).");
            return 1;
        }
        catch (CaToolException ex)
        {
            Console.Error.WriteLine($"error: {ex.Message}");
            return 2;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"unexpected error: {ex.GetType().Name}: {ex.Message}");
            return 3;
        }
    }

    // --------------------------------------------------------------------
    //  Certificate creation
    // --------------------------------------------------------------------

    private static int DoCreate(ArgMap a, CertRole role)
    {
        KeyType keyType = ParseKeyType(a.Get("KeyType", "Key") ?? "ECC");
        if (keyType == KeyType.MlDsa && !MLDsa.IsSupported)
            throw new CaToolException(
                "ML-DSA is not available on this runtime/platform. It needs .NET 10 with a provider " +
                "that implements ML-DSA (recent Windows builds via CNG, or OpenSSL 3.5+).");

        using KeyMaterial subject = GenerateKey(keyType, a);

        string subjectName = a.Get("Subject", "Subj", "CN") ?? DefaultSubject(role);
        var dn = new X500DistinguishedName(subjectName);

        DateTimeOffset notBefore = a.Get("NotBefore") is string nb
            ? ParseWhen(nb)
            : DateTimeOffset.UtcNow.AddHours(-1); // small backdate for clock skew

        DateTimeOffset notAfter;
        if (a.Get("NotAfter") is string na) notAfter = ParseWhen(na);
        else if (a.Get("Days") is string d) notAfter = notBefore.AddDays(ParseInt(d, "Days"));
        else notAfter = notBefore.Add(DefaultLifetime(role));

        if (notAfter <= notBefore)
            throw new CaToolException("NotAfter must be later than NotBefore.");

        CertificateRequest req = BuildRequest(dn, subject);
        bool isCa = role != CertRole.Leaf;

        // Basic constraints
        int? pathLen = a.Get("PathLength", "PathLen") is string pl ? ParseInt(pl, "PathLength") : null;
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(
            certificateAuthority: isCa,
            hasPathLengthConstraint: isCa && pathLen.HasValue,
            pathLengthConstraint: pathLen ?? 0,
            critical: true));

        // Key usage
        X509KeyUsageFlags ku = a.Get("KeyUsage", "Usage") is string kus
            ? ParseKeyUsage(kus)
            : DefaultKeyUsage(role, keyType);
        req.CertificateExtensions.Add(new X509KeyUsageExtension(ku, critical: true));

        // Extended key usage (leaf gets serverAuth/clientAuth by default)
        string? ekuSpec = a.Get("Eku", "ExtendedKeyUsage");
        if (ekuSpec is null && role == CertRole.Leaf) ekuSpec = "serverAuth,clientAuth";
        if (!string.IsNullOrWhiteSpace(ekuSpec))
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(ParseEku(ekuSpec!), critical: false));

        // Subject key identifier
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, critical: false));

        // Subject alternative names (leaf)
        if (role == CertRole.Leaf)
        {
            var san = new SubjectAlternativeNameBuilder();
            bool any = false;
            foreach (var name in SplitList(a.Get("Dns", "DnsName"))) { san.AddDnsName(name); any = true; }
            foreach (var ip in SplitList(a.Get("Ip", "IpAddress"))) { san.AddIpAddress(IPAddress.Parse(ip)); any = true; }
            if (!any && ExtractCn(dn) is string cn && LooksLikeHostname(cn))
            {
                san.AddDnsName(cn);   // modern TLS ignores CN; mirror it into SAN
                any = true;
            }
            if (any) req.CertificateExtensions.Add(san.Build());
        }

        // CRL distribution point (requested; commonly unused in test setups)
        if (a.Get("Cdp", "Crl") is string cdp && !string.IsNullOrWhiteSpace(cdp))
            req.CertificateExtensions.Add(BuildCrlDistributionPoint(cdp));

        // Create / sign
        X509Certificate2 created;
        if (role == CertRole.Root)
        {
            created = req.CreateSelfSigned(notBefore, notAfter);
        }
        else
        {
            string issuerPath = a.Require("Issuer");
            using X509Certificate2 issuer = LoadIssuer(issuerPath, a.Get("IssuerPassword", "IssuerPass"));
            if (!issuer.HasPrivateKey)
                throw new CaToolException("issuer PFX does not contain a usable private key.");

            req.CertificateExtensions.Add(
                X509AuthorityKeyIdentifierExtension.CreateFromCertificate(
                    issuer, includeKeyIdentifier: true, includeIssuerAndSerial: false));

            if (notAfter > issuer.NotAfter.ToUniversalTime())
                Console.Error.WriteLine($"warning: NotAfter ({notAfter:u}) is past issuer expiry ({issuer.NotAfter.ToUniversalTime():u}).");

            // The Create(issuerCertificate, ...) convenience overload only knows
            // RSA and ECDSA issuers, so we build the signature generator from the
            // issuer's private key explicitly to also cover ML-DSA.
            string issuerOid = issuer.PublicKey.Oid?.Value ?? "";
            RSA? issRsa = issuer.GetRSAPrivateKey();
            ECDsa? issEc = issRsa is null ? issuer.GetECDsaPrivateKey() : null;
            MLDsa? issMl = (issRsa is null && issEc is null && MlDsaName(issuerOid) is not null)
                ? issuer.GetMLDsaPrivateKey()
                : null;

            // RSA/ECDSA issuers sign over a hash taken from the request; an ML-DSA
            // *subject* request carries no hash, so that one combination can't work.
            if (subject.Kind == KeyType.MlDsa && issMl is null)
                throw new CaToolException(
                    "an ML-DSA subject can only be signed by an ML-DSA issuer here " +
                    "(RSA/ECDSA issuers need a signature hash that an ML-DSA request does not provide).");

            try
            {
                X509SignatureGenerator generator =
                    issRsa is not null ? X509SignatureGenerator.CreateForRSA(issRsa, RSASignaturePadding.Pkcs1)
                    : issEc is not null ? X509SignatureGenerator.CreateForECDsa(issEc)
                    : issMl is not null ? X509SignatureGenerator.CreateForMLDsa(issMl)
                    : throw new CaToolException($"issuer key algorithm is not supported for signing (OID {issuerOid}).");

                using X509Certificate2 publicCert =
                    req.Create(issuer.SubjectName, generator, notBefore, notAfter, NewSerial());
                created = CopyWithPrivateKey(publicCert, subject);
            }
            finally
            {
                issRsa?.Dispose();
                issEc?.Dispose();
                issMl?.Dispose();
            }
        }

        try { WriteOutputs(created, role, a); }
        finally { created.Dispose(); }
        return 0;
    }

    private static void WriteOutputs(X509Certificate2 cert, CertRole role, ArgMap a)
    {
        string outPath = a.Get("Out", "Output") ?? DefaultOut(role);
        string password = ResolvePassword(a, confirm: true);

        var pbe = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 600_000);
        File.WriteAllBytes(outPath, cert.ExportPkcs12(pbe, password));

        string cerPath = Path.ChangeExtension(outPath, ".cer");
        File.WriteAllBytes(cerPath, cert.Export(X509ContentType.Cert));

        Console.WriteLine($"created {role} certificate");
        Console.WriteLine($"  subject : {cert.Subject}");
        Console.WriteLine($"  issuer  : {cert.Issuer}");
        Console.WriteLine($"  serial  : {cert.SerialNumber}");
        Console.WriteLine($"  valid   : {cert.NotBefore.ToUniversalTime():u}  ->  {cert.NotAfter.ToUniversalTime():u}");
        Console.WriteLine($"  sigalg  : {Describe(cert.SignatureAlgorithm)}");
        Console.WriteLine($"  pubkey  : {DescribePublicKey(cert)}");
        if (cert.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault() is { } kuExt)
            Console.WriteLine($"  usage   : {kuExt.KeyUsages}");
        if (cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault() is { } ekuExt)
            Console.WriteLine($"  eku     : {string.Join(", ", ekuExt.EnhancedKeyUsages.Cast<Oid>()
                .Select(o => o.FriendlyName ?? KnownOidName(o.Value ?? "") ?? o.Value))}");
        Console.WriteLine($"  sha256  : {cert.GetCertHashString(HashAlgorithmName.SHA256)}");
        Console.WriteLine($"  pfx     : {Path.GetFullPath(outPath)}  (private key, AES-256 PKCS#12)");
        Console.WriteLine($"  cer     : {Path.GetFullPath(cerPath)}  (public certificate)");
    }

    // --------------------------------------------------------------------
    //  Dump
    // --------------------------------------------------------------------

    private static int DoDump(ArgMap a)
    {
        string path = a.Get("In", "File", "Path") ?? a.Positional.FirstOrDefault()
            ?? throw new CaToolException("specify a certificate or PFX file, e.g. -In cert.cer");
        if (!File.Exists(path))
            throw new CaToolException($"file not found: {path}");

        using X509Certificate2 cert = LoadAny(path, a);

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

        Console.Write(sb.ToString());
        return 0;
    }

    private static void AppendExtension(StringBuilder sb, X509Extension ext)
    {
        string oid = ext.Oid?.Value ?? "?";
        string name = ext.Oid?.FriendlyName ?? KnownOidName(oid) ?? "Unknown";
        sb.AppendLine($"  [{oid}] {name}{(ext.Critical ? "  (critical)" : "")}");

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
                    sb.AppendLine($"      {o.FriendlyName ?? KnownOidName(o.Value ?? "") ?? o.Value} ({o.Value})");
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
                string formatted = ext.Format(multiLine: true).Replace("\r", "").TrimEnd();
                if (formatted.Length > 0)
                    foreach (string line in formatted.Split('\n'))
                        if (line.Trim().Length > 0) sb.AppendLine($"      {line.TrimEnd()}");
                        else
                            sb.AppendLine($"      {Convert.ToHexString(ext.RawData)}");
                break;
        }
    }

    // --------------------------------------------------------------------
    //  Key generation / requests
    // --------------------------------------------------------------------

    private static KeyMaterial GenerateKey(KeyType type, ArgMap a)
    {
        switch (type)
        {
            case KeyType.Rsa:
                int bits = a.Get("KeySize", "RsaSize", "Bits") is string s ? ParseInt(s, "KeySize") : 3072;
                if (bits < 2048) throw new CaToolException("RSA key size must be at least 2048 bits.");
                return KeyMaterial.FromRsa(RSA.Create(bits));

            case KeyType.Ecc:
                ECCurve curve = ParseCurve(a.Get("Curve", "EcCurve") ?? "nistP384");
                return KeyMaterial.FromEcdsa(ECDsa.Create(curve));

            case KeyType.MlDsa:
                MLDsaAlgorithm alg = ParseMlDsaLevel(a.Get("MLDsaLevel", "Level", "MlDsa") ?? "65");
                return KeyMaterial.FromMlDsa(MLDsa.GenerateKey(alg));

            default:
                throw new CaToolException("unknown key type.");
        }
    }

    private static CertificateRequest BuildRequest(X500DistinguishedName dn, KeyMaterial k) => k.Kind switch
    {
        KeyType.Rsa => new CertificateRequest(dn, k.Rsa!, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
        KeyType.Ecc => new CertificateRequest(dn, k.Ecdsa!, HashForEc(k.Ecdsa!.KeySize)),
        KeyType.MlDsa => new CertificateRequest(dn, k.MlDsa!),       // ML-DSA carries its own hash
        _ => throw new CaToolException("unknown key type."),
    };

    private static X509Certificate2 CopyWithPrivateKey(X509Certificate2 pub, KeyMaterial k) => k.Kind switch
    {
        KeyType.Rsa => pub.CopyWithPrivateKey(k.Rsa!),
        KeyType.Ecc => pub.CopyWithPrivateKey(k.Ecdsa!),
        KeyType.MlDsa => pub.CopyWithPrivateKey(k.MlDsa!),
        _ => throw new CaToolException("unknown key type."),
    };

    private static HashAlgorithmName HashForEc(int keySizeBits) => keySizeBits switch
    {
        <= 256 => HashAlgorithmName.SHA256,
        <= 384 => HashAlgorithmName.SHA384,
        _ => HashAlgorithmName.SHA512,
    };

    // --------------------------------------------------------------------
    //  CRL distribution point (DER-encoded by hand to stay self-contained)
    // --------------------------------------------------------------------
    //
    //  CRLDistributionPoints ::= SEQUENCE OF DistributionPoint
    //  DistributionPoint     ::= SEQUENCE { distributionPoint [0] DistributionPointName OPTIONAL ... }
    //  DistributionPointName ::= CHOICE  { fullName [0] GeneralNames ... }
    //  GeneralName           ::= CHOICE  { ... uniformResourceIdentifier [6] IA5String }
    private static X509Extension BuildCrlDistributionPoint(string url)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())                                   // CRLDistributionPoints
        using (writer.PushSequence())                                   // DistributionPoint
        using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))   // distributionPoint [0]
        using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))   // fullName [0] (GeneralNames)
        {
            writer.WriteCharacterString(
                UniversalTagNumber.IA5String, url,
                new Asn1Tag(TagClass.ContextSpecific, 6, false));        // URI [6]
        }
        return new X509Extension(new Oid("2.5.29.31"), writer.Encode(), critical: false);
    }

    // --------------------------------------------------------------------
    //  Loading
    // --------------------------------------------------------------------

    // .NET's PKCS#12 loader caps KDF/MAC iteration counts (default ~300k) as an
    // anti-DoS measure. We export with 600k PBKDF2 iterations (which .NET also
    // applies to the integrity MAC), so loading our own files needs a higher
    // ceiling. Acceptable here: PFX inputs are operator-supplied, not untrusted
    // network data.
    private static readonly Pkcs12LoaderLimits PfxLoaderLimits = new()
    {
        MacIterationLimit = 10_000_000,
        IndividualKdfIterationLimit = 10_000_000,
        TotalKdfIterationLimit = 100_000_000,
    };

    private static X509Certificate2 LoadIssuer(string path, string? password)
    {
        if (!File.Exists(path)) throw new CaToolException($"issuer file not found: {path}");
        string pw = password ?? PromptOnce($"Enter passphrase for issuer '{Path.GetFileName(path)}': ", allowEmpty: false);
        try
        {
            return X509CertificateLoader.LoadPkcs12FromFile(
                path, pw,
                X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet,
                PfxLoaderLimits);
        }
        catch (CryptographicException ex)
        {
            throw new CaToolException($"could not open issuer PFX (wrong passphrase?): {ex.Message}");
        }
    }

    private static X509Certificate2 LoadAny(string path, ArgMap a)
    {
        string ext = Path.GetExtension(path).ToLowerInvariant();
        byte[] raw = File.ReadAllBytes(path);

        if (ext is ".pfx" or ".p12")
            return LoadPfxForDump(path, a);

        try
        {
            string text = Encoding.UTF8.GetString(raw);
            if (text.Contains("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal))
                return X509Certificate2.CreateFromPem(text);
            return X509CertificateLoader.LoadCertificate(raw);
        }
        catch (CryptographicException)
        {
            return LoadPfxForDump(path, a);   // maybe a PFX without the extension
        }
    }

    private static X509Certificate2 LoadPfxForDump(string path, ArgMap a)
    {
        string pw = a.Get("Password", "Pass")
                    ?? PromptOnce($"Passphrase for '{Path.GetFileName(path)}' (blank if none): ", allowEmpty: true);
        return X509CertificateLoader.LoadPkcs12FromFile(path, pw, X509KeyStorageFlags.EphemeralKeySet, PfxLoaderLimits);
    }

    // --------------------------------------------------------------------
    //  Describe helpers
    // --------------------------------------------------------------------

    private static string DescribePublicKey(X509Certificate2 cert)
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
                catch { /* curve name not always available */ }
                return $"ECDSA {ec.KeySize}-bit{(curve.Length > 0 ? $" ({curve})" : "")}";
            }

        try
        {
            using MLDsa? ml = cert.GetMLDsaPublicKey();
            if (ml is not null) return ml.Algorithm.Name;
        }
        catch { /* runtime may lack ML-DSA support; fall through to OID lookup */ }

        return MlDsaName(algOid) ?? $"OID {algOid}";
    }

    private static string Describe(Oid o)
    {
        string? value = o.Value;
        string? friendly = o.FriendlyName ?? MlDsaName(value ?? "") ?? KnownOidName(value ?? "");
        return !string.IsNullOrEmpty(friendly) ? $"{friendly} ({value})" : (value ?? "unknown");
    }

    private static string? MlDsaName(string oid) => oid switch
    {
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        _ => null,
    };

    private static string? KnownOidName(string oid) => oid switch
    {
        "2.5.29.19" => "Basic Constraints",
        "2.5.29.15" => "Key Usage",
        "2.5.29.37" => "Extended Key Usage",
        "2.5.29.14" => "Subject Key Identifier",
        "2.5.29.35" => "Authority Key Identifier",
        "2.5.29.17" => "Subject Alternative Name",
        "2.5.29.31" => "CRL Distribution Points",
        "1.3.6.1.5.5.7.1.1" => "Authority Information Access",
        "1.3.6.1.5.5.7.3.1" => "TLS Server Authentication",
        "1.3.6.1.5.5.7.3.2" => "TLS Client Authentication",
        "1.3.6.1.5.5.7.3.3" => "Code Signing",
        "1.3.6.1.5.5.7.3.4" => "Email Protection",
        "1.3.6.1.5.5.7.3.8" => "Time Stamping",
        "1.3.6.1.5.5.7.3.9" => "OCSP Signing",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        _ => null,
    };

    // --------------------------------------------------------------------
    //  Parsing helpers
    // --------------------------------------------------------------------

    private static KeyType ParseKeyType(string s) => s.Trim().ToLowerInvariant() switch
    {
        "rsa" => KeyType.Rsa,
        "ec" or "ecc" or "ecdsa" => KeyType.Ecc,
        "mldsa" or "ml-dsa" or "dilithium" => KeyType.MlDsa,
        _ => throw new CaToolException($"unknown key type '{s}' (use RSA, ECC, or ML-DSA)."),
    };

    private static ECCurve ParseCurve(string s) => s.Trim().ToLowerInvariant().Replace("-", "") switch
    {
        "nistp256" or "p256" or "secp256r1" or "prime256v1" or "256" => ECCurve.NamedCurves.nistP256,
        "nistp384" or "p384" or "secp384r1" or "384" => ECCurve.NamedCurves.nistP384,
        "nistp521" or "p521" or "secp521r1" or "521" => ECCurve.NamedCurves.nistP521,
        _ => throw new CaToolException($"unknown curve '{s}' (use nistP256, nistP384, or nistP521)."),
    };

    private static MLDsaAlgorithm ParseMlDsaLevel(string s) => s.Trim().ToLowerInvariant().Replace("ml-dsa-", "").Replace("mldsa", "") switch
    {
        "44" => MLDsaAlgorithm.MLDsa44,
        "65" => MLDsaAlgorithm.MLDsa65,
        "87" => MLDsaAlgorithm.MLDsa87,
        _ => throw new CaToolException($"unknown ML-DSA level '{s}' (use 44, 65, or 87)."),
    };

    private static X509KeyUsageFlags ParseKeyUsage(string spec)
    {
        X509KeyUsageFlags flags = X509KeyUsageFlags.None;
        foreach (string token in SplitList(spec))
        {
            flags |= token.ToLowerInvariant() switch
            {
                "digitalsignature" or "sign" => X509KeyUsageFlags.DigitalSignature,
                "nonrepudiation" or "contentcommitment" => X509KeyUsageFlags.NonRepudiation,
                "keyencipherment" or "keyenc" => X509KeyUsageFlags.KeyEncipherment,
                "dataencipherment" => X509KeyUsageFlags.DataEncipherment,
                "keyagreement" => X509KeyUsageFlags.KeyAgreement,
                "keycertsign" or "certsign" => X509KeyUsageFlags.KeyCertSign,
                "crlsign" => X509KeyUsageFlags.CrlSign,
                "encipheronly" => X509KeyUsageFlags.EncipherOnly,
                "decipheronly" => X509KeyUsageFlags.DecipherOnly,
                _ => throw new CaToolException($"unknown key usage '{token}'."),
            };
        }
        return flags;
    }

    private static OidCollection ParseEku(string spec)
    {
        var oids = new OidCollection();
        foreach (string token in SplitList(spec))
        {
            string oid = token.ToLowerInvariant() switch
            {
                "serverauth" => "1.3.6.1.5.5.7.3.1",
                "clientauth" => "1.3.6.1.5.5.7.3.2",
                "codesigning" => "1.3.6.1.5.5.7.3.3",
                "emailprotection" => "1.3.6.1.5.5.7.3.4",
                "timestamping" => "1.3.6.1.5.5.7.3.8",
                "ocspsigning" => "1.3.6.1.5.5.7.3.9",
                "any" or "anyextendedkeyusage" => "2.5.29.37.0",
                _ when token.All(c => char.IsDigit(c) || c == '.') => token,
                _ => throw new CaToolException($"unknown EKU '{token}'."),
            };
            oids.Add(new Oid(oid));
        }
        return oids;
    }

    private static DateTimeOffset ParseWhen(string s)
    {
        if (DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var dto))
            return dto;
        throw new CaToolException($"could not parse date/time '{s}' (try 2026-01-01 or 2026-01-01T12:00:00Z).");
    }

    private static int ParseInt(string s, string what)
    {
        if (int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out int v)) return v;
        throw new CaToolException($"{what} must be an integer, got '{s}'.");
    }

    private static IEnumerable<string> SplitList(string? s) =>
        string.IsNullOrWhiteSpace(s)
            ? Array.Empty<string>()
            : s.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private static string? ExtractCn(X500DistinguishedName dn)
    {
        foreach (X500RelativeDistinguishedName rdn in dn.EnumerateRelativeDistinguishedNames())
            if (rdn.GetSingleElementType().Value == "2.5.4.3")
                return rdn.GetSingleElementValue();
        return null;
    }

    private static bool LooksLikeHostname(string s) =>
        s.Contains('.') && !s.Contains(' ') && !s.Contains('@');

    private static byte[] NewSerial()
    {
        byte[] b = RandomNumberGenerator.GetBytes(16);
        b[0] &= 0x7F;                 // keep it positive
        if (b[0] == 0x00) b[0] = 0x01; // avoid a leading zero octet
        return b;
    }

    // --------------------------------------------------------------------
    //  Defaults
    // --------------------------------------------------------------------

    private static string DefaultSubject(CertRole role) => role switch
    {
        CertRole.Root => "CN=Example Root CA",
        CertRole.Subordinate => "CN=Example Issuing CA",
        _ => "CN=localhost",
    };

    private static TimeSpan DefaultLifetime(CertRole role) => role switch
    {
        CertRole.Root => TimeSpan.FromDays(3653),  // ~10 years
        CertRole.Subordinate => TimeSpan.FromDays(1826),  // ~5 years
        _ => TimeSpan.FromDays(397),   // CA/B leaf limit
    };

    private static X509KeyUsageFlags DefaultKeyUsage(CertRole role, KeyType keyType) => role == CertRole.Leaf
        ? X509KeyUsageFlags.DigitalSignature | (keyType == KeyType.Rsa ? X509KeyUsageFlags.KeyEncipherment : 0)
        : X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign;

    private static string DefaultOut(CertRole role) => role switch
    {
        CertRole.Root => "root-ca.pfx",
        CertRole.Subordinate => "subordinate-ca.pfx",
        _ => "leaf.pfx",
    };

    // --------------------------------------------------------------------
    //  Console secrets
    // --------------------------------------------------------------------

    private static string ResolvePassword(ArgMap a, bool confirm)
    {
        if (a.Get("Password", "Pass") is string given) return given;

        Console.Write("Enter passphrase to protect the private key: ");
        string p1 = ReadSecret();
        if (confirm)
        {
            Console.Write("Confirm passphrase: ");
            string p2 = ReadSecret();
            if (!string.Equals(p1, p2, StringComparison.Ordinal))
                throw new CaToolException("passphrases do not match.");
        }
        if (p1.Length == 0) throw new CaToolException("empty passphrase is not allowed.");
        return p1;
    }

    private static string PromptOnce(string prompt, bool allowEmpty)
    {
        Console.Write(prompt);
        string s = ReadSecret();
        if (!allowEmpty && s.Length == 0) throw new CaToolException("a passphrase is required.");
        return s;
    }

    private static string ReadSecret()
    {
        if (Console.IsInputRedirected)
            return Console.ReadLine() ?? string.Empty;

        var sb = new StringBuilder();
        while (true)
        {
            ConsoleKeyInfo k = Console.ReadKey(intercept: true);
            if (k.Key == ConsoleKey.Enter) { Console.WriteLine(); break; }
            if (k.Key == ConsoleKey.Backspace)
            {
                if (sb.Length > 0) { sb.Length--; Console.Write("\b \b"); }
                continue;
            }
            if (!char.IsControl(k.KeyChar)) { sb.Append(k.KeyChar); Console.Write('*'); }
        }
        return sb.ToString();
    }

    // --------------------------------------------------------------------
    //  Usage
    // --------------------------------------------------------------------

    private static void PrintUsage()
    {
        Console.WriteLine(
@"minica - a small X.509 certificate authority (for testing)

USAGE
  minica -Root   [options]
  minica -Subord -Issuer <ca.pfx> [options]
  minica -Leaf   -Issuer <ca.pfx> [options]
  minica -Dump   <file | -In <file>>

KEY OPTIONS
  -KeyType   RSA | ECC | ML-DSA           (default: ECC)
  -KeySize   <bits>                       RSA only (default: 3072)
  -Curve     nistP256 | nistP384 | nistP521   ECC only (default: nistP384)
  -MLDsaLevel 44 | 65 | 87                ML-DSA only (default: 65)

SUBJECT / VALIDITY
  -Subject   ""CN=..., O=..., C=...""       distinguished name
  -NotBefore <date>                       e.g. 2026-01-01 or 2026-01-01T00:00:00Z
  -NotAfter  <date>
  -Days      <n>                          lifetime in days from NotBefore

EXTENSIONS
  -KeyUsage  digitalSignature,keyCertSign,crlSign,keyEncipherment,...
  -Eku       serverAuth,clientAuth,codeSigning,...   (or raw OIDs)
  -PathLength <n>                         CA basic-constraints path length
  -Dns       host1,host2                  leaf SAN DNS names
  -Ip        10.0.0.1,...                 leaf SAN IP addresses
  -Cdp       http://crl.example/ca.crl    CRL distribution point

SIGNING / OUTPUT
  -Issuer          <ca.pfx>               required for -Subord / -Leaf
  -IssuerPassword  <pw>                   prompted if omitted
  -Out             <out.pfx>              also writes a sibling .cer
  -Password        <pw>                   prompted (with confirm) if omitted

EXAMPLES
  minica -Root -Subject ""CN=PQ Root CA"" -KeyType ML-DSA -MLDsaLevel 65 -Out root.pfx
  minica -Subord -Issuer root.pfx -Subject ""CN=PQ Issuing CA"" -KeyType ECC -Out sub.pfx
  minica -Leaf -Issuer sub.pfx -Subject ""CN=test.local"" -Dns test.local,www.test.local \
         -Cdp http://crl.test.local/sub.crl -Out leaf.pfx
  minica -Dump leaf.pfx");
    }

    // --------------------------------------------------------------------
    //  Argument map
    // --------------------------------------------------------------------

    private sealed class ArgMap
    {
        private static readonly HashSet<string> BoolFlags = new(StringComparer.OrdinalIgnoreCase)
        {
            "Root", "Subord", "Subordinate", "Leaf", "End", "Dump", "Help", "h", "?",
        };

        private readonly Dictionary<string, string> _opts = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _flags = new(StringComparer.OrdinalIgnoreCase);
        private readonly List<string> _positional = new();

        public IReadOnlyList<string> Positional => _positional;

        public static ArgMap Parse(string[] args)
        {
            var m = new ArgMap();
            for (int i = 0; i < args.Length; i++)
            {
                string tok = args[i];
                if (tok.Length == 0) continue;

                if (tok[0] != '-')
                {
                    m._positional.Add(tok);
                    continue;
                }

                string key = tok.TrimStart('-');
                if (key.Length == 0) throw new CaToolException("a bare '-' is not a valid option.");

                if (BoolFlags.Contains(key))
                {
                    m._flags.Add(key);
                    continue;
                }

                if (i + 1 >= args.Length) throw new CaToolException($"option '-{key}' requires a value.");
                m._opts[key] = args[++i];
            }
            return m;
        }

        public bool Flag(params string[] names) => names.Any(n => _flags.Contains(n));

        public string? Get(params string[] names)
        {
            foreach (string n in names)
                if (_opts.TryGetValue(n, out string? v)) return v;
            return null;
        }

        public string Require(string name) =>
            Get(name) ?? throw new CaToolException($"missing required option -{name}.");
    }

    // --------------------------------------------------------------------
    //  Key holder
    // --------------------------------------------------------------------

    private sealed class KeyMaterial : IDisposable
    {
        public KeyType Kind { get; private init; }
        public RSA? Rsa { get; private init; }
        public ECDsa? Ecdsa { get; private init; }
        public MLDsa? MlDsa { get; private init; }

        public static KeyMaterial FromRsa(RSA r) => new() { Kind = KeyType.Rsa, Rsa = r };
        public static KeyMaterial FromEcdsa(ECDsa e) => new() { Kind = KeyType.Ecc, Ecdsa = e };
        public static KeyMaterial FromMlDsa(MLDsa m) => new() { Kind = KeyType.MlDsa, MlDsa = m };

        public void Dispose()
        {
            Rsa?.Dispose();
            Ecdsa?.Dispose();
            MlDsa?.Dispose();
        }
    }
}