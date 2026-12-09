using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace MiniCa;

internal sealed record CertificateTrustResult(bool IsTrusted, string Reason);

internal static class CertificateEngine
{
    internal const string OutputDirectory = "Certs";
    internal const int MaxLifetimeDays = 2_900_000;

    // .NET's PKCS#12 loader caps KDF/MAC iteration counts (default ~300k) as an
    // anti-DoS measure. We export with 600k PBKDF2 iterations (which .NET also
    // applies to the integrity MAC), so loading our own files needs a higher
    // ceiling. Acceptable here: PFX inputs are operator-supplied, not untrusted
    // network data.
    internal static readonly Pkcs12LoaderLimits PfxLoaderLimits = new()
    {
        MacIterationLimit = 10_000_000,
        IndividualKdfIterationLimit = 10_000_000,
        TotalKdfIterationLimit = 100_000_000,
    };

    private static X509KeyStorageFlags EphemeralKeyStorageFlags =>
        OperatingSystem.IsMacOS() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet;

    // --------------------------------------------------------------------
    //  Certificate creation
    // --------------------------------------------------------------------

    internal static X509Certificate2 CreateCertificate(CertificateOptions options)
    {
        string subjectName = string.IsNullOrWhiteSpace(options.Subject)
            ? DefaultSubject(options.Role)
            : options.Subject;
        X500DistinguishedName dn = Utils.ParseDistinguishedName(subjectName);

        bool isCa = options.Role != CertRole.Leaf;
        if (options.PathLength is int pathLength)
        {
            if (!isCa)
                throw new CaToolException("PathLength only applies to CA certificates.");
            if (pathLength < 0)
                throw new CaToolException("PathLength must be a nonnegative integer.");
        }

        if (!string.IsNullOrWhiteSpace(options.Cdp))
            Utils.ValidateCdpUri(options.Cdp);

        X509KeyUsageFlags ku = options.KeyUsage is string kuSpec
            ? CertificateUsage.ParseKeyUsage(kuSpec)
            : DefaultKeyUsage(options.Role, options.KeyType);

        string? ekuSpec = options.Eku;
        if (ekuSpec is null && options.Role == CertRole.Leaf) ekuSpec = "serverAuth,clientAuth";
        OidCollection? ekuOids = !string.IsNullOrWhiteSpace(ekuSpec) ? CertificateUsage.ParseEku(ekuSpec) : null;

        X509Extension? san = options.Role == CertRole.Leaf
            ? Utils.BuildSubjectAlternativeNames(
                dn,
                options.DnsNames,
                options.IpAddresses,
                inferDnsFromCn: !CertificateUsage.IsCodeSigningOnly(ekuSpec))
            : null;

        var usageCheck = CertificateUsage.Check(options.Role, options.KeyType, ekuSpec ?? "", ku);
        if (usageCheck.Errors.Count > 0)
            throw new CaToolException(string.Join(" ", usageCheck.Errors));

        DateTimeOffset notBefore = options.NotBefore ?? DateTimeOffset.UtcNow.AddHours(-1);
        DateTimeOffset notAfter;
        if (options.NotAfter is DateTimeOffset explicitNotAfter)
        {
            notAfter = explicitNotAfter;
        }
        else if (options.Days is int days)
        {
            if (days <= 0 || days > MaxLifetimeDays)
                throw new CaToolException($"Days must be between 1 and {MaxLifetimeDays}.");
            notAfter = notBefore.AddDays(days);
        }
        else
        {
            notAfter = notBefore.Add(DefaultLifetime(options.Role));
        }

        if (notAfter <= notBefore)
            throw new CaToolException("NotAfter must be later than NotBefore.");

        if (options.KeyType == KeyType.MlDsa && !MLDsa.IsSupported)
            throw new CaToolException(
                "ML-DSA is not available on this runtime/platform. It needs .NET 10 with a provider " +
                "that implements ML-DSA (recent Windows builds via CNG, or OpenSSL 3.5+).");

        X509Certificate2? issuer = null;
        try
        {
            if (options.Role != CertRole.Root)
            {
                if (string.IsNullOrWhiteSpace(options.IssuerPath))
                    throw new CaToolException("missing required option -Issuer.");
                issuer = LoadIssuer(options.IssuerPath, options.IssuerPassword);
                CertificateUsage.ValidateIssuer(issuer, options.Role);
                if (options.Role == CertRole.Subordinate)
                    Utils.ValidateIntermediateCn(dn, issuer.SubjectName);
                CertificateUsage.ValidateIssuerEkus(issuer, ekuSpec);
            }

            using KeyMaterial subject = GenerateKey(options);

            if (options.Role == CertRole.Root)
            {
                CertificateRequest req = BuildSelfSignedRequest(dn, subject);
                AddCommonExtensions(req, isCa, options.PathLength, ku, ekuOids, san, options.Cdp);
                X509SignatureGenerator generator = CreateSelfSignedGenerator(subject);
                using X509Certificate2 publicCert = req.Create(dn, generator, notBefore, notAfter, NewSerial());
                return CopyWithPrivateKey(publicCert, subject);
            }

            if (notAfter > issuer!.NotAfter.ToUniversalTime())
                Console.Error.WriteLine($"warning: NotAfter ({notAfter:u}) is past issuer expiry ({issuer.NotAfter.ToUniversalTime():u}).");

            string issuerOid = issuer.PublicKey.Oid?.Value ?? "";
            using RSA? issRsa = issuer.GetRSAPrivateKey();
            using ECDsa? issEc = issRsa is null ? issuer.GetECDsaPrivateKey() : null;
            using MLDsa? issMl = (issRsa is null && issEc is null && CertificateUsage.MlDsaName(issuerOid) is not null)
                ? issuer.GetMLDsaPrivateKey()
                : null;

            X509SignatureGenerator issuerGenerator =
                issRsa is not null ? X509SignatureGenerator.CreateForRSA(issRsa, RSASignaturePadding.Pkcs1)
                : issEc is not null ? X509SignatureGenerator.CreateForECDsa(issEc)
                : issMl is not null ? X509SignatureGenerator.CreateForMLDsa(issMl)
                : throw new CaToolException($"issuer key algorithm is not supported for signing (OID {issuerOid}).");

            // Match the request hash algorithm to the issuer's key so RSA/ECDSA issuers sign
            // with their own curve/key hash and can also sign ML-DSA subject public keys.
            CertificateRequest signedRequest = issMl is not null
                ? BuildSelfSignedRequest(dn, subject)
                : new CertificateRequest(
                    dn,
                    subject.ExportPublicKey(),
                    issRsa is not null ? HashAlgorithmName.SHA256 : HashForEc(issEc!.KeySize));

            AddCommonExtensions(signedRequest, isCa, options.PathLength, ku, ekuOids, san, options.Cdp);
            signedRequest.CertificateExtensions.Add(
                X509AuthorityKeyIdentifierExtension.CreateFromCertificate(
                    issuer, includeKeyIdentifier: true, includeIssuerAndSerial: false));

            using X509Certificate2 issuedPublic =
                signedRequest.Create(issuer.SubjectName, issuerGenerator, notBefore, notAfter, NewSerial());
            return CopyWithPrivateKey(issuedPublic, subject);
        }
        finally
        {
            issuer?.Dispose();
        }
    }

    private static void AddCommonExtensions(
        CertificateRequest req,
        bool isCa,
        int? pathLength,
        X509KeyUsageFlags ku,
        OidCollection? ekuOids,
        X509Extension? san,
        string? cdp)
    {
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(
            certificateAuthority: isCa,
            hasPathLengthConstraint: isCa && pathLength.HasValue,
            pathLengthConstraint: pathLength ?? 0,
            critical: true));

        req.CertificateExtensions.Add(new X509KeyUsageExtension(ku, critical: true));

        if (ekuOids is not null && ekuOids.Count > 0)
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(ekuOids, critical: false));

        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, critical: false));

        if (san is not null)
            req.CertificateExtensions.Add(san);

        if (!string.IsNullOrWhiteSpace(cdp))
            req.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([cdp], critical: false));
    }

    // --------------------------------------------------------------------
    //  Export / output paths
    // --------------------------------------------------------------------

    internal static CertificateFiles ResolveOutputFiles(string outPath)
    {
        if (Path.GetExtension(outPath).ToLowerInvariant() is not (".pfx" or ".p12"))
            throw new CaToolException("Use a .pfx or .p12 filename; a separate .cer file will also be written.");
        string pfx = Path.GetFullPath(outPath);
        string cer = Path.ChangeExtension(pfx, ".cer");
        if (Path.GetFileName(pfx).IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
            throw new CaToolException("The output filename contains invalid characters.");
        if (!CanUseOutputDirectory(Path.GetDirectoryName(pfx)!))
            throw new CaToolException("The output directory does not exist.");
        if (Directory.Exists(pfx) || Directory.Exists(cer))
            throw new CaToolException("An output path names a directory. Choose a different filename.");
        return new CertificateFiles(pfx, cer);
    }

    internal static CertificateFiles ValidateOutputNotOverwritingIssuer(string outPath, string? issuerPath)
    {
        CertificateFiles files = ResolveOutputFiles(outPath);
        if (issuerPath is not null)
        {
            string issuer = Path.GetFullPath(issuerPath);
            StringComparison comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            if (issuer.Equals(files.PfxPath, comparison) || issuer.Equals(files.CerPath, comparison))
                throw new CaToolException("Output would overwrite the issuer. Choose a different filename.");
        }
        return files;
    }

    internal static CertificateFiles ExportCertificate(X509Certificate2 cert, string outPath, string password, string? issuerPath = null)
    {
        CertificateFiles files = ValidateOutputNotOverwritingIssuer(outPath, issuerPath);
        var pbe = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 600_000);
        byte[] pfxBytes = cert.ExportPkcs12(pbe, password);
        byte[] cerBytes = cert.Export(X509ContentType.Cert);

        Directory.CreateDirectory(Path.GetDirectoryName(files.PfxPath)!);
        WritePrivateKeyFile(files.PfxPath, pfxBytes);
        File.WriteAllBytes(files.CerPath, cerBytes);
        return files;
    }

    private static void WritePrivateKeyFile(string path, byte[] bytes)
    {
        if (OperatingSystem.IsWindows())
        {
            File.WriteAllBytes(path, bytes);
            return;
        }

        using var stream = new FileStream(path, new FileStreamOptions
        {
            Mode = FileMode.Create,
            Access = FileAccess.Write,
            Share = FileShare.None,
            UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
        });
        stream.Write(bytes);
    }

    internal static bool CanUseOutputDirectory(string path)
    {
        string fullPath = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        StringComparison comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return Directory.Exists(fullPath) ||
            (string.Equals(Path.GetFileName(fullPath), OutputDirectory, comparison) &&
             Directory.Exists(Path.GetDirectoryName(fullPath)) && !File.Exists(fullPath));
    }

    internal static string DefaultOut(CertificateOptions options, string directory = OutputDirectory)
    {
        string? commonName = Utils.ExtractCn(Utils.ParseDistinguishedName(options.Subject));
        if (string.IsNullOrWhiteSpace(commonName))
            throw new CaToolException("A subject CN is required to generate an output filename. Specify an output path instead.");
        char[] invalid = Path.GetInvalidFileNameChars();
        string name = new([.. commonName.Where(c => !char.IsWhiteSpace(c))
            .Select(c => invalid.Contains(c) || c is '/' or '\\' ? '_' : c)]);
        if (name.StartsWith("CN-", StringComparison.OrdinalIgnoreCase))
            name = name[3..];
        if (name.Length == 0)
            throw new CaToolException("The subject CN is empty after removing CN-. Specify an output path instead.");
        string kind = options.Role switch
        {
            CertRole.Root => "root",
            CertRole.Subordinate => "intermediate",
            _ => "leaf",
        };
        string algorithm = options.KeyType switch
        {
            KeyType.Rsa => $"rsa{options.KeySize.ToString(CultureInfo.InvariantCulture)}",
            KeyType.Ecc => ParseCurve(options.Curve).Oid.Value switch
            {
                "1.2.840.10045.3.1.7" => "ecdsa256",
                "1.3.132.0.34" => "ecdsa384",
                "1.3.132.0.35" => "ecdsa521",
                _ => throw new CaToolException($"unknown curve '{options.Curve}'."),
            },
            KeyType.MlDsa => $"mldsa{(options.MlDsaLevel ?? DefaultMlDsaLevel(options.Role)).ToString(CultureInfo.InvariantCulture)}",
            _ => throw new CaToolException("unknown key type."),
        };
        return Path.Combine(directory, $"{name}.{kind}.{algorithm}.pfx");
    }

    // --------------------------------------------------------------------
    //  Loading
    // --------------------------------------------------------------------

    internal sealed record CertificateFileProbe(string Path, bool IsPfx, bool IsPem, byte[]? Raw);

    internal static CertificateFileProbe ProbeCertificateFile(string path)
    {
        if (!File.Exists(path))
            throw new CaToolException($"file not found: {path}");

        if (Path.GetExtension(path).ToLowerInvariant() is ".pfx" or ".p12")
            return new CertificateFileProbe(path, IsPfx: true, IsPem: false, Raw: null);

        byte[] raw = File.ReadAllBytes(path);
        if (Encoding.UTF8.GetString(raw).Contains("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal))
            return new CertificateFileProbe(path, IsPfx: false, IsPem: true, Raw: raw);

        try
        {
            X509ContentType contentType = X509Certificate2.GetCertContentType(raw);
            return new CertificateFileProbe(path, IsPfx: contentType == X509ContentType.Pkcs12, IsPem: false, Raw: raw);
        }
        catch (CryptographicException ex)
        {
            throw new CaToolException($"could not read certificate '{Path.GetFileName(path)}': {ex.Message}");
        }
    }

    internal static X509Certificate2 LoadProbedCertificate(CertificateFileProbe probe, Func<string> getPassword,
        X509KeyStorageFlags? keyStorageFlags = null)
    {
        if (probe.IsPfx)
        {
            string password = getPassword();
            try
            {
                return probe.Raw is not null
                    ? X509CertificateLoader.LoadPkcs12(probe.Raw, password, keyStorageFlags ?? EphemeralKeyStorageFlags, PfxLoaderLimits)
                    : X509CertificateLoader.LoadPkcs12FromFile(probe.Path, password, keyStorageFlags ?? EphemeralKeyStorageFlags, PfxLoaderLimits);
            }
            catch (CryptographicException ex)
            {
                throw new CaToolException($"could not open PFX '{Path.GetFileName(probe.Path)}' (wrong passphrase?): {ex.Message}");
            }
        }

        try
        {
            return probe.IsPem
                ? X509Certificate2.CreateFromPem(Encoding.UTF8.GetString(probe.Raw!))
                : X509CertificateLoader.LoadCertificate(probe.Raw!);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            throw new CaToolException($"could not load certificate '{Path.GetFileName(probe.Path)}': {ex.Message}");
        }
    }

    internal static X509Certificate2 LoadIssuer(string path, string? password)
    {
        if (!File.Exists(path)) throw new CaToolException($"issuer file not found: {path}");
        string pw = password ?? Utils.PromptOnce($"Enter passphrase for issuer '{Path.GetFileName(path)}': ", allowEmpty: false);
        try
        {
            return X509CertificateLoader.LoadPkcs12FromFile(path, pw, EphemeralKeyStorageFlags, PfxLoaderLimits);
        }
        catch (CryptographicException ex)
        {
            throw new CaToolException($"could not open issuer PFX (wrong passphrase?): {ex.Message}");
        }
    }

    internal static X509Certificate2 LoadAny(string path, ArgMap a)
    {
        CertificateFileProbe probe = ProbeCertificateFile(path);
        return LoadProbedCertificate(probe, () =>
            a.Get("Password", "Pass")
            ?? Utils.PromptOnce($"Passphrase for '{Path.GetFileName(path)}' (blank if none): ", allowEmpty: true));
    }

    internal static void ConfigureInspectionChain(X509Chain chain, X509Certificate2 cert,
        IEnumerable<X509Certificate2>? extraCertificates = null)
    {
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.System;
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;

        if (extraCertificates is not null)
        {
            foreach (X509Certificate2 extra in extraCertificates)
            {
                if (!ReferenceEquals(extra, cert))
                    chain.ChainPolicy.ExtraStore.Add(extra);
            }
        }
    }

    internal static CertificateTrustResult EvaluateTrust(
        X509Certificate2 cert,
        IEnumerable<X509Certificate2>? extraCertificates = null)
    {
        using var chain = new X509Chain();
        ConfigureInspectionChain(chain, cert, extraCertificates);

        try
        {
            if (chain.Build(cert))
                return new CertificateTrustResult(true, "Trusted by OS trust store");

            return new CertificateTrustResult(false, SummarizeChainStatus(chain.ChainStatus));
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException or NotSupportedException)
        {
            return new CertificateTrustResult(false, ex.Message);
        }
    }

    private static string SummarizeChainStatus(X509ChainStatus[] statuses)
    {
        List<string> reasons = [];
        foreach (X509ChainStatus status in statuses)
        {
            if (status.Status == X509ChainStatusFlags.NoError)
                continue;

            string text = status.Status switch
            {
                X509ChainStatusFlags.UntrustedRoot => "untrusted root",
                X509ChainStatusFlags.PartialChain => "incomplete chain",
                X509ChainStatusFlags.NotTimeValid => "outside validity period",
                X509ChainStatusFlags.NotSignatureValid => "invalid signature",
                X509ChainStatusFlags.Revoked => "revoked",
                X509ChainStatusFlags.NotValidForUsage => "not valid for usage",
                X509ChainStatusFlags.InvalidBasicConstraints => "invalid basic constraints",
                X509ChainStatusFlags.ExplicitDistrust => "explicitly distrusted",
                X509ChainStatusFlags.Cyclic => "cyclic chain",
                X509ChainStatusFlags.InvalidExtension => "invalid extension",
                X509ChainStatusFlags.InvalidNameConstraints
                    or X509ChainStatusFlags.HasNotSupportedNameConstraint
                    or X509ChainStatusFlags.HasNotPermittedNameConstraint
                    or X509ChainStatusFlags.HasExcludedNameConstraint => "name constraint violation",
                X509ChainStatusFlags.HasWeakSignature => "weak signature",
                _ => string.IsNullOrWhiteSpace(status.StatusInformation)
                    ? status.Status.ToString()
                    : status.StatusInformation.Trim().TrimEnd('.'),
            };

            if (!reasons.Contains(text, StringComparer.OrdinalIgnoreCase))
                reasons.Add(text);
        }

        return reasons.Count > 0 ? string.Join(", ", reasons.Take(3)) : "chain validation failed";
    }

    // --------------------------------------------------------------------
    //  Key generation / parsing / defaults
    // --------------------------------------------------------------------

    private static KeyMaterial GenerateKey(CertificateOptions options)
    {
        switch (options.KeyType)
        {
            case KeyType.Rsa:
                if (options.KeySize < 2048) throw new CaToolException("RSA key size must be at least 2048 bits.");
                return KeyMaterial.FromRsa(RSA.Create(options.KeySize));

            case KeyType.Ecc:
                ECCurve curve = ParseCurve(options.Curve);
                if (curve.Oid.Value == "1.2.840.10045.3.1.7")
                    Console.Error.WriteLine("warning: P-256 (nistP256) is deprecated in MiniCA but remains selectable. Prefer nistP384 or nistP521.");
                return KeyMaterial.FromEcdsa(ECDsa.Create(curve));

            case KeyType.MlDsa:
                int level = options.MlDsaLevel ?? DefaultMlDsaLevel(options.Role);
                MLDsaAlgorithm alg = ParseMlDsaLevel(level.ToString(CultureInfo.InvariantCulture));
                return KeyMaterial.FromMlDsa(MLDsa.GenerateKey(alg));

            default:
                throw new CaToolException("unknown key type.");
        }
    }

    private static CertificateRequest BuildSelfSignedRequest(X500DistinguishedName dn, KeyMaterial k) => k.Kind switch
    {
        KeyType.Rsa => new CertificateRequest(dn, k.Rsa!, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
        KeyType.Ecc => new CertificateRequest(dn, k.Ecdsa!, HashForEc(k.Ecdsa!.KeySize)),
        KeyType.MlDsa => new CertificateRequest(dn, k.MlDsa!),
        _ => throw new CaToolException("unknown key type."),
    };

    private static X509SignatureGenerator CreateSelfSignedGenerator(KeyMaterial k) => k.Kind switch
    {
        KeyType.Rsa => X509SignatureGenerator.CreateForRSA(k.Rsa!, RSASignaturePadding.Pkcs1),
        KeyType.Ecc => X509SignatureGenerator.CreateForECDsa(k.Ecdsa!),
        KeyType.MlDsa => X509SignatureGenerator.CreateForMLDsa(k.MlDsa!),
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

    internal static KeyType ParseKeyType(string s) => s.Trim().ToLowerInvariant() switch
    {
        "rsa" => KeyType.Rsa,
        "ec" or "ecc" or "ecdsa" => KeyType.Ecc,
        "mldsa" or "ml-dsa" or "dilithium" => KeyType.MlDsa,
        _ => throw new CaToolException($"unknown key type '{s}' (use RSA, ECC, or ML-DSA)."),
    };

    internal static ECCurve ParseCurve(string s) => s.Trim().ToLowerInvariant().Replace("-", "") switch
    {
        "nistp256" or "p256" or "secp256r1" or "prime256v1" or "256" => ECCurve.NamedCurves.nistP256,
        "nistp384" or "p384" or "secp384r1" or "384" => ECCurve.NamedCurves.nistP384,
        "nistp521" or "p521" or "secp521r1" or "521" => ECCurve.NamedCurves.nistP521,
        _ => throw new CaToolException($"unknown curve '{s}' (use nistP256, nistP384, or nistP521)."),
    };

    internal static MLDsaAlgorithm ParseMlDsaLevel(string s) => s.Trim().ToLowerInvariant().Replace("ml-dsa-", "").Replace("mldsa", "") switch
    {
        "44" => MLDsaAlgorithm.MLDsa44,
        "65" => MLDsaAlgorithm.MLDsa65,
        "87" => MLDsaAlgorithm.MLDsa87,
        _ => throw new CaToolException($"unknown ML-DSA level '{s}' (use 44, 65, or 87)."),
    };

    internal static int ParseMlDsaLevelNumber(string s)
    {
        MLDsaAlgorithm alg = ParseMlDsaLevel(s);
        if (alg == MLDsaAlgorithm.MLDsa44) return 44;
        if (alg == MLDsaAlgorithm.MLDsa65) return 65;
        return 87;
    }

    internal static DateTimeOffset ParseWhen(string s)
    {
        if (DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out DateTimeOffset dto))
            return dto;
        throw new CaToolException($"could not parse date/time '{s}' (try 2026-01-01 or 2026-01-01T12:00:00Z).");
    }

    private static byte[] NewSerial()
    {
        byte[] b = RandomNumberGenerator.GetBytes(16);
        b[0] &= 0x7F;                  // keep it positive
        if (b[0] == 0x00) b[0] = 0x01; // avoid a leading zero octet
        return b;
    }

    internal static string DefaultSubject(CertRole role) => role switch
    {
        CertRole.Root => "CN=Example Root CA",
        CertRole.Subordinate => "CN=Example Issuing CA",
        _ => "CN=localhost",
    };

    internal static TimeSpan DefaultLifetime(CertRole role) => role switch
    {
        CertRole.Root => TimeSpan.FromDays(730),
        CertRole.Subordinate => TimeSpan.FromDays(365),
        _ => TimeSpan.FromDays(90),
    };

    internal static int DefaultMlDsaLevel(CertRole role) => role switch
    {
        CertRole.Root => 87,
        CertRole.Subordinate => 65,
        CertRole.Leaf => 44,
        _ => throw new ArgumentOutOfRangeException(nameof(role)),
    };

    internal static X509KeyUsageFlags DefaultKeyUsage(CertRole role, KeyType keyType) => role == CertRole.Leaf
        ? X509KeyUsageFlags.DigitalSignature | (keyType == KeyType.Rsa ? X509KeyUsageFlags.KeyEncipherment : 0)
        : X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign;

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

        public PublicKey ExportPublicKey()
        {
            byte[] spki = Kind switch
            {
                KeyType.Rsa => Rsa!.ExportSubjectPublicKeyInfo(),
                KeyType.Ecc => Ecdsa!.ExportSubjectPublicKeyInfo(),
                KeyType.MlDsa => MlDsa!.ExportSubjectPublicKeyInfo(),
                _ => throw new CaToolException("unknown key type."),
            };
            return PublicKey.CreateFromSubjectPublicKeyInfo(spki, out _);
        }

        public void Dispose()
        {
            Rsa?.Dispose();
            Ecdsa?.Dispose();
            MlDsa?.Dispose();
        }
    }
}
