// minica - a small X.509 certificate authority for testing.
//
// Modes:
//   -Root    create a self-signed Root CA certificate
//   -Subord  create a Subordinate (issuing) CA certificate, signed by -Issuer
//   -Leaf    create an end-entity (leaf) certificate, signed by -Issuer
//   -Dump    print the contents of a certificate or PFX
//   -Sign    Authenticode-sign a file using an RSA or ML-DSA code-signing PFX (Windows)
//
// Key types: RSA, ECC (ECDSA), ML-DSA (FIPS 204).
// Private keys are written to a passphrase-protected PKCS#12 (.pfx) file.
//
// Requires .NET 10. ML-DSA additionally requires a platform crypto provider
// that implements it (recent Windows builds via CNG, or OpenSSL 3.5+).

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Spectre.Console;

namespace MiniCa;

internal enum CertRole { Root, Subordinate, Leaf }

internal enum KeyType { Rsa, Ecc, MlDsa }

internal static class Program
{
    internal static int Main(string[] args)
    {
        try { Console.OutputEncoding = Encoding.UTF8; }
        catch (IOException) { /* headless or redirected console without a valid output codepage */ }

        try
        {
            ArgMap a = ArgMap.Parse(args);

            if (args.Length == 0 || a.Flag("Help", "h", "?"))
            {
                Utils.PrintUsage();
                return args.Length == 0 ? 1 : 0;
            }

            string? mode = ResolveMode(a);
            switch (mode)
            {
                case "Interactive":
                    a.EnsureMaxPositional(0);
                    return CertToolbox.Run();
                case "Dump":
                    a.EnsureMaxPositional(1);
                    return DoDump(a);
                case "Tree":
                    a.EnsureMaxPositional(1);
                    return DoTree(a);
                case "Sign":
                    a.EnsureMaxPositional(1);
                    return DoSign(a);
                case "Root":
                    a.EnsureMaxPositional(0);
                    return DoCreate(a, CertRole.Root);
                case "Subord":
                    a.EnsureMaxPositional(0);
                    return DoCreate(a, CertRole.Subordinate);
                case "Leaf":
                    a.EnsureMaxPositional(0);
                    return DoCreate(a, CertRole.Leaf);
                default:
                    Console.Error.WriteLine("No mode specified. Use -Root, -Subord, -Leaf, -Dump, -Tree, or -Sign (-Help for details).");
                    return 1;
            }
        }
        catch (CaToolException ex)
        {
            Console.Error.WriteLine($"error: {ex.Message}");
            return 2;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"unexpected error: {ex.GetType().Name}: {ex.Message}");
            if (Environment.GetEnvironmentVariable("MINICA_DEBUG") is not null)
                Console.Error.WriteLine(ex);
            return 3;
        }
    }

    internal static string? ResolveMode(ArgMap a)
    {
        List<string> modes = [];
        if (a.Flag("Interactive")) modes.Add("Interactive");
        if (a.Flag("Dump")) modes.Add("Dump");
        if (a.Flag("Tree", "Graph")) modes.Add("Tree");
        if (a.Flag("Sign")) modes.Add("Sign");
        if (a.Flag("Root")) modes.Add("Root");
        if (a.Flag("Subord", "Subordinate")) modes.Add("Subord");
        if (a.Flag("Leaf", "End")) modes.Add("Leaf");

        if (modes.Count > 1)
            throw new CaToolException($"multiple modes specified ({string.Join(", ", modes.Select(m => "-" + m))}). Specify only one mode.");

        return modes.Count == 1 ? modes[0] : null;
    }

    internal static CertificateOptions ParseCreateOptions(ArgMap a, CertRole role)
    {
        string subject = a.Get("Subject", "Subj", "CN") ?? DefaultSubject(role);
        KeyType keyType = CertificateEngine.ParseKeyType(a.Get("KeyType", "Key") ?? "ECC");
        int keySize = a.Get("KeySize", "RsaSize", "Bits") is string bits ? Utils.ParseInt(bits, "KeySize") : 3072;
        string curve = a.Get("Curve", "EcCurve") ?? "nistP384";
        int? mlDsaLevel = a.Get("MLDsaLevel", "Level", "MlDsa") is string level
            ? CertificateEngine.ParseMlDsaLevelNumber(level)
            : null;
        DateTimeOffset? notBefore = a.Get("NotBefore") is string nb ? CertificateEngine.ParseWhen(nb) : null;
        DateTimeOffset? notAfter = a.Get("NotAfter") is string na ? CertificateEngine.ParseWhen(na) : null;
        int? days = a.Get("Days") is string d ? Utils.ParseInt(d, "Days") : null;
        int? pathLength = a.Get("PathLength", "PathLen") is string pl ? Utils.ParseInt(pl, "PathLength") : null;
        string? issuerPath = role == CertRole.Root ? null : a.Require("Issuer");
        string? issuerPassword = role == CertRole.Root ? null : a.Get("IssuerPassword", "IssuerPass");
        string? outPath = a.Get("Out", "Output");

        var options = new CertificateOptions
        {
            Role = role,
            Subject = subject,
            KeyType = keyType,
            KeySize = keySize,
            Curve = curve,
            MlDsaLevel = mlDsaLevel,
            NotBefore = notBefore,
            NotAfter = notAfter,
            Days = days,
            IssuerPath = issuerPath,
            IssuerPassword = issuerPassword,
            DnsNames = a.Get("Dns", "DnsName"),
            IpAddresses = a.Get("Ip", "IpAddress"),
            Eku = a.Get("Eku", "ExtendedKeyUsage"),
            KeyUsage = a.Get("KeyUsage", "Usage"),
            Cdp = a.Get("Cdp", "Crl"),
            PathLength = pathLength,
        };
        return options with { OutputPath = outPath ?? DefaultOut(options) };
    }

    private static int DoCreate(ArgMap a, CertRole role)
    {
        CertificateOptions options = ParseCreateOptions(a, role);
        // Validate output path and issuer-overwrite before generating keys or prompting for passphrases.
        CertificateEngine.ValidateOutputNotOverwritingIssuer(options.OutputPath, options.IssuerPath);

        using X509Certificate2 created = CreateCertificate(options);
        WriteOutputs(created, options, a);
        return 0;
    }

    private static void WriteOutputs(X509Certificate2 cert, CertificateOptions options, ArgMap a)
    {
        string password = Utils.ResolvePassword(a, confirm: true);
        CertificateFiles files = ExportCertificate(cert, options.OutputPath, password, options.IssuerPath);

        Console.WriteLine($"created {options.Role} certificate");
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
                .Select(o => o.FriendlyName ?? CertificateUsage.KnownOidName(o.Value ?? "") ?? o.Value))}");
        Console.WriteLine($"  sha256  : {cert.GetCertHashString(HashAlgorithmName.SHA256)}");
        Console.WriteLine($"  pfx     : {files.PfxPath}  (private key, AES-256 PKCS#12)");
        Console.WriteLine($"  cer     : {files.CerPath}  (public certificate)");
        if (OperatingSystem.IsWindows() && !Console.IsInputRedirected && !Console.IsOutputRedirected &&
            AnsiConsole.Profile.Capabilities.Interactive)
            new CertToolbox(AnsiConsole.Console).OfferStoreImport(files, options.Role, password);
    }

    private static int DoDump(ArgMap a)
    {
        string path = a.Get("In", "File", "Path") ?? (a.Positional is [var first, ..] ? first : null)
            ?? throw new CaToolException("specify a certificate or PFX file, e.g. -In cert.cer");
        using X509Certificate2 cert = LoadAny(path, a);
        Console.Write(CertificateFormatter.FormatDump(cert));
        return 0;
    }

    private static int DoTree(ArgMap a)
    {
        string folder = a.Get("Dir", "Folder", "Path", "In")
            ?? (a.Positional is [var first, ..] ? first : null)
            ?? (Directory.Exists(OutputDirectory) ? OutputDirectory : ".");
        bool recursive = a.Flag("Recursive", "Recurse", "r");
        bool detailed = a.Flag("Detailed", "Details", "Verbose", "v");
        string? password = a.Get("Password", "Pass");
        using CertificateGraph graph = CertificateGraph.LoadFolder(folder, recursive, password);
        CertificateGraphRenderer.Render(AnsiConsole.Console, graph, detailed);
        return 0;
    }

    private static int DoSign(ArgMap a)
    {
        string path = a.Get("In", "File", "Path") ?? (a.Positional is [var first, ..] ? first : null)
            ?? throw new CaToolException("specify a file to sign, e.g. -In script.ps1.");
        string certificatePath = a.Get("Certificate", "Cert")
            ?? throw new CaToolException("specify a code-signing PFX (RSA or ML-DSA) with -Certificate.");
        if (!OperatingSystem.IsWindows())
            throw new CaToolException("Authenticode signing requires Windows.");
        string? timestampUrl = AuthenticodeSigner.ResolveTimestampUrl(
            a.Get("TimestampServer", "TimestampUrl", "Timestamp"), defaultToDigiCert: true);
        string password = a.Get("Password", "Pass")
            ?? Utils.PromptOnce($"Passphrase for signing PFX '{Path.GetFileName(certificatePath)}' (blank if none): ", allowEmpty: true);
        AuthenticodeSigningResult result = AuthenticodeSigner.Sign(path, certificatePath, password, timestampUrl);
        Console.WriteLine($"Authenticode signed: {result.Path}");
        Console.WriteLine($"  signer  : {result.Subject}");
        Console.WriteLine($"  sha256  : {result.CertificateSha256} (certificate)");
        Console.WriteLine($"  digest  : SHA-256; timestamp: {(timestampUrl ?? "disabled")}");
        return 0;
    }

    // --------------------------------------------------------------------
    //  Internal facades preserved for direct testing and shared callers
    // --------------------------------------------------------------------

    internal const string OutputDirectory = CertificateEngine.OutputDirectory;
    internal static Pkcs12LoaderLimits PfxLoaderLimits => CertificateEngine.PfxLoaderLimits;

    internal static X509Certificate2 CreateCertificate(CertificateOptions options) =>
        CertificateEngine.CreateCertificate(options);

    internal static CertificateFiles ResolveOutputFiles(string outPath) =>
        CertificateEngine.ResolveOutputFiles(outPath);

    internal static CertificateFiles ExportCertificate(X509Certificate2 cert, string outPath, string password, string? issuerPath = null) =>
        CertificateEngine.ExportCertificate(cert, outPath, password, issuerPath);

    internal static X509Certificate2 LoadIssuer(string path, string? password) =>
        CertificateEngine.LoadIssuer(path, password);

    internal static X509Certificate2 LoadAny(string path, ArgMap a) =>
        CertificateEngine.LoadAny(path, a);

    internal static void AppendExtension(StringBuilder sb, X509Extension ext, bool includeOid = true) =>
        CertificateFormatter.AppendExtension(sb, ext, includeOid);

    internal static string DescribePublicKey(X509Certificate2 cert) =>
        CertificateFormatter.DescribePublicKey(cert);

    internal static string Describe(Oid o) =>
        CertificateFormatter.Describe(o);

    internal static string? MlDsaName(string oid) =>
        CertificateUsage.MlDsaName(oid);

    internal static X509KeyUsageFlags ParseKeyUsage(string spec) =>
        CertificateUsage.ParseKeyUsage(spec);

    internal static OidCollection ParseEku(string spec) =>
        CertificateUsage.ParseEku(spec);

    internal static string DefaultSubject(CertRole role) =>
        CertificateEngine.DefaultSubject(role);

    internal static TimeSpan DefaultLifetime(CertRole role) =>
        CertificateEngine.DefaultLifetime(role);

    internal static int DefaultMlDsaLevel(CertRole role) =>
        CertificateEngine.DefaultMlDsaLevel(role);

    internal static X509KeyUsageFlags DefaultKeyUsage(CertRole role, KeyType keyType) =>
        CertificateEngine.DefaultKeyUsage(role, keyType);

    internal static bool CanUseOutputDirectory(string path) =>
        CertificateEngine.CanUseOutputDirectory(path);

    internal static string DefaultOut(CertRole role, string subject, string directory = OutputDirectory) =>
        DefaultOut(new CertificateOptions { Role = role, Subject = subject }, directory);

    internal static string DefaultOut(CertificateOptions options, string directory = OutputDirectory) =>
        CertificateEngine.DefaultOut(options, directory);
}