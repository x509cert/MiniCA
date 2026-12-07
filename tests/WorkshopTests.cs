using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Spectre.Console.Testing;

namespace MiniCa.Tests;

public sealed class WorkshopTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "minica-tests-" + Guid.NewGuid().ToString("N"));
    private const string Passphrase = "test-only-passphrase";

    public WorkshopTests() => Directory.CreateDirectory(_directory);

    public static IEnumerable<object[]> SupportedAlgorithms()
    {
        yield return [0];
        yield return [1];
        if (MLDsa.IsSupported) yield return [2];
    }

    [Theory]
    [MemberData(nameof(SupportedAlgorithms))]
    public void RootWizardRetriesInvalidInputAndProtectsTheKey(int algorithm)
    {
        using var console = Console();
        Select(console, 0);
        Enter(console, "CN=Wizard [cyan] Root");
        SelectAlgorithm(console, algorithm);
        Select(console, 0);
        Enter(console, "0");
        Enter(console, "30");
        Enter(console, "n");
        Enter(console, "n");
        Enter(console, Path.Combine(_directory, "root.cer"));
        string path = Path.Combine(_directory, "root.pfx");
        Enter(console, path);
        Enter(console, "y");
        Enter(console, "first-attempt");
        Enter(console, "mismatch");
        Enter(console, Passphrase);
        Enter(console, Passphrase);
        Select(console, 5);

        Assert.Equal(0, new Workshop(console).RunLoop());
        using X509Certificate2 cert = Program.LoadIssuer(path, Passphrase);
        Assert.True(cert.HasPrivateKey);
        Assert.Equal(algorithm switch
        {
            0 => "1.2.840.10045.2.1",
            1 => "1.2.840.113549.1.1.1",
            _ => "2.16.840.1.101.3.4.3.18",
        }, cert.PublicKey.Oid.Value);
        Assert.True(cert.Extensions.OfType<X509BasicConstraintsExtension>().Single().CertificateAuthority);
        using X509Certificate2 publicCert = X509CertificateLoader.LoadCertificateFromFile(Path.ChangeExtension(path, ".cer"));
        Assert.False(publicCert.HasPrivateKey);
        Assert.Equal(cert.RawData, publicCert.RawData);
        Assert.Contains("Passphrases do not match", console.Output);
        Assert.Contains("Use a .pfx or .p12", console.Output);
        Assert.Contains("CN=Wizard [cyan] Root", console.Output);
        Assert.DoesNotContain(Passphrase, console.Output);
        Assert.DoesNotContain("first-attempt", console.Output);
        if (algorithm == 2) Assert.Contains("ML-DSA-65 (post-quantum)", console.Output);
        Assert.Contains("Key usage if you make no changes", console.Output);
        Assert.Contains("keyCertSign: Certificate signing (CA)", console.Output);
        Assert.Contains("crlSign: CRL signing", console.Output);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void RootUsageOptInOffersCaDefaultsAndContinuePreservesSelections(bool restrictTls)
    {
        using var console = Console();
        Select(console, 0);
        Enter(console, "CN=Root Usage Opt In");
        SelectAlgorithm(console, 0);
        Select(console, 0);
        Enter(console, "30");
        Enter(console, "y");
        if (restrictTls) console.Input.PushKey(ConsoleKey.Spacebar);
        for (int i = 0; i < 8; i++) console.Input.PushKey(ConsoleKey.DownArrow);
        console.Input.PushKey(ConsoleKey.Spacebar);
        console.Input.PushKey(ConsoleKey.Enter);
        for (int i = 0; i < 9; i++) console.Input.PushKey(ConsoleKey.DownArrow);
        console.Input.PushKey(ConsoleKey.Spacebar);
        console.Input.PushKey(ConsoleKey.Enter);
        if (restrictTls) Enter(console, "y");
        Enter(console, "n");
        string path = Path.Combine(_directory, "root.pfx");
        Enter(console, path);
        Enter(console, "y");
        Enter(console, Passphrase);
        Enter(console, Passphrase);
        Select(console, 5);

        Assert.Equal(0, new Workshop(console).RunLoop());
        using X509Certificate2 certificate = Program.LoadIssuer(path, Passphrase);
        Assert.True(certificate.Extensions.OfType<X509BasicConstraintsExtension>().Single().CertificateAuthority);
        Assert.Equal(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign,
            certificate.Extensions.OfType<X509KeyUsageExtension>().Single().KeyUsages);
        if (restrictTls)
            Assert.Equal("1.3.6.1.5.5.7.3.1",
                certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single().EnhancedKeyUsages[0].Value);
        else
            Assert.Empty(certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>());
        Assert.Contains("Root CA EKU restrictions", console.Output);
        Assert.Contains("Continue", console.Output);
        Assert.DoesNotContain("Back to workshop", console.Output);
    }

    [Fact]
    public void ChainWizardCreatesAValidLocalhostChain()
    {
        using var console = Console();
        Select(console, 3);
        Enter(console, _directory);
        Enter(console, "Workshop Test");
        Enter(console, "localhost");
        SelectAlgorithm(console, 0);
        Select(console, 0);
        Enter(console, "y");
        Enter(console, Passphrase);
        Enter(console, Passphrase);
        Select(console, 5);

        Assert.Equal(0, new Workshop(console).RunLoop());
        using X509Certificate2 root = Program.LoadIssuer(Path.Combine(_directory, "root-ca.pfx"), Passphrase);
        using X509Certificate2 sub = Program.LoadIssuer(Path.Combine(_directory, "subordinate-ca.pfx"), Passphrase);
        using X509Certificate2 leaf = Program.LoadIssuer(Path.Combine(_directory, "leaf.pfx"), Passphrase);
        Assert.True(root.HasPrivateKey && sub.HasPrivateKey && leaf.HasPrivateKey);
        Assert.Equal(root.Subject, sub.Issuer);
        Assert.Equal(sub.Subject, leaf.Issuer);
        Assert.Equal(0, sub.Extensions.OfType<X509BasicConstraintsExtension>().Single().PathLengthConstraint);
        var san = leaf.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single();
        Assert.Contains("localhost", san.EnumerateDnsNames());
        Assert.Contains(IPAddress.Loopback, san.EnumerateIPAddresses());
        Assert.Contains(IPAddress.IPv6Loopback, san.EnumerateIPAddresses());
        Assert.Contains(leaf.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single().EnhancedKeyUsages.Cast<Oid>(),
            oid => oid.Value == "1.3.6.1.5.5.7.3.1");
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(root);
        chain.ChainPolicy.ExtraStore.Add(sub);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        Assert.True(chain.Build(leaf), string.Join(", ", chain.ChainStatus.Select(s => s.StatusInformation)));
        Assert.Equal(3, chain.ChainElements.Count);
        Assert.Equal(6, Directory.GetFiles(_directory).Length);
        Assert.Contains("Your test chain", console.Output);
        Assert.DoesNotContain(Passphrase, console.Output);
    }

    [Fact]
    public void IndividualWizardsUseAnIssuerAndApplyAdvancedExtensions()
    {
        string rootPath = Path.Combine(_directory, "root.pfx");
        using X509Certificate2 root = Program.CreateCertificate(Options("CN=Existing Root") with { Days = 100 });
        Program.ExportCertificate(root, rootPath, Passphrase);
        string subPath = Path.Combine(_directory, "sub.pfx");
        string leafPath = Path.Combine(_directory, "localhost.pfx");
        using var console = Console();
        Select(console, 1);
        PickExternalFile(console, rootPath);
        Enter(console, Passphrase);
        Enter(console, "CN=Wizard Issuing CA");
        SelectAlgorithm(console, 0, allowMlDsa: false);
        Select(console, 0);
        Enter(console, "40");
        Enter(console, "y");
        Enter(console, "0");
        Enter(console, "");
        Enter(console, "");
        Enter(console, "https://crl.example.test/issuer.crl");
        Enter(console, subPath);
        Enter(console, "y");
        Enter(console, Passphrase);
        Enter(console, Passphrase);

        Select(console, 2);
        PickExternalFile(console, subPath);
        Enter(console, Passphrase);
        Select(console, 0);
        Enter(console, "CN=localhost");
        SelectAlgorithm(console, 1, allowMlDsa: false);
        Select(console, 0);
        Enter(console, "41");
        Enter(console, "30");
        Enter(console, "localhost");
        Enter(console, "not-an-ip");
        Enter(console, "127.0.0.1,::1");
        Enter(console, "y");
        Enter(console, "");
        Enter(console, "");
        Enter(console, "");
        Enter(console, leafPath);
        Enter(console, "y");
        Enter(console, Passphrase);
        Enter(console, Passphrase);
        Select(console, 5);

        Assert.Equal(0, new Workshop(console).RunLoop());
        using X509Certificate2 sub = Program.LoadIssuer(subPath, Passphrase);
        using X509Certificate2 leaf = Program.LoadIssuer(leafPath, Passphrase);
        Assert.Equal(root.Subject, sub.Issuer);
        Assert.Equal(sub.Subject, leaf.Issuer);
        Assert.Contains(sub.Extensions.Cast<X509Extension>(), ext => ext.Oid?.Value == "2.5.29.31");
        Assert.Equal(0, sub.Extensions.OfType<X509BasicConstraintsExtension>().Single().PathLengthConstraint);
        Assert.False(leaf.Extensions.OfType<X509BasicConstraintsExtension>().Single().CertificateAuthority);
        Assert.Equal("1.2.840.113549.1.1.1", leaf.PublicKey.Oid.Value);
        Assert.Contains(IPAddress.IPv6Loopback, leaf.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single().EnumerateIPAddresses());
        Assert.Equal(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
            leaf.Extensions.OfType<X509KeyUsageExtension>().Single().KeyUsages);
        Assert.Contains("must not outlive its issuer", console.Output);
        Assert.Contains("valid IPv4 or IPv6", console.Output);
        Assert.Contains("KU / EKU sanity check passed", console.Output);
        Assert.DoesNotContain(Passphrase, console.Output);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void InvalidIssuerReturnsToTheMenuWithoutCreatingFiles(bool wrongPassword)
    {
        string rootPath = Path.Combine(_directory, "root.pfx");
        using X509Certificate2 root = Program.CreateCertificate(Options("CN=Existing Root") with { PathLength = 0 });
        Program.ExportCertificate(root, rootPath, Passphrase);
        using var console = Console();
        Select(console, 1);
        PickExternalFile(console, rootPath);
        Enter(console, wrongPassword ? "incorrect" : Passphrase);
        Select(console, 5);
        Assert.Equal(0, new Workshop(console).RunLoop());
        Assert.Contains(wrongPassword ? "could not open issuer PFX" : "permits leaf certificates only", console.Output);
        Assert.Equal(2, Directory.GetFiles(_directory).Length);
    }

    [Fact]
    public void DecliningReplacementPreservesBothFiles()
    {
        string path = Path.Combine(_directory, "existing.pfx");
        string cer = Path.ChangeExtension(path, ".cer");
        File.WriteAllText(path, "existing private key");
        File.WriteAllText(cer, "existing certificate");
        using var console = Console();
        Select(console, 0);
        Enter(console, "CN=Replacement");
        SelectAlgorithm(console, 0);
        Select(console, 0);
        Enter(console, "30");
        Enter(console, "n");
        Enter(console, "n");
        Enter(console, path);
        Enter(console, "y");
        Enter(console, "n");
        Select(console, 5);

        Assert.Equal(0, new Workshop(console).RunLoop());
        Assert.Equal("existing private key", File.ReadAllText(path));
        Assert.Equal("existing certificate", File.ReadAllText(cer));
        Assert.DoesNotContain("Passphrase to protect", console.Output);
    }

    [Fact]
    public void BackFromAPromptReturnsToTheMenuWithoutWriting()
    {
        using var console = Console();
        Select(console, 0);
        Enter(console, "/back");
        Select(console, 5);
        Assert.Equal(0, new Workshop(console).RunLoop());
        Assert.Contains("Cancelled", console.Output);
        Assert.Empty(Directory.GetFiles(_directory));
    }

    [Fact]
    public void InspectorDisplaysLiteralMarkupAndCertificateDetails()
    {
        using var console = Console();
        using X509Certificate2 certificate = Program.CreateCertificate(Options("CN=Literal [red] text"));
        new Workshop(console).ShowCertificate(certificate, Path.Combine(_directory, "literal.cer"));
        Assert.Contains("CN=Literal [red] text", console.Output);
        Assert.Contains("Within validity period", console.Output);
        Assert.Contains("Keys & fingerprints", console.Output);
        Assert.Contains("Basic Constraints", console.Output);
        Assert.Contains(certificate.SerialNumber, console.Output);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void InspectorPromptsOnlyForPrivateKeyContainers(bool pfx)
    {
        string path = Path.Combine(_directory, "inspect.pfx");
        using X509Certificate2 certificate = Program.CreateCertificate(Options("CN=Inspect Me"));
        Program.ExportCertificate(certificate, path, Passphrase);
        if (!pfx) path = Path.ChangeExtension(path, ".cer");
        using var console = Console();
        Select(console, 4);
        int listedFiles = new[] { "*.cer", "*.crt", "*.pem", "*.pfx", "*.p12" }
            .SelectMany(pattern => Directory.EnumerateFiles(".", pattern)).Distinct().Count();
        Select(console, listedFiles);
        Enter(console, path);
        if (pfx) Enter(console, Passphrase);
        Select(console, 5);
        Assert.Equal(0, new Workshop(console).RunLoop());
        Assert.Contains("Certificate inspector", console.Output);
        if (pfx) Assert.Contains("PFX passphrase", console.Output);
        else Assert.DoesNotContain("passphrase", console.Output);
        Assert.DoesNotContain(Passphrase, console.Output);
    }

    [Fact]
    public void CommandPreviewNeverIncludesSecretsAndQuotesPowerShellValues()
    {
        var options = Options("CN=O'Brien [red]") with { IssuerPath = "issuer.pfx", IssuerPassword = Passphrase };
        Assert.Contains("'CN=O''Brien [red]'", options.CommandLine);
        Assert.DoesNotContain(Passphrase, options.CommandLine);
        Assert.DoesNotContain("-IssuerPassword", options.CommandLine);
        Assert.Contains("-Issuer 'issuer.pfx'", options.CommandLine);
    }

    [Fact]
    public void DestinationsRejectIssuerOverwriteAndOverlappingOutputs()
    {
        var root = Options("CN=Root");
        var leaf = root with { Role = CertRole.Leaf, IssuerPath = root.OutputPath };
        Assert.Throws<CaToolException>(() => Workshop.ValidateDestinations([leaf]));
        Assert.Throws<CaToolException>(() => Workshop.ValidateDestinations([root, leaf]));
        var subordinate = root with
        {
            Role = CertRole.Subordinate,
            IssuerPath = root.OutputPath,
            OutputPath = Path.Combine(_directory, "sub.pfx"),
        };
        Workshop.ValidateDestinations([root, subordinate]);
    }

    [Theory]
    [InlineData("certificate.cer")]
    [InlineData("missing\\certificate.pfx")]
    public void InvalidOutputPathsAreRejectedBeforeCreation(string relativePath)
    {
        Assert.False(Workshop.ValidateOutput(Path.Combine(_directory, relativePath)).Successful);
    }

    private CertificateOptions Options(string subject) => new()
    {
        Role = CertRole.Root,
        Subject = subject,
        Days = 30,
        OutputPath = Path.Combine(_directory, "root.pfx"),
    };

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void ReviewShowsActualImplicitLeafKeyUsages(int keyType)
    {
        using var console = Console();
        new Workshop(console).Review(Options("CN=Leaf Defaults") with
        {
            Role = CertRole.Leaf,
            KeyType = (KeyType)keyType,
        });
        Assert.Contains("digitalSignature: Digital signature", console.Output);
        Assert.DoesNotContain("Leaf defaults", console.Output);
        if ((KeyType)keyType == KeyType.Rsa)
            Assert.Contains("keyEncipherment: Key encipherment", console.Output);
        else
            Assert.DoesNotContain("keyEncipherment:", console.Output);
    }

    [Fact]
    public void ReviewShowsExplicitKeyUsagesInsteadOfAlgorithmDefaults()
    {
        using var console = Console();
        new Workshop(console).Review(Options("CN=RSA Client") with
        {
            Role = CertRole.Leaf,
            KeyType = KeyType.Rsa,
            Eku = "clientAuth",
            KeyUsage = "digitalSignature",
        });
        Assert.Contains("digitalSignature: Digital signature", console.Output);
        Assert.DoesNotContain("keyEncipherment:", console.Output);
    }

    private static TestConsole Console()
    {
        var console = new TestConsole();
        console.Profile.Width = 200;
        console.Profile.Capabilities.Interactive = true;
        return console;
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AlgorithmMenuDefaultsToMlDsaOnlyWhenAvailableAndCompatible(bool allowMlDsa)
    {
        using var console = Console();
        console.Input.PushKey(ConsoleKey.Enter);
        console.Input.PushKey(ConsoleKey.Enter);
        var options = new Workshop(console).ConfigureKey(new CertificateOptions(), allowMlDsa);
        bool useMlDsa = allowMlDsa && MLDsa.IsSupported;
        Assert.Equal(useMlDsa ? KeyType.MlDsa : KeyType.Ecc, options.KeyType);
        Assert.DoesNotContain("ECDSA (recommended)", console.Output);
        if (useMlDsa) Assert.Contains("ML-DSA (post-quantum, recommended)", console.Output);
        else Assert.DoesNotContain("ML-DSA", console.Output);
    }

    private static void SelectAlgorithm(TestConsole console, int algorithm, bool allowMlDsa = true)
    {
        int index = allowMlDsa && MLDsa.IsSupported
            ? algorithm switch { 0 => 1, 1 => 2, _ => 0 }
            : algorithm;
        Select(console, index);
    }

    private static void Select(TestConsole console, int index)
    {
        for (int i = 0; i < index; i++) console.Input.PushKey(ConsoleKey.DownArrow);
        console.Input.PushKey(ConsoleKey.Enter);
    }

    private static void Enter(TestConsole console, string value) => console.Input.PushTextWithEnter(value);

    private static void PickExternalFile(TestConsole console, string path)
    {
        int listedFiles = new[] { "*.pfx", "*.p12" }.SelectMany(p => Directory.EnumerateFiles(".", p)).Distinct().Count();
        Select(console, listedFiles);
        Enter(console, path);
    }

    public void Dispose()
    {
        foreach (string file in Directory.GetFiles(_directory)) File.Delete(file);
        Directory.Delete(_directory);
    }
}
