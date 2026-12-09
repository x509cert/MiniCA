using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Win32;
using Spectre.Console.Testing;

namespace MiniCa.Tests;

public sealed class CertToolboxTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "minica-tests-" + Guid.NewGuid().ToString("N"));
    private const string Passphrase = "test-only-passphrase";

    public CertToolboxTests() => Directory.CreateDirectory(_directory);

    [Fact]
    public void StartupShowsACompactAsciiBannerAndOnlyTheTestingNotice()
    {
        using var console = Console();
        console.Profile.Width = 80;
        Select(console, 5);

        Assert.Equal(0, new CertToolbox(console).RunLoop());

        string[] lines = console.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(line => line.TrimEnd('\r')).ToArray();
        Assert.Equal(new string(lines[0][0], 80), lines[0]);
        Assert.StartsWith(" __  __", lines[1]);
        Assert.All(lines[1..5], line => Assert.InRange(line.Length, 1, 36));
        Assert.Equal(lines[0], lines[5]);
        Assert.DoesNotContain("CertToolbox", string.Join(" ", lines[..6]));
        string output = string.Join(" ", lines.Select(line => line.Trim()));
        Assert.Contains("Certificate testing toolbox. For testing and educational purposes only. DO NOT use in production", output);
        Assert.DoesNotContain("For experimental use ONLY", output);
        Assert.DoesNotContain("Test certificates, made easy.", output);
        Assert.DoesNotContain("Type /back", output);
        Assert.DoesNotContain("post-quantum", output);
        Assert.Contains("Create a leaf certificate", output);
        Assert.DoesNotContain("Issue a leaf certificate", output);
    }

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
        Enter(console, "");
        Enter(console, "Wizard [cyan] Root");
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
        DeclineStoreImport(console);
        Select(console, 5);

        Assert.Equal(0, new CertToolbox(console).RunLoop());
        using X509Certificate2 cert = Program.LoadIssuer(path, Passphrase);
        Assert.Equal("CN=Wizard [cyan] Root", cert.Subject);
        Assert.Equal(TimeSpan.FromDays(30), cert.NotAfter - cert.NotBefore);
        Assert.True(cert.HasPrivateKey);
        byte[] serial = cert.GetSerialNumber();
        Assert.Equal(16, serial.Length);
        Assert.InRange(serial[^1], (byte)1, (byte)127);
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
        Assert.Contains("Enter a common name after CN=.", console.Output);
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
        if (restrictTls)
        {
            for (int i = 0; i < 3; i++) console.Input.PushKey(ConsoleKey.Backspace);
            Enter(console, "CN=Root Usage Opt In, O=Example");
        }
        else
        {
            Enter(console, "Root Usage Opt In");
        }
        SelectAlgorithm(console, 0);
        Select(console, 0);
        Enter(console, "");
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
        DeclineStoreImport(console);
        Select(console, 5);

        Assert.Equal(0, new CertToolbox(console).RunLoop());
        using X509Certificate2 certificate = Program.LoadIssuer(path, Passphrase);
        Assert.Equal(restrictTls ? "CN=Root Usage Opt In, O=Example" : "CN=Root Usage Opt In", certificate.Subject);
        Assert.Contains(Path.Combine("Certs", "RootUsageOptIn.root.pfx"), console.Output);
        Assert.Equal(TimeSpan.FromDays(730), certificate.NotAfter - certificate.NotBefore);
        Assert.True(certificate.Extensions.OfType<X509BasicConstraintsExtension>().Single().CertificateAuthority);
        Assert.Equal(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign,
            certificate.Extensions.OfType<X509KeyUsageExtension>().Single().KeyUsages);
        if (restrictTls)
            Assert.Equal("1.3.6.1.5.5.7.3.1",
                certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single().EnhancedKeyUsages[0].Value);
        else
            Assert.Empty(certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>());
        Assert.Contains("Root CA EKU restrictions", console.Output);
        if (restrictTls)
        {
            Assert.Contains("CA purpose restriction", console.Output);
            Assert.Contains("Continue with this restriction?", console.Output);
            Assert.DoesNotContain("Accept these KU / EKU notes?", console.Output);
        }
        Assert.Contains("Continue", console.Output);
        Assert.DoesNotContain("Back to CertToolbox", console.Output);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ChainWizardCreatesAValidLocalhostChain(bool newCertsDirectory)
    {
        string directory = newCertsDirectory ? Path.Combine(_directory, "Certs") : _directory;
        using var console = Console();
        Select(console, 3);
        Enter(console, directory);
        Enter(console, "CertToolbox Test");
        Enter(console, "localhost");
        SelectAlgorithm(console, 0);
        Select(console, 0);
        Enter(console, "y");
        Enter(console, Passphrase);
        Enter(console, Passphrase);
        DeclineStoreImport(console, count: 3);
        Select(console, 5);

        Assert.Equal(0, new CertToolbox(console).RunLoop());
        using X509Certificate2 root = Program.LoadIssuer(Path.Combine(directory, "CertToolboxTestRootCA.root.pfx"), Passphrase);
        using X509Certificate2 sub = Program.LoadIssuer(Path.Combine(directory, "CertToolboxTestIssuingCA.intermediate.pfx"), Passphrase);
        using X509Certificate2 leaf = Program.LoadIssuer(Path.Combine(directory, "localhost.leaf.pfx"), Passphrase);
        foreach (X509Certificate2 certificate in new[] { root, sub, leaf })
        {
            byte[] serial = certificate.GetSerialNumber();
            Assert.Equal(16, serial.Length);
            Assert.InRange(serial[^1], (byte)1, (byte)127);
        }
        Assert.Equal(TimeSpan.FromDays(730), root.NotAfter - root.NotBefore);
        Assert.Equal(TimeSpan.FromDays(365), sub.NotAfter - sub.NotBefore);
        Assert.Equal(TimeSpan.FromDays(90), leaf.NotAfter - leaf.NotBefore);
        foreach (string filename in new[] { "CertToolboxTestRootCA.root.cer", "CertToolboxTestIssuingCA.intermediate.cer", "localhost.leaf.cer" })
            Assert.True(File.Exists(Path.Combine(directory, filename)));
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
        Assert.Equal(6, Directory.GetFiles(directory).Length);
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
        Enter(console, "Wizard Issuing CA");
        SelectAlgorithm(console, 0, allowMlDsa: false);
        Select(console, 0);
        Enter(console, "40");
        Enter(console, "");
        Enter(console, "");
        Enter(console, "y");
        Enter(console, "0");
        Enter(console, "https://crl.example.test/issuer.crl");
        Enter(console, subPath);
        Enter(console, "y");
        Enter(console, Passphrase);
        Enter(console, Passphrase);
        DeclineStoreImport(console);

        Select(console, 2);
        PickExternalFile(console, subPath);
        Enter(console, Passphrase);
        Select(console, 0);
        Enter(console, "localhost");
        SelectAlgorithm(console, 1, allowMlDsa: false);
        Select(console, 0);
        Enter(console, "41");
        Enter(console, "30");
        Enter(console, "127.0.0.1");
        Enter(console, "example.test");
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
        DeclineStoreImport(console);
        Select(console, 5);

        Assert.Equal(0, new CertToolbox(console).RunLoop());
        using X509Certificate2 sub = Program.LoadIssuer(subPath, Passphrase);
        using X509Certificate2 leaf = Program.LoadIssuer(leafPath, Passphrase);
        Assert.Equal(TimeSpan.FromDays(40), sub.NotAfter - sub.NotBefore);
        Assert.Equal(TimeSpan.FromDays(30), leaf.NotAfter - leaf.NotBefore);
        Assert.Equal(root.Subject, sub.Issuer);
        Assert.Equal(sub.Subject, leaf.Issuer);
        X509Extension cdp = Assert.Single(sub.Extensions.Cast<X509Extension>(), ext => ext.Oid?.Value == "2.5.29.31");
        Assert.False(cdp.Critical);
        Assert.Equal(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension(["https://crl.example.test/issuer.crl"]).RawData,
            cdp.RawData);
        Assert.Equal(0, sub.Extensions.OfType<X509BasicConstraintsExtension>().Single().PathLengthConstraint);
        Assert.False(leaf.Extensions.OfType<X509BasicConstraintsExtension>().Single().CertificateAuthority);
        Assert.Equal("1.2.840.113549.1.1.1", leaf.PublicKey.Oid.Value);
        Assert.Contains(IPAddress.IPv6Loopback, leaf.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single().EnumerateIPAddresses());
        Assert.Equal(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
            leaf.Extensions.OfType<X509KeyUsageExtension>().Single().KeyUsages);
        Assert.Contains("must not outlive its issuer", console.Output);
        Assert.Contains("valid IPv4 or IPv6", console.Output);
        Assert.Contains("KU / EKU sanity check passed", console.Output);
        Assert.Contains("is an IP address, not a DNS name", console.Output);
        Assert.Contains("Localhost HTTPS preset needs DNS: localhost", console.Output);
        var san = leaf.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single();
        Assert.Equal(["localhost"], san.EnumerateDnsNames());
        Assert.Equal([IPAddress.Loopback, IPAddress.IPv6Loopback], san.EnumerateIPAddresses());
        Assert.DoesNotContain(Passphrase, console.Output);
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    [InlineData("localhost,127.0.0.1")]
    [InlineData("https://localhost")]
    public void InvalidDnsSansAreRejectedBeforeKeyGeneration(string dns)
    {
        CaToolException error = Assert.Throws<CaToolException>(() => Program.CreateCertificate(
            Options("CN=localhost") with
            {
                Role = CertRole.Leaf,
                DnsNames = dns,
                IpAddresses = "127.0.0.1,::1",
                KeyType = KeyType.Rsa,
                KeySize = 1,
            }));
        Assert.Contains(dns.Contains("https:") ? "not a valid DNS name" : "is an IP address, not a DNS name", error.Message);
        Assert.Empty(Directory.GetFiles(_directory));
    }

    [Theory]
    [InlineData("localhost", null, "127.0.0.1,::1", "localhost")]
    [InlineData("localhost", "localhost", "127.0.0.1,::1", "localhost")]
    [InlineData("service.example.test", null, "127.0.0.1", "service.example.test")]
    [InlineData("127.0.0.1", null, "127.0.0.1", null)]
    [InlineData("localhost", "other.example.test", null, "other.example.test")]
    [InlineData("unused", "*.example.test", null, "*.example.test")]
    public void SanInferenceKeepsDnsAndIpIdentitiesSeparate(string cn, string? dns, string? ips, string? expectedDns)
    {
        string path = Path.Combine(_directory, "issuer.pfx");
        using X509Certificate2 issuer = Program.CreateCertificate(Options("CN=SAN Test Root"));
        Program.ExportCertificate(issuer, path, Passphrase);
        using X509Certificate2 leaf = Program.CreateCertificate(Options("CN=" + cn) with
        {
            Role = CertRole.Leaf,
            Days = 10,
            DnsNames = dns,
            IpAddresses = ips,
            IssuerPath = path,
            IssuerPassword = Passphrase,
        });
        var san = leaf.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single();
        Assert.Equal(expectedDns is null ? Array.Empty<string>() : [expectedDns], san.EnumerateDnsNames());
        Assert.Equal(Utils.SplitList(ips).Select(IPAddress.Parse), san.EnumerateIPAddresses());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void IntermediateWizardOffersMultiplePurposesWithoutAdvancedSettings(bool restrictPurposes)
    {
        string rootPath = Path.Combine(_directory, "root.pfx");
        using X509Certificate2 root = Program.CreateCertificate(Options("CN=Existing Root, O=Root Org") with { Days = 100 });
        Program.ExportCertificate(root, rootPath, Passphrase);
        string path = Path.Combine(_directory, "intermediate.pfx");
        using var console = Console();
        Select(console, 1);
        PickExternalFile(console, rootPath);
        Enter(console, Passphrase);
        Enter(console, "existing root");
        Enter(console, "Purpose Restricted CA");
        SelectAlgorithm(console, 0, allowMlDsa: false);
        Select(console, 0);
        Enter(console, "30");
        if (restrictPurposes)
        {
            for (int i = 0; i < 4; i++)
            {
                if (i > 0) console.Input.PushKey(ConsoleKey.DownArrow);
                console.Input.PushKey(ConsoleKey.Spacebar);
            }
        }
        Enter(console, "");
        Enter(console, "");
        if (restrictPurposes) Enter(console, "y");
        Enter(console, "n");
        Enter(console, path);
        Enter(console, "y");
        Enter(console, Passphrase);
        Enter(console, Passphrase);
        DeclineStoreImport(console);
        Select(console, 5);

        Assert.Equal(0, new CertToolbox(console).RunLoop());
        using X509Certificate2 intermediate = Program.LoadIssuer(path, Passphrase);
        Assert.Equal("CN=Purpose Restricted CA", intermediate.Subject);
        Assert.Contains("The intermediate CN must differ from its issuer's CN.", console.Output);
        Assert.True(intermediate.Extensions.OfType<X509BasicConstraintsExtension>().Single().CertificateAuthority);
        Assert.Equal(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign,
            intermediate.Extensions.OfType<X509KeyUsageExtension>().Single().KeyUsages);
        if (restrictPurposes)
        {
            Assert.Equal(CertificateUsage.EkuOids("serverAuth,clientAuth,codeSigning,emailProtection"),
                intermediate.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single()
                    .EnhancedKeyUsages.Cast<Oid>().Select(oid => oid.Value).ToArray());
        }
        else
        {
            Assert.Empty(intermediate.Extensions.OfType<X509EnhancedKeyUsageExtension>());
        }
        Assert.Contains("Intermediate CA EKU restrictions", console.Output);
        Assert.Contains("Time stamping", console.Output);
        Assert.Contains("OCSP response signing", console.Output);
        Assert.Contains("Any extended key usage", console.Output);
        Assert.Contains("Custom OIDs", console.Output);
    }

    [Theory]
    [InlineData(1, "CN=Existing Root", false)]
    [InlineData(1, "CN=existing root, O=Different Org", false)]
    [InlineData(1, "CN=\" Existing Root \", O=Different Org", false)]
    [InlineData(1, "CN=Different Intermediate", true)]
    [InlineData(2, "CN=Existing Root", true)]
    public void IntermediateIssuerCnCollisionsAreRejected(int role, string subject, bool permitted)
    {
        string issuerPath = Path.Combine(_directory, "root.pfx");
        using X509Certificate2 root = Program.CreateCertificate(Options("CN=Existing Root, O=Root Org") with { Days = 100 });
        Program.ExportCertificate(root, issuerPath, Passphrase);
        var options = Options(subject) with
        {
            Role = (CertRole)role,
            IssuerPath = issuerPath,
            IssuerPassword = Passphrase,
        };
        if (permitted)
        {
            using X509Certificate2 certificate = Program.CreateCertificate(options);
            Assert.Equal(root.Subject, certificate.Issuer);
        }
        else
        {
            var error = Assert.Throws<CaToolException>(() => Program.CreateCertificate(options));
            Assert.Contains("The intermediate CN must differ from its issuer's CN.", error.Message);
        }
    }

    [Theory]
    [InlineData(2, "serverAuth", true)]
    [InlineData(2, "serverAuth,clientAuth", true)]
    [InlineData(2, null, true)]
    [InlineData(2, "serverAuth,codeSigning", false)]
    [InlineData(2, "", false)]
    [InlineData(2, "any", false)]
    [InlineData(1, "clientAuth", true)]
    [InlineData(1, "codeSigning", false)]
    [InlineData(1, null, false)]
    public void RestrictedIntermediateOnlyIssuesPermittedEkus(int role, string? eku, bool permitted)
    {
        string rootPath = Path.Combine(_directory, "root.pfx");
        using X509Certificate2 root = Program.CreateCertificate(Options("CN=Root") with { Days = 100 });
        Program.ExportCertificate(root, rootPath, Passphrase);
        string issuerPath = Path.Combine(_directory, "issuer.pfx");
        using X509Certificate2 issuer = Program.CreateCertificate(Options("CN=Restricted Intermediate") with
        {
            Role = CertRole.Subordinate,
            Days = 60,
            Eku = "serverAuth,clientAuth",
            IssuerPath = rootPath,
            IssuerPassword = Passphrase,
        });
        Program.ExportCertificate(issuer, issuerPath, Passphrase);
        var child = Options("CN=Child") with
        {
            Role = (CertRole)role,
            Eku = eku,
            IssuerPath = issuerPath,
            IssuerPassword = Passphrase,
        };
        if (permitted)
        {
            using X509Certificate2 certificate = Program.CreateCertificate(child);
            Assert.Equal(issuer.Subject, certificate.Issuer);
        }
        else
        {
            var error = Assert.Throws<CaToolException>(() => Program.CreateCertificate(child));
            Assert.Contains("Issuer EKU restrictions", error.Message);
        }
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
        Assert.Equal(0, new CertToolbox(console).RunLoop());
        Assert.Contains(wrongPassword ? "could not open issuer PFX" : "permits leaf certificates only", console.Output);
        Assert.Equal(2, Directory.GetFiles(_directory).Length);
    }

    [Theory]
    [InlineData(false, X509KeyUsageFlags.DigitalSignature, false, "CA certificate")]
    [InlineData(true, X509KeyUsageFlags.CrlSign, false, "key usage")]
    [InlineData(true, X509KeyUsageFlags.KeyCertSign, true, "path length")]
    public void SharedSignerRejectsIneligibleIssuers(bool isCa, X509KeyUsageFlags usage, bool leafSigningOnly, string reason)
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var request = new CertificateRequest("CN=Test Issuer", key, HashAlgorithmName.SHA384);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(isCa, leafSigningOnly, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(usage, true));
        var now = DateTimeOffset.UtcNow;
        using X509Certificate2 issuer = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(60));
        string issuerPath = Path.Combine(_directory, "issuer.pfx");
        Program.ExportCertificate(issuer, issuerPath, Passphrase);

        var child = Options("CN=Child") with
        {
            Role = leafSigningOnly ? CertRole.Subordinate : CertRole.Leaf,
            IssuerPath = issuerPath,
            IssuerPassword = Passphrase,
        };
        var error = Assert.Throws<CaToolException>(() => Program.CreateCertificate(child));
        Assert.Contains(reason, error.Message);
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
        Enter(console, "Replacement");
        SelectAlgorithm(console, 0);
        Select(console, 0);
        Enter(console, "30");
        Enter(console, "n");
        Enter(console, "n");
        Enter(console, path);
        Enter(console, "y");
        Enter(console, "n");
        Select(console, 5);

        Assert.Equal(0, new CertToolbox(console).RunLoop());
        Assert.Equal("existing private key", File.ReadAllText(path));
        Assert.Equal("existing certificate", File.ReadAllText(cer));
        Assert.DoesNotContain("Passphrase to protect", console.Output);
    }

    [Fact]
    public void BackFromAPromptReturnsToTheMenuWithoutWriting()
    {
        using var console = Console();
        Select(console, 0);
        for (int i = 0; i < 3; i++) console.Input.PushKey(ConsoleKey.Backspace);
        Enter(console, "/back");
        Select(console, 5);
        Assert.Equal(0, new CertToolbox(console).RunLoop());
        Assert.Contains("Cancelled", console.Output);
        Assert.Empty(Directory.GetFiles(_directory));
    }

    [Theory]
    [InlineData(80)]
    [InlineData(200)]
    public void InspectorDisplaysLiteralMarkupAndCertificateDetailsInOneBox(int width)
    {
        using var console = Console();
        console.Profile.Width = width;
        console.Profile.Capabilities.Unicode = true;
        using X509Certificate2 certificate = Program.CreateCertificate(Options("CN=Literal [red] text"));
        new CertToolbox(console).ShowCertificate(certificate, Path.Combine(_directory, "literal.cer"));
        Assert.Contains("CN=Literal [red] text", console.Output);
        Assert.Contains("Within validity period", console.Output);
        Assert.Contains("Keys & fingerprints", console.Output);
        Assert.Contains("Basic Constraints", console.Output);
        Assert.Contains("(critical)", console.Output);
        foreach (X509Extension extension in certificate.Extensions)
        {
            string oidLabel = $"[{extension.Oid?.Value}]";
            Assert.DoesNotContain(oidLabel, console.Output);
            var dump = new StringBuilder();
            Program.AppendExtension(dump, extension);
            Assert.Contains(oidLabel, dump.ToString());
        }
        Assert.Contains(certificate.SerialNumber, console.Output);
        Assert.Contains("Inspection does not verify trust, signatures, or revocation.", console.Output);
        string[] lines = console.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(line => line.TrimEnd('\r')).ToArray();
        Assert.Single(lines, line => line.Contains('\u256d'));
        Assert.StartsWith("\u256d", lines[0]);
        Assert.EndsWith("\u256f", lines[^1]);
        foreach (string line in lines[1..^1])
        {
            Assert.StartsWith("\u2502", line);
            Assert.EndsWith("\u2502", line);
        }
        string[] fields = ["File", "Subject", "Issuer", "Self-issued", "Serial", "Version",
            "Valid from (UTC)", "Valid until (UTC)", "Public key", "Signature", "Private key",
            "SHA-256", "SHA-1", "Extension", "2.5.29.19", "2.5.29.15", "2.5.29.14"];
        int[] valueColumns = fields.Select(field =>
        {
            string line = Assert.Single(lines, line => line.TrimStart('\u2502', ' ').StartsWith(field + " ", StringComparison.Ordinal));
            int column = line.IndexOf(field, StringComparison.Ordinal) + field.Length;
            while (char.IsWhiteSpace(line[column])) column++;
            return column;
        }).ToArray();
        Assert.All(valueColumns, column => Assert.Equal(valueColumns[0], column));
    }

    [Theory]
    [MemberData(nameof(SupportedAlgorithms))]
    public void InspectorShowsEncodedPublicKeySizeAfterItsType(int algorithm)
    {
        using var console = Console();
        using X509Certificate2 certificate = Program.CreateCertificate(Options("CN=Public Key Size") with
        {
            KeyType = algorithm switch { 0 => KeyType.Ecc, 1 => KeyType.Rsa, _ => KeyType.MlDsa },
            KeySize = 2048,
            MlDsaLevel = 87,
        });
        new CertToolbox(console).ShowCertificate(certificate, Path.Combine(_directory, "public-key.cer"));
        int bytes = algorithm switch { 0 => 97, 1 => 270, _ => 2592 };
        Assert.Contains($"{Program.DescribePublicKey(certificate)} ({bytes} bytes)", console.Output);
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
        int listedFiles = CertToolbox.CertificateFileChoices("*.cer", "*.crt", "*.pem", "*.pfx", "*.p12").Length;
        Select(console, listedFiles);
        Enter(console, path);
        if (pfx) Enter(console, Passphrase);
        Select(console, 5);
        Assert.Equal(0, new CertToolbox(console).RunLoop());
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
        Assert.Throws<CaToolException>(() => CertToolbox.ValidateDestinations([leaf]));
        Assert.Throws<CaToolException>(() => CertToolbox.ValidateDestinations([root, leaf]));
        var subordinate = root with
        {
            Role = CertRole.Subordinate,
            IssuerPath = root.OutputPath,
            OutputPath = Path.Combine(_directory, "sub.pfx"),
        };
        CertToolbox.ValidateDestinations([root, subordinate]);
    }

    [Theory]
    [InlineData("", "certificate.cer")]
    [InlineData("missing", "certificate.pfx")]
    public void InvalidOutputPathsAreRejectedBeforeCreation(string directory, string filename)
    {
        Assert.False(CertToolbox.ValidateOutput(Path.Combine(_directory, directory, filename)).Successful);
    }

    [Theory]
    [InlineData(0, "CN=My Test CA, O=Example", "MyTestCA.root.pfx")]
    [InlineData(1, "O=Example, CN=My Test CA", "MyTestCA.intermediate.pfx")]
    [InlineData(2, "CN=www.example.test", "www.example.test.leaf.pfx")]
    [InlineData(0, "CN=\"Test, Root CA\", O=Example", "Test,RootCA.root.pfx")]
    [InlineData(2, "CN=../Test Name", ".._TestName.leaf.pfx")]
    [InlineData(0, "CN=CN-My Test CA", "MyTestCA.root.pfx")]
    [InlineData(1, "CN=cn-My Test CA", "MyTestCA.intermediate.pfx")]
    [InlineData(2, "CN=CN-www.example.test", "www.example.test.leaf.pfx")]
    [InlineData(2, "CN=Test CN-Name", "TestCN-Name.leaf.pfx")]
    public void DefaultFilenamesUseTheCommonNameAndCertificateRole(int role, string subject, string filename)
    {
        Assert.Equal(Path.Combine("Certs", filename), Program.DefaultOut((CertRole)role, subject));
    }

    [Fact]
    public void MissingCommonNameRequiresAnExplicitOutputPath()
    {
        Assert.Throws<CaToolException>(() => Program.DefaultOut(CertRole.Root, "O=Example"));
    }

    [Fact]
    public void PrefixOnlyCommonNameRequiresAnExplicitOutputPath()
    {
        Assert.Throws<CaToolException>(() => Program.DefaultOut(CertRole.Root, "CN=CN-"));
    }

    [Fact]
    public void ExportCreatesCertsDirectoryAndPreservesCertificateAndPrivateKey()
    {
        string directory = Path.Combine(_directory, "Certs");
        string path = Path.Combine(directory, "root.pfx");
        Assert.True(CertToolbox.ValidateOutput(path).Successful);
        Assert.False(Directory.Exists(directory));
        using X509Certificate2 certificate = Program.CreateCertificate(Options("CN=Certs Output"));

        CertificateFiles files = Program.ExportCertificate(certificate, path, Passphrase);

        Assert.Equal(path, files.PfxPath);
        using X509Certificate2 privateCertificate = Program.LoadIssuer(files.PfxPath, Passphrase);
        using X509Certificate2 publicCertificate = X509CertificateLoader.LoadCertificateFromFile(files.CerPath);
        Assert.True(privateCertificate.HasPrivateKey);
        Assert.False(publicCertificate.HasPrivateKey);
        Assert.Equal(certificate.RawData, privateCertificate.RawData);
        Assert.Equal(certificate.RawData, publicCertificate.RawData);
        Assert.Equal(2, Directory.GetFiles(directory).Length);
    }

    [Fact]
    public void ExportRejectsCerAsPrivateKeyPathWithoutChangingEitherFile()
    {
        string pfx = Path.Combine(_directory, "existing.pfx");
        string cer = Path.ChangeExtension(pfx, ".cer");
        File.WriteAllText(pfx, "original key file");
        File.WriteAllText(cer, "original public file");
        using X509Certificate2 cert = Program.CreateCertificate(Options("CN=New Root"));

        Assert.Throws<CaToolException>(() => Program.ExportCertificate(cert, cer, Passphrase));
        Assert.Equal("original key file", File.ReadAllText(pfx));
        Assert.Equal("original public file", File.ReadAllText(cer));
    }

    [Fact]
    public void ExportRejectsInvalidCerDestinationBeforeWritingPfx()
    {
        string pfx = Path.Combine(_directory, "existing.p12");
        File.WriteAllText(pfx, "original key file");
        Directory.CreateDirectory(Path.ChangeExtension(pfx, ".cer"));
        using X509Certificate2 cert = Program.CreateCertificate(Options("CN=New Root"));

        Assert.Throws<CaToolException>(() => Program.ExportCertificate(cert, pfx, Passphrase));
        Assert.Equal("original key file", File.ReadAllText(pfx));
    }

    [Theory]
    [InlineData(".pfx")]
    [InlineData(".cer")]
    public void ExportDoesNotOverwriteTheSigningFile(string issuerExtension)
    {
        string pfx = Path.Combine(_directory, "existing.pfx");
        string issuerPath = Path.ChangeExtension(pfx, issuerExtension);
        File.WriteAllText(issuerPath, "original issuer file");
        using X509Certificate2 cert = Program.CreateCertificate(Options("CN=New Root"));

        Assert.Throws<CaToolException>(() => Program.ExportCertificate(cert, pfx, Passphrase, issuerPath));
        Assert.Equal("original issuer file", File.ReadAllText(issuerPath));
        Assert.Single(Directory.EnumerateFiles(_directory));
    }

    [Fact]
    public void CertsDirectoryCannotBeAFile()
    {
        string path = Path.Combine(_directory, "Certs");
        File.WriteAllText(path, "existing file");
        Assert.False(CertToolbox.ValidateOutput(Path.Combine(path, "root.pfx")).Successful);
        Assert.Equal("existing file", File.ReadAllText(path));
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
        new CertToolbox(console).Review(Options("CN=Leaf Defaults") with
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
        new CertToolbox(console).Review(Options("CN=RSA Client") with
        {
            Role = CertRole.Leaf,
            KeyType = KeyType.Rsa,
            Eku = "clientAuth",
            KeyUsage = "digitalSignature",
        });
        Assert.Contains("digitalSignature: Digital signature", console.Output);
        Assert.DoesNotContain("keyEncipherment:", console.Output);
    }

    [Theory]
    [InlineData(".pfx")]
    [InlineData(".p12")]
    public void SigningFilePickerShowsCreationDateAndReturnsTheOriginalPath(string extension)
    {
        string filename = "minica-picker-[cyan]-" + Guid.NewGuid().ToString("N") + extension;
        string path = Path.Combine(Environment.CurrentDirectory, filename);
        using (File.Open(path, FileMode.CreateNew)) { }
        try
        {
            DateTime created = File.GetCreationTimeUtc(path);
            using var console = Console();
            Select(console, 0);

            string selected = new CertToolbox(console).PickFile("Choose an issuer PFX", filename);

            Assert.Equal(path, Path.GetFullPath(selected));
            Assert.True(File.Exists(selected));
            Assert.Contains($"{filename} (file created {created:u})", console.Output);
            Assert.DoesNotContain("Issuer passphrase", console.Output);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Theory]
    [InlineData(0, 0, "Root", false)]
    [InlineData(0, 1, "Root", false)]
    [InlineData(1, 0, "CA", false)]
    [InlineData(1, 1, "CA", false)]
    [InlineData(2, 0, "My", true)]
    [InlineData(2, 1, "My", true)]
    public void StoreImportSuggestsTheCorrectStoreAndHonorsScope(int role, int scope, string storeName, bool privateKey)
    {
        using var console = Console();
        Enter(console, "y");
        Select(console, scope);
        Select(console, 0);
        if (privateKey) Select(console, 0);
        var files = new CertificateFiles("created.pfx", "created.cer");
        bool imported = false;
        var toolbox = new CertToolbox(console, (actualFiles, password, location, name, includeKey) =>
        {
            imported = true;
            Assert.Equal(files, actualFiles);
            Assert.Equal(Passphrase, password);
            Assert.Equal(scope == 0 ? StoreLocation.CurrentUser : StoreLocation.LocalMachine, location);
            Assert.Equal(storeName, name);
            Assert.Equal(privateKey, includeKey);
        });

        toolbox.OfferStoreImport(files, (CertRole)role, Passphrase);

        Assert.True(imported);
        Assert.Contains("Certificate installed", console.Output);
        Assert.Contains("Trusted Root Certification Authorities", console.Output);
        Assert.Contains("Intermediate Certification Authorities", console.Output);
        Assert.Contains("Trusted People", console.Output);
        Assert.Contains("Trusted Publishers", console.Output);
        Assert.Contains("Web Hosting", console.Output);
        Assert.DoesNotContain(Passphrase, console.Output);
    }

    [Fact]
    public void StoreImportDefaultsToNo()
    {
        using var console = Console();
        Enter(console, "");
        var toolbox = new CertToolbox(console, (_, _, _, _, _) => Assert.Fail("Installation should not run."));

        toolbox.OfferStoreImport(new CertificateFiles("created.pfx", "created.cer"), CertRole.Root, Passphrase);

        Assert.DoesNotContain("Windows store scope", console.Output);
        Assert.DoesNotContain("Certificate installed", console.Output);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void StoreImportCanBeSkippedBeforeAnyChanges(int stage)
    {
        using var console = Console();
        Enter(console, "y");
        Select(console, stage == 0 ? 2 : 0);
        if (stage > 0) Select(console, stage == 1 ? 6 : 0);
        if (stage > 1) Select(console, 2);
        var toolbox = new CertToolbox(console, (_, _, _, _, _) => Assert.Fail("Installation should not run."));

        toolbox.OfferStoreImport(new CertificateFiles("created.pfx", "created.cer"), CertRole.Leaf, Passphrase);

        Assert.DoesNotContain("Certificate installed", console.Output);
    }

    [Fact]
    public void LeafStoreImportCanInstallOnlyThePublicCertificate()
    {
        using var console = Console();
        Enter(console, "y");
        Select(console, 0);
        Select(console, 0);
        Select(console, 1);
        bool imported = false;
        var toolbox = new CertToolbox(console, (_, _, _, name, includeKey) =>
        {
            imported = true;
            Assert.Equal("My", name);
            Assert.False(includeKey);
        });

        toolbox.OfferStoreImport(new CertificateFiles("created.pfx", "created.cer"), CertRole.Leaf, Passphrase);

        Assert.True(imported);
        Assert.Contains("Public certificate only.", console.Output);
    }

    [Fact]
    public void CaStoreImportCanChoosePersonalForItsPrivateKey()
    {
        using var console = Console();
        Enter(console, "y");
        Select(console, 0);
        Select(console, 1);
        Select(console, 0);
        bool imported = false;
        var toolbox = new CertToolbox(console, (_, _, _, name, includeKey) =>
        {
            imported = true;
            Assert.Equal("My", name);
            Assert.True(includeKey);
        });

        toolbox.OfferStoreImport(new CertificateFiles("created.pfx", "created.cer"), CertRole.Root, Passphrase);

        Assert.True(imported);
    }

    [Fact]
    public void StoreImportFailureIsReportedWithoutDeletingTheSavedFiles()
    {
        var files = new CertificateFiles(Path.Combine(_directory, "saved.pfx"), Path.Combine(_directory, "saved.cer"));
        File.WriteAllText(files.PfxPath, "saved pfx");
        File.WriteAllText(files.CerPath, "saved cer");
        using var console = Console();
        Enter(console, "y");
        Select(console, 1);
        Select(console, 0);
        var toolbox = new CertToolbox(console, (_, _, _, _, _) => throw new UnauthorizedAccessException("Access denied."));

        toolbox.OfferStoreImport(files, CertRole.Root, Passphrase);

        Assert.Contains("Certificate installation failed", console.Output);
        Assert.Contains("LocalMachine\\Root", console.Output);
        Assert.Contains("Access denied.", console.Output);
        Assert.DoesNotContain("Certificate installed", console.Output);
        Assert.Equal("saved pfx", File.ReadAllText(files.PfxPath));
        Assert.Equal("saved cer", File.ReadAllText(files.CerPath));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void WindowsStoreImportPersistsOnlyTheRequestedMaterial(bool includePrivateKey)
    {
        var files = new CertificateFiles(Path.Combine(_directory, "import.pfx"), Path.Combine(_directory, "import.cer"));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Throws<PlatformNotSupportedException>(() =>
                CertToolbox.ImportToStore(files, Passphrase, StoreLocation.CurrentUser, "My", includePrivateKey));
            return;
        }
        using X509Certificate2 certificate = Program.CreateCertificate(Options("CN=Temporary Store Test"));
        files = Program.ExportCertificate(certificate, files.PfxPath, Passphrase);
        if (!includePrivateKey) files = files with { PfxPath = Path.Combine(_directory, "not-present.pfx") };
        string storeName = "MiniCa.Tests." + Guid.NewGuid().ToString("N");
        using var store = new X509Store(storeName, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        store.Close();
        try
        {
            CertToolbox.ImportToStore(files, Passphrase, StoreLocation.CurrentUser, storeName, includePrivateKey);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            using X509Certificate2 installed = Assert.Single(store.Certificates.Cast<X509Certificate2>());
            Assert.Equal(certificate.RawData, installed.RawData);
            Assert.Equal(includePrivateKey, installed.HasPrivateKey);
            if (includePrivateKey)
            {
                byte[] data = Encoding.UTF8.GetBytes("persistent Windows key");
                using ECDsa? key = installed.GetECDsaPrivateKey();
                using ECDsa? publicKey = certificate.GetECDsaPublicKey();
                Assert.NotNull(key);
                Assert.NotNull(publicKey);
                byte[] signature = key.SignData(data, HashAlgorithmName.SHA256);
                Assert.True(publicKey.VerifyData(data, signature, HashAlgorithmName.SHA256));
            }
        }
        finally
        {
            try
            {
                store.Close();
                store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
                foreach (X509Certificate2 installed in store.Certificates)
                {
                    using (installed)
                    {
                        store.Remove(installed);
                        using ECDsa? key = installed.GetECDsaPrivateKey();
                        if (key is ECDsaCng cng) cng.Key.Delete();
                    }
                }
            }
            finally
            {
                store.Close();
                Registry.CurrentUser.DeleteSubKeyTree(@"Software\Microsoft\SystemCertificates\" + storeName,
                    throwOnMissingSubKey: false);
            }
        }
    }

    [Fact]
    public void WindowsStoreImportRejectsPrivateKeysInTrustStores()
    {
        var files = new CertificateFiles("not-read.pfx", "not-read.cer");
        if (!OperatingSystem.IsWindows())
        {
            Assert.Throws<PlatformNotSupportedException>(() =>
                CertToolbox.ImportToStore(files, Passphrase, StoreLocation.CurrentUser, "Root", includePrivateKey: true));
            return;
        }
        foreach (string storeName in new[] { "Root", "CA", "TrustedPeople", "TrustedPublisher" })
            Assert.Throws<CaToolException>(() =>
                CertToolbox.ImportToStore(files, Passphrase, StoreLocation.CurrentUser, storeName, includePrivateKey: true));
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
        var options = new CertToolbox(console).ConfigureKey(new CertificateOptions(), allowMlDsa);
        bool useMlDsa = allowMlDsa && MLDsa.IsSupported;
        Assert.Equal(useMlDsa ? KeyType.MlDsa : KeyType.Ecc, options.KeyType);
        if (!useMlDsa) Assert.Equal("nistP384", options.Curve);
        Assert.DoesNotContain("ECDSA (recommended)", console.Output);
        if (useMlDsa) Assert.Contains("ML-DSA (post-quantum, recommended)", console.Output);
        else Assert.DoesNotContain("ML-DSA", console.Output);
    }

    [Fact]
    public void DeprecatedP256RemainsSelectableAndCreatesAValidKey()
    {
        using var console = Console();
        SelectAlgorithm(console, 0, allowMlDsa: false);
        Select(console, 1);
        var options = new CertToolbox(console).ConfigureKey(Options("CN=P256 Compatibility"), allowMlDsa: false);

        Assert.Contains("nistP256 (deprecated)", console.Output);
        Assert.Equal("nistP256", options.Curve);
        using X509Certificate2 certificate = Program.CreateCertificate(options);
        using ECDsa? key = certificate.GetECDsaPublicKey();
        Assert.NotNull(key);
        Assert.Equal(256, key.KeySize);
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

    private static void DeclineStoreImport(TestConsole console, int count = 1)
    {
        if (OperatingSystem.IsWindows())
            for (int i = 0; i < count; i++) Enter(console, "n");
    }

    private static void PickExternalFile(TestConsole console, string path)
    {
        int listedFiles = CertToolbox.CertificateFileChoices("*.pfx", "*.p12").Length;
        Select(console, listedFiles);
        Enter(console, path);
    }

    public void Dispose()
    {
        Directory.Delete(_directory, recursive: true);
    }
}
