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
        Select(console, 9);

        Assert.Equal(0, new CertToolbox(console).RunLoop());

        string[] lines = console.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(line => line.TrimEnd('\r')).ToArray();
        Assert.Equal(new string(lines[0][0], 80), lines[0]);
        Assert.StartsWith(" __  __", lines[1]);
        Assert.All(lines[1..6], line => Assert.InRange(line.Length, 1, 36));
        Assert.Equal("by Michael Howard (Post Quantum Cryptography), Azure Security, Microsoft Corp.", lines[6]);
        Assert.StartsWith("Version 1.00 (compiled ", lines[7]);
        Assert.Contains(CertToolbox.BuildTimestamp, lines[7]);
        Assert.NotEqual("unknown", CertToolbox.BuildTimestamp);
        Assert.Equal(lines[0], lines[8]);
        Assert.DoesNotContain("CertToolbox", string.Join(" ", lines[..9]));
        string output = string.Join(" ", lines.Select(line => line.Trim()));
        Assert.Contains("Certificate testing toolbox. For testing and educational purposes only. DO NOT use in production", output);
        Assert.DoesNotContain("For experimental use ONLY", output);
        Assert.DoesNotContain("Test certificates, made easy.", output);
        Assert.DoesNotContain("Type /back", output);
        Assert.DoesNotContain("post-quantum", output);
        Assert.Contains("Create a leaf certificate", output);
        Assert.Contains("Start an HTTPS test server", output);
        Assert.DoesNotContain("Issue a leaf certificate", output);
    }

    public static IEnumerable<object[]> SupportedAlgorithms()
    {
        yield return [0];
        yield return [1];
        if (MLDsa.IsSupported) yield return [2];
    }

    [Theory]
    [InlineData(false, false, false)]
    [InlineData(true, false, false)]
    [InlineData(false, true, false)]
    [InlineData(false, false, true)]
    public void HttpsServerMenuStartsAndStopsOrRejectsACa(bool selectCa, bool mlDsa, bool trusted)
    {
        if (mlDsa && !MLDsa.IsSupported) return;
        string issuerPath = Path.Combine(_directory, "root.pfx");
        using X509Certificate2 root = Program.CreateCertificate(Options("CN=HTTPS Test Root"));
        Program.ExportCertificate(root, issuerPath, Passphrase);
        string path = issuerPath;
        string selectedHash = root.GetCertHashString(HashAlgorithmName.SHA256);
        if (!selectCa)
        {
            path = Path.Combine(_directory, "localhost.leaf.pfx");
            using X509Certificate2 leaf = Program.CreateCertificate(Options("CN=localhost") with
            {
                Role = CertRole.Leaf,
                Days = 5,
                IssuerPath = issuerPath,
                IssuerPassword = Passphrase,
                Eku = "serverAuth,clientAuth",
                KeyType = mlDsa ? KeyType.MlDsa : KeyType.Ecc,
            });
            selectedHash = leaf.GetCertHashString(HashAlgorithmName.SHA256);
            Program.ExportCertificate(leaf, path, Passphrase);
        }

        using var console = Console();
        Select(console, 6);
        PickExternalFile(console, path);
        Enter(console, Passphrase);
        if (!selectCa)
        {
            if (OperatingSystem.IsWindows()) Select(console, 0); // Keep the PFX instance.
            Enter(console, "65536");
            Enter(console, "0");
            Enter(console, "");
        }
        Select(console, 9);

        int trustChecks = 0;
        var toolbox = new CertToolbox(console, evaluateTrust: certificate =>
        {
            Assert.Equal("CN=localhost", certificate.Subject);
            trustChecks++;
            return new CertificateTrustResult(trusted, trusted ? "Trusted by OS trust store" : "incomplete chain");
        });
        Assert.Equal(0, toolbox.RunLoop());
        Assert.Equal(selectCa ? 0 : 1, trustChecks);
        Assert.DoesNotContain(Passphrase, console.Output);
        if (selectCa)
        {
            Assert.Contains("Choose a leaf server certificate", console.Output);
            Assert.DoesNotContain("HTTPS test server running", console.Output);
        }
        else
        {
            Assert.Contains("Enter a port from 0 to 65535.", console.Output);
            Assert.Contains("HTTPS test server running", console.Output);
            Assert.Contains("https://127.0.0.1:", console.Output);
            Assert.Contains("https://localhost:", console.Output);
            var address = System.Text.RegularExpressions.Regex.Match(console.Output, @"https://127\.0\.0\.1:(\d+)/");
            Assert.True(address.Success);
            string command = $"openssl s_client -connect 127.0.0.1:{address.Groups[1].Value} -servername localhost -showcerts{(mlDsa ? " -tls1_3" : "")}";
            int panelStart = console.Output.IndexOf("HTTPS test server running", StringComparison.Ordinal);
            int panelEnd = console.Output.IndexOf("Loopback only.", panelStart, StringComparison.Ordinal);
            string panel = console.Output[panelStart..panelEnd];
            Assert.Contains(command, panel);
            Assert.Contains($"curl.exe --ssl-no-revoke https://localhost:{address.Groups[1].Value}/", panel);
            Assert.DoesNotContain("OpenSSL note", panel);
            int certificateRow = panel.IndexOf("Certificate", StringComparison.Ordinal);
            int trustRow = panel.IndexOf("Root-store trust", StringComparison.Ordinal);
            int kuRow = panel.IndexOf("Key usage", StringComparison.Ordinal);
            int ekuRow = panel.IndexOf("EKU", StringComparison.Ordinal);
            Assert.True(certificateRow >= 0 && certificateRow < trustRow && trustRow < kuRow && kuRow < ekuRow);
            Assert.Contains("digitalSignature: Digital signature", panel);
            Assert.Contains(CertificateUsage.ServerAuthOid, panel);
            Assert.Contains(CertificateUsage.ClientAuthOid, panel);
            Assert.Contains("revocation not checked", panel);
            Assert.Contains(trusted ? "Trusted by OS trust store" : "Not trusted", panel);
            if (!trusted)
                Assert.Contains("incomplete chain", panel);
            int outlineStart = panel.IndexOf("Certificate chain (OS-resolved, root to leaf)", StringComparison.Ordinal);
            Assert.True(outlineStart >= 0);
            string outline = panel[outlineStart..];
            Assert.Contains("CN: localhost", outline);
            Assert.Contains(mlDsa ? "Key: ML-DSA-" : "Key: ECDSA", outline);
            Assert.Contains(selectedHash, outline);
            Assert.Contains("KU: digitalSignature", outline);
            Assert.Contains("EKU: serverAuth", outline);
            Assert.Contains("clientAuth", outline);
            Assert.Contains(trusted ? "Trusted by OS trust store" : "Not trusted", outline);
            if (trusted)
                Assert.Contains("Stores:", outline);
            Assert.DoesNotContain("Handshake diagnostic only", console.Output);
            Assert.Contains("PFX file (DefaultKeySet)", panel);
            Assert.Contains(OperatingSystem.IsWindows() ? "CNG IsEphemeral" : "CNG private-key details", panel);
            Assert.Contains("Press Enter to stop", console.Output);
            Assert.DoesNotContain("Operation failed", console.Output);
            if (mlDsa)
            {
                Assert.Contains("ML-DSA requires TLS 1.3", console.Output);
                Assert.Contains("ML-DSA-capable OpenSSL build (3.5+)", console.Output);
            }
        }
    }

    [Fact]
    public void HttpsServerPassphraseEscapeReturnsToFileSelection()
    {
        string path = Path.Combine(_directory, "server.pfx");
        File.WriteAllBytes(path, []);
        using var console = Console();
        Select(console, 6);
        PickExternalFile(console, path);
        console.Input.PushKey(ConsoleKey.Escape);
        console.Input.PushKey(ConsoleKey.Escape);
        Select(console, 9);

        Assert.Equal(0, new CertToolbox(console).RunLoop());
        Assert.Equal(2, console.Output.Split("Choose a leaf server authentication PFX").Length - 1);
        Assert.DoesNotContain("Operation failed", console.Output);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task HttpsServerUsesTheStoredKeyAndReportsItsActualSource(bool mlDsa)
    {
        if (!OperatingSystem.IsWindows() || (mlDsa && !MLDsa.IsSupported)) return;
        using X509Certificate2 root = Program.CreateCertificate(Options("CN=Store HTTPS Test Root"));
        string issuerPath = Path.Combine(_directory, "issuer.pfx");
        Program.ExportCertificate(root, issuerPath, Passphrase);
        using X509Certificate2 leaf = Program.CreateCertificate(Options("CN=localhost") with
        {
            Role = CertRole.Leaf,
            IssuerPath = issuerPath,
            IssuerPassword = Passphrase,
            Eku = "serverAuth",
            IpAddresses = "127.0.0.1",
            KeyType = mlDsa ? KeyType.MlDsa : KeyType.Ecc,
        });
        CertificateFiles files = Program.ExportCertificate(leaf, Path.Combine(_directory, "server.pfx"), Passphrase);
        string storeName = "MiniCa.Tests." + Guid.NewGuid().ToString("N");
        using (var store = new X509Store(storeName, StoreLocation.CurrentUser))
            store.Open(OpenFlags.ReadWrite);
        try
        {
            WindowsCertificateStore.ImportToStore(files, Passphrase, StoreLocation.CurrentUser, storeName, includePrivateKey: true);
            using X509Certificate2 installed = WindowsCertificateStore.LoadMatchingCertificate(leaf, StoreLocation.CurrentUser, storeName);
            IReadOnlyList<(string Label, string Value)> keyDetails = HttpsTestServer.DescribePrivateKey(installed);
            string keyName = Assert.Single(keyDetails, item => item.Label == "CNG key name").Value;
            Assert.Contains(("CNG IsEphemeral", "No"), keyDetails);

            using var console = Console();
            PickExternalFile(console, files.PfxPath);
            Enter(console, Passphrase);
            Select(console, 1); // Matching Windows store certificate.
            Select(console, 0); // CurrentUser.
            Select(console, 2); // Custom store.
            Enter(console, storeName);
            Enter(console, "0");
            Task running = new CertToolbox(console).StartHttpsServerAsync();
            try
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                while (!console.Output.Contains("HTTPS test server running", StringComparison.Ordinal))
                {
                    if (running.IsCompleted) await running;
                    await Task.Delay(20, timeout.Token);
                }
                Assert.Contains($@"Cert:\CurrentUser\{storeName}", console.Output);
                Assert.Contains(installed.Thumbprint, console.Output);
                Assert.Contains(keyName, console.Output);
                Assert.DoesNotContain("PFX file (DefaultKeySet)", console.Output);
                if (!mlDsa)
                {
                    var address = System.Text.RegularExpressions.Regex.Match(console.Output, @"https://127\.0\.0\.1:\d+/");
                    Assert.True(address.Success);
                    using var handler = new HttpClientHandler
                    {
                        UseProxy = false,
                        ServerCertificateCustomValidationCallback = (_, certificate, _, errors) =>
                            certificate is not null && certificate.RawData.AsSpan().SequenceEqual(leaf.RawData) &&
                            (errors & ~System.Net.Security.SslPolicyErrors.RemoteCertificateChainErrors) == System.Net.Security.SslPolicyErrors.None,
                    };
                    using var client = new HttpClient(handler);
                    using HttpResponseMessage response = await client.GetAsync(address.Value, timeout.Token);
                    Assert.Equal(HttpStatusCode.OK, response.StatusCode);
                }
            }
            finally
            {
                console.Input.PushKey(ConsoleKey.Enter);
                await running.WaitAsync(TimeSpan.FromSeconds(5));
            }
        }
        finally
        {
            RemoveTemporaryStore(storeName);
        }
    }

    [Theory]
    [MemberData(nameof(SupportedAlgorithms))]
    public void RootCreationRetriesInvalidInputAndProtectsTheKey(int algorithm)
    {
        using var console = Console();
        Select(console, 0);
        Enter(console, "");
        Enter(console, "Test [cyan] Root");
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
        Select(console, 9);

        Assert.Equal(0, new CertToolbox(console).RunLoop());
        using X509Certificate2 cert = Program.LoadIssuer(path, Passphrase);
        Assert.Equal("CN=Test [cyan] Root", cert.Subject);
        Assert.Equal(TimeSpan.FromDays(30), cert.NotAfter.ToUniversalTime() - cert.NotBefore.ToUniversalTime());
        Assert.True(cert.HasPrivateKey);
        byte[] serial = cert.GetSerialNumber();
        Assert.Equal(16, serial.Length);
        Assert.InRange(serial[^1], (byte)1, (byte)127);
        Assert.Equal(algorithm switch
        {
            0 => "1.2.840.10045.2.1",
            1 => "1.2.840.113549.1.1.1",
            _ => "2.16.840.1.101.3.4.3.19",
        }, cert.PublicKey.Oid.Value);
        Assert.True(cert.Extensions.OfType<X509BasicConstraintsExtension>().Single().CertificateAuthority);
        using X509Certificate2 publicCert = X509CertificateLoader.LoadCertificateFromFile(Path.ChangeExtension(path, ".cer"));
        Assert.False(publicCert.HasPrivateKey);
        Assert.Equal(cert.RawData, publicCert.RawData);
        Assert.Contains("Passphrases do not match", console.Output);
        Assert.Contains("Use a .pfx or .p12", console.Output);
        Assert.Contains("Enter a common name after CN=.", console.Output);
        Assert.Contains("CN=Test [cyan] Root", console.Output);
        Assert.DoesNotContain(Passphrase, console.Output);
        Assert.DoesNotContain("first-attempt", console.Output);
        if (algorithm == 2) Assert.Contains("ML-DSA-87 (post-quantum)", console.Output);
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
        Select(console, 9);

        Assert.Equal(0, new CertToolbox(console).RunLoop());
        using X509Certificate2 certificate = Program.LoadIssuer(path, Passphrase);
        Assert.Equal(restrictTls ? "CN=Root Usage Opt In, O=Example" : "CN=Root Usage Opt In", certificate.Subject);
        Assert.Contains(Path.Combine("Certs", "RootUsageOptIn.root.ecdsa384.pfx"), console.Output);
        Assert.Equal(TimeSpan.FromDays(730), certificate.NotAfter.ToUniversalTime() - certificate.NotBefore.ToUniversalTime());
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

    public static IEnumerable<object[]> ChainProfiles()
    {
        yield return [false, false, false];
        yield return [true, false, false];
        if (MLDsa.IsSupported)
        {
            yield return [false, true, false];
            yield return [false, true, true];
        }
    }

    [Theory]
    [MemberData(nameof(ChainProfiles))]
    public void ChainCreationCreatesAValidLocalhostChain(bool newCertsDirectory, bool mlDsa, bool useUniformLevel)
    {
        string directory = newCertsDirectory ? Path.Combine(_directory, "Certs") : _directory;
        using var console = Console();
        Select(console, 3);
        Enter(console, directory);
        Enter(console, "CertToolbox Test");
        Enter(console, "localhost");
        SelectAlgorithm(console, mlDsa ? 2 : 0);
        Select(console, useUniformLevel ? 1 : 0);
        Enter(console, "n");
        Enter(console, "y");
        Enter(console, Passphrase);
        Enter(console, Passphrase);
        DeclineStoreImport(console, count: 3);
        Select(console, 9);

        Assert.Equal(0, new CertToolbox(console).RunLoop());
        string rootName = $"CertToolboxTestRootCA.root.{(mlDsa ? useUniformLevel ? "mldsa44" : "mldsa87" : "ecdsa384")}.pfx";
        string subName = $"CertToolboxTestIssuingCA.intermediate.{(mlDsa ? useUniformLevel ? "mldsa44" : "mldsa65" : "ecdsa384")}.pfx";
        string leafName = $"localhost.leaf.{(mlDsa ? "mldsa44" : "ecdsa384")}.pfx";
        using X509Certificate2 root = Program.LoadIssuer(Path.Combine(directory, rootName), Passphrase);
        using X509Certificate2 sub = Program.LoadIssuer(Path.Combine(directory, subName), Passphrase);
        using X509Certificate2 leaf = Program.LoadIssuer(Path.Combine(directory, leafName), Passphrase);
        if (mlDsa)
        {
            Assert.Equal(useUniformLevel ? "2.16.840.1.101.3.4.3.17" : "2.16.840.1.101.3.4.3.19", root.PublicKey.Oid.Value);
            Assert.Equal(useUniformLevel ? "2.16.840.1.101.3.4.3.17" : "2.16.840.1.101.3.4.3.18", sub.PublicKey.Oid.Value);
            Assert.Equal("2.16.840.1.101.3.4.3.17", leaf.PublicKey.Oid.Value);
            Assert.Equal(root.PublicKey.Oid.Value, sub.SignatureAlgorithm.Value);
            Assert.Equal(sub.PublicKey.Oid.Value, leaf.SignatureAlgorithm.Value);
        }
        foreach (X509Certificate2 certificate in new[] { root, sub, leaf })
        {
            byte[] serial = certificate.GetSerialNumber();
            Assert.Equal(16, serial.Length);
            Assert.InRange(serial[^1], (byte)1, (byte)127);
        }
        Assert.Equal(TimeSpan.FromDays(730), root.NotAfter.ToUniversalTime() - root.NotBefore.ToUniversalTime());
        Assert.Equal(TimeSpan.FromDays(365), sub.NotAfter.ToUniversalTime() - sub.NotBefore.ToUniversalTime());
        Assert.Equal(TimeSpan.FromDays(90), leaf.NotAfter.ToUniversalTime() - leaf.NotBefore.ToUniversalTime());
        foreach (string filename in new[] { rootName, subName, leafName })
            Assert.True(File.Exists(Path.ChangeExtension(Path.Combine(directory, filename), ".cer")));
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
    public void ChainCreationChecksIssuerRestrictionsAndWritesSelectedUsages()
    {
        using var console = Console();
        Select(console, 3);
        Enter(console, _directory);
        Enter(console, "Usage Test");
        Enter(console, "localhost");
        SelectAlgorithm(console, 1);
        Select(console, 0);
        Enter(console, "y");

        // Root: restrict the chain to code signing, keeping both CA signing usages.
        console.Input.PushKey(ConsoleKey.DownArrow);
        console.Input.PushKey(ConsoleKey.DownArrow);
        console.Input.PushKey(ConsoleKey.Spacebar);
        console.Input.PushKey(ConsoleKey.Enter);
        console.Input.PushKey(ConsoleKey.Enter);
        Enter(console, "y");

        // Intermediate: accept the inherited EKU and remove CRL signing.
        console.Input.PushKey(ConsoleKey.Enter);
        for (int i = 0; i < 6; i++) console.Input.PushKey(ConsoleKey.DownArrow);
        console.Input.PushKey(ConsoleKey.Spacebar);
        console.Input.PushKey(ConsoleKey.Enter);
        Enter(console, "y");

        // Leaf: try adding serverAuth, then remove it when the issuer check rejects it.
        console.Input.PushKey(ConsoleKey.Spacebar);
        console.Input.PushKey(ConsoleKey.Enter);
        console.Input.PushKey(ConsoleKey.Enter);
        Select(console, 0);
        console.Input.PushKey(ConsoleKey.Spacebar);
        console.Input.PushKey(ConsoleKey.Enter);
        console.Input.PushKey(ConsoleKey.Enter);
        Enter(console, "y");
        Enter(console, Passphrase);
        Enter(console, Passphrase);
        DeclineStoreImport(console, count: 3);
        Select(console, 9);

        Assert.Equal(0, new CertToolbox(console).RunLoop());
        Assert.Contains("Issuer EKU restrictions do not permit", console.Output);
        void AssertUsages(string name, X509KeyUsageFlags expected)
        {
            using X509Certificate2 cert = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(_directory, name));
            Assert.Equal(expected, cert.Extensions.OfType<X509KeyUsageExtension>().Single().KeyUsages);
            Assert.Equal("1.3.6.1.5.5.7.3.3", Assert.Single(cert.Extensions.OfType<X509EnhancedKeyUsageExtension>()
                .Single().EnhancedKeyUsages.Cast<Oid>()).Value);
        }
        AssertUsages("UsageTestRootCA.root.rsa3072.cer", X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign);
        AssertUsages("UsageTestIssuingCA.intermediate.rsa3072.cer", X509KeyUsageFlags.KeyCertSign);
        AssertUsages("localhost.leaf.rsa3072.cer", X509KeyUsageFlags.DigitalSignature);
    }

    [Fact]
    public void IndividualCreationsUseAnIssuerAndApplyAdvancedExtensions()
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
        Enter(console, "Test Issuing CA");
        SelectAlgorithm(console, 0);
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
        SelectAlgorithm(console, 1);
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
        Select(console, 9);

        Assert.Equal(0, new CertToolbox(console).RunLoop());
        using X509Certificate2 sub = Program.LoadIssuer(subPath, Passphrase);
        using X509Certificate2 leaf = Program.LoadIssuer(leafPath, Passphrase);
        Assert.Equal(TimeSpan.FromDays(40), sub.NotAfter.ToUniversalTime() - sub.NotBefore.ToUniversalTime());
        Assert.Equal(TimeSpan.FromDays(30), leaf.NotAfter.ToUniversalTime() - leaf.NotBefore.ToUniversalTime());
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
    public void IntermediateCreationOffersMultiplePurposesWithoutAdvancedSettings(bool restrictPurposes)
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
        SelectAlgorithm(console, 0);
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
        Select(console, 9);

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
        Select(console, 9);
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
        Select(console, 9);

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
        Select(console, 9);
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
        string unwrappedOutput = string.Concat(console.Output.Where(character =>
            !char.IsWhiteSpace(character) && character != '\u2502'));
        Assert.Contains(certificate.GetCertHashString(HashAlgorithmName.SHA256), unwrappedOutput);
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
        Assert.Contains("Trust is checked against the OS trust store; revocation is not checked.", console.Output);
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
        if (OperatingSystem.IsWindows()) Enter(console, "n");
        Select(console, 9);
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
    [InlineData(0, "CN=My Test CA, O=Example", "MyTestCA.root.ecdsa384.pfx")]
    [InlineData(1, "O=Example, CN=My Test CA", "MyTestCA.intermediate.ecdsa384.pfx")]
    [InlineData(2, "CN=www.example.test", "www.example.test.leaf.ecdsa384.pfx")]
    [InlineData(0, "CN=\"Test, Root CA\", O=Example", "Test,RootCA.root.ecdsa384.pfx")]
    [InlineData(2, "CN=../Test Name", ".._TestName.leaf.ecdsa384.pfx")]
    [InlineData(0, "CN=CN-My Test CA", "MyTestCA.root.ecdsa384.pfx")]
    [InlineData(1, "CN=cn-My Test CA", "MyTestCA.intermediate.ecdsa384.pfx")]
    [InlineData(2, "CN=CN-www.example.test", "www.example.test.leaf.ecdsa384.pfx")]
    [InlineData(2, "CN=Test CN-Name", "TestCN-Name.leaf.ecdsa384.pfx")]
    public void DefaultFilenamesUseTheCommonNameAndCertificateRole(int role, string subject, string filename)
    {
        Assert.Equal(Path.Combine("Certs", filename), Program.DefaultOut((CertRole)role, subject));
    }

    [Theory]
    [InlineData(0, "RSA", "-KeySize", "2048", "Test.root.rsa2048.pfx")]
    [InlineData(2, "RSA", null, null, "Test.leaf.rsa3072.pfx")]
    [InlineData(1, "RSA", "-KeySize", "4096", "Test.intermediate.rsa4096.pfx")]
    [InlineData(0, "ECC", "-Curve", "P-256", "Test.root.ecdsa256.pfx")]
    [InlineData(2, "ECC", "-Curve", "secp384r1", "Test.leaf.ecdsa384.pfx")]
    [InlineData(1, "ECC", "-Curve", "nistP521", "Test.intermediate.ecdsa521.pfx")]
    [InlineData(0, "ML-DSA", null, null, "Test.root.mldsa87.pfx")]
    [InlineData(1, "ML-DSA", null, null, "Test.intermediate.mldsa65.pfx")]
    [InlineData(2, "ML-DSA", null, null, "Test.leaf.mldsa44.pfx")]
    [InlineData(2, "ML-DSA", "-MLDsaLevel", "87", "Test.leaf.mldsa87.pfx")]
    public void CliDefaultFilenamesIncludeTheSubjectKeyParameters(int role, string algorithm,
        string? option, string? value, string filename)
    {
        List<string> args = ["-Subject", "CN=Test", "-KeyType", algorithm, "-Issuer", "signing-key.pfx"];
        if (option is not null)
        {
            Assert.NotNull(value);
            args.AddRange([option, value]);
        }
        CertificateOptions options = Program.ParseCreateOptions(ArgMap.Parse([.. args]), (CertRole)role);
        Assert.Equal(Path.Combine("Certs", filename), options.OutputPath);
    }

    [Fact]
    public void ExplicitOutputFilenameIsNotChangedByKeyParameters()
    {
        string path = Path.Combine(_directory, "custom-name.p12");
        CertificateOptions options = Program.ParseCreateOptions(ArgMap.Parse(
            ["-Subject", "CN=Test", "-KeyType", "RSA", "-KeySize", "4096", "-Out", path]), CertRole.Root);
        Assert.Equal(path, options.OutputPath);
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
            Assert.Contains("EKU: unavailable", console.Output);
            Assert.DoesNotContain("Issuer passphrase", console.Output);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Theory]
    [InlineData("encrypted-pfx", "serverAuth,clientAuth", "serverAuth, clientAuth; from sibling .cer")]
    [InlineData("encrypted-p12", "codeSigning", "codeSigning; from sibling .cer")]
    [InlineData("unprotected-pfx", "codeSigning", "codeSigning")]
    [InlineData("public-certificate", "serverAuth,clientAuth,codeSigning,emailProtection", "serverAuth, clientAuth, codeSigning, emailProtection")]
    [InlineData("public-certificate", "1.2.3.4.5", "1.2.3.4.5")]
    [InlineData("public-certificate", "", "not present")]
    public void FilePickerLabelsShowAllEkusWithoutPrompting(string kind, string eku, string expected)
    {
        using X509Certificate2 certificate = Program.CreateCertificate(Options("CN=Picker EKU Test") with { Eku = eku });
        string path = Path.Combine(_directory, kind == "encrypted-p12" ? "picker.p12" : "picker.pfx");
        CertificateFiles files = Program.ExportCertificate(certificate, path, Passphrase);
        if (kind == "public-certificate")
            path = files.CerPath;
        if (kind == "unprotected-pfx")
        {
            File.WriteAllBytes(path, certificate.Export(X509ContentType.Pkcs12, ""));
            using X509Certificate2 different = Program.CreateCertificate(
                Options("CN=Unrelated Sibling") with { Eku = "serverAuth" });
            File.WriteAllBytes(files.CerPath, different.RawData);
        }

        string label = CertToolbox.FileChoiceLabel(path);

        Assert.EndsWith($"(EKU: {expected})", label);
        Assert.Contains($"{path} (file created {File.GetCreationTimeUtc(path):u})", label);
        Assert.DoesNotContain(Passphrase, label);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void EncryptedPickerEntriesReportMissingOrUnreadableSiblingEkus(bool corruptSibling)
    {
        using X509Certificate2 certificate = Program.CreateCertificate(Options("CN=Picker Unavailable Test"));
        CertificateFiles files = Program.ExportCertificate(certificate, Path.Combine(_directory, "picker.pfx"), Passphrase);
        if (corruptSibling)
            File.WriteAllText(files.CerPath, "not a certificate");
        else
            File.Delete(files.CerPath);

        string label = CertToolbox.FileChoiceLabel(files.PfxPath);

        Assert.Contains("EKU: unavailable", label);
        Assert.Contains("could not open PFX", label);
        if (corruptSibling) Assert.Contains("sibling .cer:", label);
    }

    [Fact]
    public void NonCertificatePickerEntriesKeepTheirExistingLabels()
    {
        string path = Path.Combine(_directory, "script.ps1");
        File.WriteAllText(path, "Write-Output 'Hello'");

        Assert.Equal($"{path} (file created {File.GetCreationTimeUtc(path):u})", CertToolbox.FileChoiceLabel(path));
    }

    [Fact]
    public void SigningPickerListsSupportedFilesAndReturnsTheSelectedFile()
    {
        string script = Path.Combine(_directory, "a-[red].PS1");
        string library = Path.Combine(_directory, "b.dll");
        File.WriteAllText(script, "Write-Output 'Hello'");
        File.WriteAllText(library, "test library");
        File.WriteAllText(Path.Combine(_directory, "ignored.txt"), "not signable");
        File.WriteAllText(Path.Combine(_directory, "ignored.pfx"), "not an input to sign");
        string nested = Directory.CreateDirectory(Path.Combine(_directory, "nested")).FullName;
        File.WriteAllText(Path.Combine(nested, "nested.exe"), "not in the selected folder");
        using var console = Console();
        Select(console, 1);

        string selected = new CertToolbox(console).PickSigningFile(_directory);

        Assert.Equal(library, selected);
        Assert.Equal(new[] { script, library }, CertToolbox.SigningFileChoices(_directory));
        Assert.Contains("a-[red].PS1", console.Output);
        Assert.Contains("b.dll", console.Output);
        Assert.Contains("[Folder] nested", console.Output);
        Assert.DoesNotContain("ignored.txt", console.Output);
        Assert.DoesNotContain("ignored.pfx", console.Output);
        Assert.DoesNotContain("nested.exe", console.Output);
    }

    [Fact]
    public void SigningPickerCanBrowseIntoASubfolderAndBackToItsParent()
    {
        string script = Path.Combine(_directory, "parent.ps1");
        File.WriteAllText(script, "Write-Output 'Hello'");
        string child = Directory.CreateDirectory(Path.Combine(_directory, "child")).FullName;
        File.WriteAllText(Path.Combine(child, "child.ps1"), "Write-Output 'Child'");
        using var console = Console();
        Select(console, 1); // Child folder after the parent script.
        Select(console, 1); // Up one folder after the child script.
        Select(console, 0);

        Assert.Equal(script, new CertToolbox(console).PickSigningFile(_directory));

        Assert.Contains("child.ps1", console.Output);
        Assert.Contains($"Folder: {child}", console.Output);
    }

    [Fact]
    public void EmptySigningFolderAllowsEnteringAnotherFolderAndPickingAFile()
    {
        string empty = Directory.CreateDirectory(Path.Combine(_directory, "empty")).FullName;
        string target = Directory.CreateDirectory(Path.Combine(_directory, "target")).FullName;
        string script = Path.Combine(target, "selected.ps1");
        File.WriteAllText(script, "Write-Output 'Hello'");
        using var console = Console();
        Select(console, 1); // Manual entry after Up one folder.
        Enter(console, Path.Combine(_directory, "does-not-exist"));
        Enter(console, target);
        Select(console, 0);

        Assert.Equal(script, new CertToolbox(console).PickSigningFile(empty));

        Assert.Contains("No supported signing files in this folder", console.Output);
        Assert.Contains("File or folder not found.", console.Output);
        Assert.Contains("selected.ps1", console.Output);
    }

    [Fact]
    public void SigningPickerManualEntryEscapeReturnsToTheListAndEscapeCancels()
    {
        using var console = Console();
        Select(console, 1); // Manual entry after Up one folder.
        console.Input.PushKey(ConsoleKey.Escape);
        console.Input.PushKey(ConsoleKey.Escape);

        Assert.Throws<OperationCanceledException>(() => new CertToolbox(console).PickSigningFile(_directory));

        Assert.Equal(2, console.Output.Split($"Folder: {_directory}", StringSplitOptions.None).Length - 1);
        Assert.Empty(Directory.GetFiles(_directory));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void FilePickerColorsOnlyTheCodeSigningEkuAndPreservesLiteralFilenames(bool encrypted)
    {
        string filename = "minica-codeSigning-[red]-" + Guid.NewGuid().ToString("N") + ".pfx";
        string path = Path.Combine(Environment.CurrentDirectory, filename);
        string publicPath = Path.ChangeExtension(path, ".cer");
        using X509Certificate2 certificate = Program.CreateCertificate(
            Options("CN=Green Picker Test") with { Eku = "serverAuth,codeSigning,clientAuth" });
        Program.ExportCertificate(certificate, path, Passphrase);
        try
        {
            if (!encrypted) File.WriteAllBytes(path, certificate.Export(X509ContentType.Pkcs12, ""));
            string label = CertToolbox.FileChoiceLabel(path, markup: true);
            Assert.Contains("(EKU: serverAuth, [green]codeSigning[/], clientAuth", label);
            Assert.Contains("minica-codeSigning-[[red]]-", label);
            Assert.Equal(CertToolbox.FileChoiceLabel(path), Spectre.Console.Markup.Remove(label));
            using var console = Console();
            console.EmitAnsiSequences = true;
            console.Profile.Capabilities.ColorSystem = Spectre.Console.ColorSystem.Standard;
            // Moving to manual entry also renders the file without the selected-row highlight.
            Select(console, 1);
            Enter(console, path);

            string selected = new CertToolbox(console).PickFile("Choose a signing PFX", filename);

            Assert.Equal(path, Path.GetFullPath(selected));
            Assert.Contains("\u001b[32mcodeSigning\u001b[0m", console.Output);
            Assert.Contains(filename, System.Text.RegularExpressions.Regex.Replace(
                console.Output, @"\x1b\[[0-?]*[ -/]*[@-~]", ""));
            Assert.DoesNotContain("[green]", console.Output);
        }
        finally
        {
            File.Delete(path);
            File.Delete(publicPath);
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
            string storePath = $@"Cert:\CurrentUser\{storeName}";
            string keyDescription = includePrivateKey ? "private key associated" : "certificate only; no private key";
            string locations = WindowsCertificateStore.DescribeLocations(certificate);
            Assert.Contains($"{storePath} ({keyDescription})", locations);
            using X509Certificate2 differentCertificate = Program.CreateCertificate(Options("CN=Temporary Store Test"));
            Assert.DoesNotContain(storePath, WindowsCertificateStore.DescribeLocations(differentCertificate));
            Assert.Throws<CaToolException>(() =>
                WindowsCertificateStore.LoadMatchingCertificate(differentCertificate, StoreLocation.CurrentUser, storeName));
            if (includePrivateKey)
            {
                using X509Certificate2 selected = WindowsCertificateStore.LoadMatchingCertificate(certificate,
                    StoreLocation.CurrentUser, storeName);
                Assert.Equal(certificate.RawData, selected.RawData);
                Assert.Contains(("CNG IsEphemeral", "No"), HttpsTestServer.DescribePrivateKey(selected));
            }
            else
            {
                CaToolException error = Assert.Throws<CaToolException>(() =>
                    WindowsCertificateStore.LoadMatchingCertificate(certificate, StoreLocation.CurrentUser, storeName));
                Assert.Contains("no private-key association", error.Message);
            }
            using var console = Console();
            new CertToolbox(console,
                evaluateTrust: _ => new CertificateTrustResult(true, "Trusted by OS trust store"))
                .ShowCertificate(certificate, files.CerPath);
            Assert.Contains(storePath, console.Output);
            Assert.Contains(keyDescription, console.Output);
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
            store.Close();
            RemoveTemporaryStore(storeName);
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
        foreach (string storeName in new[] { "Root", "CA", "TrustedPeople", "TrustedPublisher", "root", "ca", "trustedpeople", "trustedpublisher" })
            Assert.Throws<CaToolException>(() =>
                CertToolbox.ImportToStore(files, Passphrase, StoreLocation.CurrentUser, storeName, includePrivateKey: true));
    }

    [Fact]
    public void AppendExtensionHandlesEmptyAndBlankLineFormatsWithoutDanglingHex()
    {
        var emptyBuilder = new StringBuilder();
        Program.AppendExtension(emptyBuilder, new EmptyFormatExtension());
        Assert.Contains("0102AB", emptyBuilder.ToString());

        var blankLineBuilder = new StringBuilder();
        Program.AppendExtension(blankLineBuilder, new BlankLineFormatExtension());
        string formatted = blankLineBuilder.ToString();
        Assert.Contains("Line 1", formatted);
        Assert.Contains("Line 2", formatted);
        Assert.DoesNotContain("DEAD", formatted);
    }

    [Fact]
    public void MultiValuedRdnDoesNotThrowInExtractCnOrDefaultOut()
    {
        var dn = new X500DistinguishedName("CN=Multi+O=Org");
        Assert.Null(Utils.ExtractCn(dn));
        Assert.Throws<CaToolException>(() => Program.DefaultOut(CertRole.Root, dn.Name));
    }

    [Theory]
    [InlineData("Dr. Jane Doe")]
    [InlineData("name..dot")]
    [InlineData("foo.bar/baz")]
    [InlineData("1.2.3.4")]
    public void NonHostnameCommonNamesDoNotFailLeafCreation(string cn)
    {
        string issuerPath = Path.Combine(_directory, "issuer.pfx");
        using X509Certificate2 issuer = Program.CreateCertificate(Options("CN=CN Inference Root"));
        Program.ExportCertificate(issuer, issuerPath, Passphrase);

        using X509Certificate2 leaf = Program.CreateCertificate(Options($"CN={cn}") with
        {
            Role = CertRole.Leaf,
            Days = 10,
            IssuerPath = issuerPath,
            IssuerPassword = Passphrase,
        });

        Assert.Empty(leaf.Extensions.OfType<X509SubjectAlternativeNameExtension>());
    }

    [Fact]
    public void ArgMapRejectsUnknownOptionsConflictingModesAndExtraPositionals()
    {
        Assert.Throws<CaToolException>(() => ArgMap.Parse(["-Root", "-KeySz", "2048"]));
        Assert.Throws<CaToolException>(() => ArgMap.Parse(["-Root", "-UnknownFlag"]));
        Assert.Throws<CaToolException>(() => ArgMap.Parse(["-Root", "extra"]).EnsureMaxPositional(0));

        int exitCode = Program.Main(["-Root", "-Leaf"]);
        Assert.Equal(2, exitCode);
    }

    [Theory]
    [InlineData("-Root", "-Days", "0")]
    [InlineData("-Root", "-Days", "3000000")]
    [InlineData("-Root", "-PathLength", "-1")]
    [InlineData("-Root", "-Cdp", "not a uri")]
    [InlineData("-Root", "-KeyUsage", "notAFlag")]
    [InlineData("-Root", "-Password", "")]
    public void CliRejectsInvalidArgumentsWithExitCodeTwo(params string[] args)
    {
        int exitCode = Program.Main(args);
        Assert.Equal(2, exitCode);
    }

    [Theory]
    [InlineData("1..2")]
    [InlineData("1.2.٣.4")]
    [InlineData("3.1")]
    [InlineData("1")]
    [InlineData("notAnOid")]
    public void ParseEkuRejectsMalformedAndNonAsciiOids(string eku)
    {
        Assert.Throws<CaToolException>(() => Program.ParseEku(eku));
    }

    [Fact]
    public void CertificateOptionsToStringRedactsIssuerPassword()
    {
        var options = Options("CN=Secret Check") with { IssuerPassword = Passphrase };
        string text = options.ToString();
        Assert.DoesNotContain(Passphrase, text);
        Assert.Contains("[REDACTED]", text);
    }

    [Fact]
    public void EmptyOptionalSansAreOmittedFromCommandLineAndShownAsNoneInReview()
    {
        var options = Options("CN=Empty SANs") with
        {
            Role = CertRole.Leaf,
            DnsNames = "",
            IpAddresses = "",
        };
        Assert.DoesNotContain("-Dns", options.CommandLine);
        Assert.DoesNotContain("-Ip", options.CommandLine);
        using var console = Console();
        new CertToolbox(console).Review(options);
        Assert.Contains("IP SANs", console.Output);
        Assert.Contains("None", console.Output);
    }

    [Fact]
    public void ChainCreationEscapesCommaInCaNameAndHandlesUppercaseLocalhost()
    {
        using var console = Console();
        Select(console, 3);
        Enter(console, _directory);
        Enter(console, "Contoso, Inc.");
        Enter(console, "LOCALHOST");
        SelectAlgorithm(console, 0);
        Select(console, 0);
        Enter(console, "n");
        Enter(console, "y");
        Enter(console, Passphrase);
        Enter(console, Passphrase);
        DeclineStoreImport(console, count: 3);
        Select(console, 9);

        Assert.Equal(0, new CertToolbox(console).RunLoop());
        string rootPath = Path.Combine(_directory, "Contoso,Inc.RootCA.root.ecdsa384.pfx");
        string subPath = Path.Combine(_directory, "Contoso,Inc.IssuingCA.intermediate.ecdsa384.pfx");
        string leafPath = Path.Combine(_directory, "LOCALHOST.leaf.ecdsa384.pfx");
        using X509Certificate2 root = Program.LoadIssuer(rootPath, Passphrase);
        using X509Certificate2 sub = Program.LoadIssuer(subPath, Passphrase);
        using X509Certificate2 leaf = Program.LoadIssuer(leafPath, Passphrase);
        Assert.Equal("Contoso, Inc. Root CA", Utils.ExtractCn(root.SubjectName));
        Assert.Equal("Contoso, Inc. Issuing CA", Utils.ExtractCn(sub.SubjectName));
        var san = leaf.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single();
        Assert.Contains("LOCALHOST", san.EnumerateDnsNames());
        Assert.Contains(IPAddress.Loopback, san.EnumerateIPAddresses());
        Assert.Contains(IPAddress.IPv6Loopback, san.EnumerateIPAddresses());
    }

    [Fact]
    public void CrossAlgorithmSigningUsesIssuerHashAndSupportsMlDsaSubjects()
    {
        string p521RootPath = Path.Combine(_directory, "p521-root.pfx");
        using X509Certificate2 p521Root = Program.CreateCertificate(Options("CN=P521 Root") with
        {
            KeyType = KeyType.Ecc,
            Curve = "nistP521",
        });
        Program.ExportCertificate(p521Root, p521RootPath, Passphrase);

        using X509Certificate2 rsaLeaf = Program.CreateCertificate(Options("CN=rsa.example.test") with
        {
            Role = CertRole.Leaf,
            KeyType = KeyType.Rsa,
            KeySize = 2048,
            Days = 10,
            IssuerPath = p521RootPath,
            IssuerPassword = Passphrase,
        });
        // ECDSA P-521 issuer signs with ecdsa-with-SHA512 (1.2.840.10045.4.3.4), not the RSA leaf's SHA-256.
        Assert.Equal("1.2.840.10045.4.3.4", rsaLeaf.SignatureAlgorithm.Value);

        if (!MLDsa.IsSupported) return;

        using X509Certificate2 mlDsaFromEcc = Program.CreateCertificate(Options("CN=mldsa-ecc.example.test") with
        {
            Role = CertRole.Leaf,
            KeyType = KeyType.MlDsa,
            MlDsaLevel = 44,
            Days = 10,
            IssuerPath = p521RootPath,
            IssuerPassword = Passphrase,
        });
        Assert.True(mlDsaFromEcc.HasPrivateKey);
        Assert.Equal("2.16.840.1.101.3.4.3.17", mlDsaFromEcc.PublicKey.Oid.Value);
        Assert.Equal("1.2.840.10045.4.3.4", mlDsaFromEcc.SignatureAlgorithm.Value);

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(p521Root);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        Assert.True(chain.Build(mlDsaFromEcc), string.Join(", ", chain.ChainStatus.Select(s => s.StatusInformation)));
    }

    [Fact]
    public void LeafCreationPromptsForPermittedEkusUnderRestrictedIssuer()
    {
        string rootPath = Path.Combine(_directory, "restricted-root.pfx");
        using X509Certificate2 root = Program.CreateCertificate(Options("CN=Client Only Root") with
        {
            Days = 60,
            Eku = "clientAuth",
        });
        Program.ExportCertificate(root, rootPath, Passphrase);
        string leafPath = Path.Combine(_directory, "client-leaf.pfx");

        using var console = Console();
        Select(console, 2);
        PickExternalFile(console, rootPath);
        Enter(console, Passphrase);
        Select(console, 4); // Custom leaf (default EKU would be serverAuth,clientAuth, which violates clientAuth-only issuer)
        Enter(console, "client.example.test");
        SelectAlgorithm(console, 0);
        Select(console, 0);
        Enter(console, "20");
        Enter(console, "");
        Enter(console, "");
        // Proactive EKU/KU prompt seeded with issuer's allowed clientAuth EKU: accept defaults
        Enter(console, "");
        Enter(console, "");
        Enter(console, "n"); // Advanced extensions
        Enter(console, leafPath);
        Enter(console, "y");
        Enter(console, Passphrase);
        Enter(console, Passphrase);
        DeclineStoreImport(console);
        Select(console, 9);

        Assert.Equal(0, new CertToolbox(console).RunLoop());
        using X509Certificate2 leaf = Program.LoadIssuer(leafPath, Passphrase);
        Assert.Equal("1.3.6.1.5.5.7.3.2",
            Assert.Single(leaf.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single().EnhancedKeyUsages.Cast<Oid>()).Value);
    }

    [Fact]
    public void CodeSigningPresetPromptsOnlyForCodeSigningPropertiesAndOmitsSans()
    {
        string rootPath = Path.Combine(_directory, "codesign-root.pfx");
        using X509Certificate2 root = Program.CreateCertificate(Options("CN=Code Sign Root") with { Days = 400 });
        Program.ExportCertificate(root, rootPath, Passphrase);
        string leafPath = Path.Combine(_directory, "publisher.pfx");

        using var console = Console();
        Select(console, 2); // Create a leaf certificate
        PickExternalFile(console, rootPath);
        Enter(console, Passphrase);
        Select(console, 3); // Code signing preset
        Enter(console, "builds.contoso.com"); // hostname-like CN should NOT produce a DNS SAN for code signing
        SelectAlgorithm(console, 1); // RSA (tests signing-only KU: no keyEncipherment)
        Select(console, 0); // 3072-bit
        Enter(console, ""); // accept default lifetime (365 days)
        Enter(console, "y"); // add optional CDP URI
        Enter(console, "https://crl.contoso.test/codesign.crl");
        Enter(console, leafPath);
        Enter(console, "y"); // create
        Enter(console, Passphrase);
        Enter(console, Passphrase);
        DeclineStoreImport(console);
        Select(console, 9); // Exit

        Assert.Equal(0, new CertToolbox(console).RunLoop());
        Assert.Contains("Publisher subject distinguished name", console.Output);
        Assert.Contains("Add a CRL distribution point (CDP) URI?", console.Output);
        Assert.DoesNotContain("DNS names", console.Output);
        Assert.DoesNotContain("IP addresses", console.Output);
        Assert.DoesNotContain("DNS SANs", console.Output);
        Assert.DoesNotContain("IP SANs", console.Output);
        Assert.DoesNotContain("Configure advanced extensions?", console.Output);

        using X509Certificate2 leaf = Program.LoadIssuer(leafPath, Passphrase);
        Assert.Equal(X509KeyUsageFlags.DigitalSignature,
            leaf.Extensions.OfType<X509KeyUsageExtension>().Single().KeyUsages);
        Assert.Equal(CertificateUsage.CodeSigningOid,
            Assert.Single(leaf.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single().EnhancedKeyUsages.Cast<Oid>()).Value);
        Assert.Empty(leaf.Extensions.OfType<X509SubjectAlternativeNameExtension>());
        Assert.Contains(leaf.Extensions, e => e.Oid?.Value == "2.5.29.31");
        Assert.Equal(TimeSpan.FromDays(365), leaf.NotAfter.ToUniversalTime() - leaf.NotBefore.ToUniversalTime());
    }

    [Fact]
    public void CodeSigningPresetRejectsIssuerThatDoesNotPermitCodeSigning()
    {
        string rootPath = Path.Combine(_directory, "tls-only-root.pfx");
        using X509Certificate2 root = Program.CreateCertificate(Options("CN=TLS Only Root") with
        {
            Days = 60,
            Eku = "serverAuth",
        });
        Program.ExportCertificate(root, rootPath, Passphrase);

        using var console = Console();
        Select(console, 2); // Create a leaf certificate
        PickExternalFile(console, rootPath);
        Enter(console, Passphrase);
        Select(console, 3); // Code signing preset (rejected immediately by issuer policy)
        Select(console, 9); // Exit

        Assert.Equal(0, new CertToolbox(console).RunLoop());
        Assert.Contains("Issuer EKU restrictions do not permit", console.Output);
        Assert.DoesNotContain("Publisher subject distinguished name", console.Output);
    }

    [Fact]
    public void EscapeClosesMainMenu()
    {
        using var console = Console();
        console.Input.PushKey(ConsoleKey.Escape);

        Assert.Equal(0, new CertToolbox(console).RunLoop());
        Assert.Contains("MiniCA closed.", console.Output);
    }

    [Fact]
    public void EscapeInConfigureKeyReturnsToAlgorithmMenu()
    {
        using var console = Console();
        SelectAlgorithm(console, 1, allowMlDsa: false); // RSA
        console.Input.PushKey(ConsoleKey.Escape); // Back to Subject key algorithm
        SelectAlgorithm(console, 0, allowMlDsa: false); // ECDSA
        Select(console, 0); // nistP384

        var options = new CertToolbox(console).ConfigureKey(Options("CN=Esc Key"), allowMlDsa: false);

        Assert.Equal(KeyType.Ecc, options.KeyType);
        Assert.Equal("nistP384", options.Curve);
        Assert.Contains("RSA key size", console.Output);
        Assert.Contains("ECDSA curve", console.Output);
    }

    [Fact]
    public void EscapeInLeafSubmenusNavigatesBackStepByStep()
    {
        string rootPath = Path.Combine(_directory, "esc-root.pfx");
        using X509Certificate2 root = Program.CreateCertificate(Options("CN=Esc Root") with { Days = 100 });
        Program.ExportCertificate(root, rootPath, Passphrase);

        using var console = Console();
        Select(console, 2); // Create a leaf certificate
        PickExternalFile(console, rootPath);
        Enter(console, Passphrase);
        console.Input.PushKey(ConsoleKey.Escape); // Start with a preset -> back to Choose an issuer PFX
        console.Input.PushKey(ConsoleKey.Escape); // Choose an issuer PFX -> back to main menu
        console.Input.PushKey(ConsoleKey.Escape); // Main menu -> exit

        Assert.Equal(0, new CertToolbox(console).RunLoop());
        Assert.Contains("Start with a preset", console.Output);
        Assert.Contains("Cancelled. Back at CertToolbox.", console.Output);
        Assert.Contains("MiniCA closed.", console.Output);
    }

    [Fact]
    public void EscapeInStoreImportNavigatesBackThroughMenus()
    {
        using var console = Console();
        Enter(console, "y");
        Select(console, 0); // CurrentUser
        Select(console, 0); // Personal (My)
        console.Input.PushKey(ConsoleKey.Escape); // What to install -> back to Windows certificate store
        console.Input.PushKey(ConsoleKey.Escape); // Windows certificate store -> back to Windows store scope
        Select(console, 1); // LocalMachine
        Select(console, 0); // Personal (My)
        Select(console, 1); // Public certificate only (CER)

        bool imported = false;
        var toolbox = new CertToolbox(console, (_, _, location, name, includeKey) =>
        {
            imported = true;
            Assert.Equal(StoreLocation.LocalMachine, location);
            Assert.Equal("My", name);
            Assert.False(includeKey);
        });

        toolbox.OfferStoreImport(new CertificateFiles("created.pfx", "created.cer"), CertRole.Leaf, Passphrase);

        Assert.True(imported);
    }

    [Fact]
    public void EscapeInKeyUsageCheckboxesReturnsToEkuCheckboxes()
    {
        using var console = Console();
        console.Input.PushKey(ConsoleKey.Enter); // Accept default EKUs
        console.Input.PushKey(ConsoleKey.Escape); // Key usage -> back to EKU checkboxes
        console.Input.PushKey(ConsoleKey.Enter); // Accept EKUs
        console.Input.PushKey(ConsoleKey.Enter); // Accept Key usages

        var options = new CertToolbox(console).ConfigureUsages(new CertificateOptions { Role = CertRole.Leaf, Eku = "serverAuth" });

        Assert.Equal("serverAuth", options.Eku);
        Assert.Contains("KU / EKU sanity check passed.", console.Output);
    }

    [Fact]
    public void EscapeInTextPromptReturnsToPreviousMenu()
    {
        using var console = Console();
        Select(console, 0); // Create a root CA
        console.Input.PushKey(ConsoleKey.Escape); // Esc at Subject DN -> back to main menu
        console.Input.PushKey(ConsoleKey.Escape); // Esc at main menu -> exit

        Assert.Equal(0, new CertToolbox(console).RunLoop());
        Assert.Contains("Cancelled. Back at CertToolbox.", console.Output);
        Assert.Contains("MiniCA closed.", console.Output);
        Assert.Empty(Directory.GetFiles(_directory));
    }

    [Fact]
    public void InspectorOpensWindowsCertificateViewerAndLinksCerFile()
    {
        string pfxPath = Path.Combine(_directory, "view-me.pfx");
        string cerPath = Path.ChangeExtension(pfxPath, ".cer");
        using X509Certificate2 certificate = Program.CreateCertificate(Options("CN=Viewer Test"));
        Program.ExportCertificate(certificate, pfxPath, Passphrase);

        using var linkConsole = Console();
        linkConsole.EmitAnsiSequences = true;
        linkConsole.Profile.Capabilities.Links = true;
        new CertToolbox(linkConsole).ShowCertificate(certificate, cerPath);
        if (OperatingSystem.IsWindows())
            Assert.Contains(new Uri(Path.GetFullPath(cerPath)).AbsoluteUri, linkConsole.Output);

        using var pfxLinkConsole = Console();
        pfxLinkConsole.EmitAnsiSequences = true;
        pfxLinkConsole.Profile.Capabilities.Links = true;
        new CertToolbox(pfxLinkConsole).ShowCertificate(certificate, pfxPath);
        Assert.DoesNotContain(new Uri(Path.GetFullPath(pfxPath)).AbsoluteUri, pfxLinkConsole.Output);

        if (!OperatingSystem.IsWindows()) return;

        using var console = Console();
        Select(console, 4); // Inspect a certificate
        int listedFiles = CertToolbox.CertificateFileChoices("*.cer", "*.crt", "*.pem", "*.pfx", "*.p12").Length;
        Select(console, listedFiles);
        Enter(console, cerPath);
        Enter(console, "y"); // Open in Windows Certificate Viewer
        Select(console, 9); // Exit

        string? openedSubject = null;
        string? openedTitle = null;
        var toolbox = new CertToolbox(console, openCertUi: (cert, title) =>
        {
            openedSubject = cert.Subject;
            openedTitle = title;
        });

        Assert.Equal(0, toolbox.RunLoop());
        Assert.Equal("CN=Viewer Test", openedSubject);
        Assert.Equal("view-me.cer", openedTitle);
    }

    [Fact]
    public void InspectorDisplaysGreenMarkWhenTrustedAndRedMarkWhenUntrusted()
    {
        string pfxPath = Path.Combine(_directory, "trust-check.pfx");
        string cerPath = Path.ChangeExtension(pfxPath, ".cer");
        using X509Certificate2 certificate = Program.CreateCertificate(Options("CN=Trust Inspect Test"));
        Program.ExportCertificate(certificate, pfxPath, Passphrase);

        // Freshly created test cert is not trusted by the OS trust store.
        CertificateTrustResult osResult = CertificateEngine.EvaluateTrust(certificate);
        Assert.False(osResult.IsTrusted);
        Assert.Contains("untrusted root", osResult.Reason, StringComparison.OrdinalIgnoreCase);

        using var untrustedConsole = Console();
        untrustedConsole.EmitAnsiSequences = true;
        untrustedConsole.Profile.Capabilities.ColorSystem = Spectre.Console.ColorSystem.Standard;
        new CertToolbox(untrustedConsole,
            evaluateTrust: _ => new CertificateTrustResult(false, "untrusted root"))
            .ShowCertificate(certificate, cerPath);
        Assert.Contains("\u001b[1;91m✗\u001b[0m", untrustedConsole.Output);
        Assert.Contains("Not trusted", untrustedConsole.Output);
        Assert.DoesNotContain("Stores:", untrustedConsole.Output);

        using var trustedConsole = Console();
        trustedConsole.EmitAnsiSequences = true;
        trustedConsole.Profile.Capabilities.ColorSystem = Spectre.Console.ColorSystem.Standard;
        new CertToolbox(trustedConsole,
            evaluateTrust: _ => new CertificateTrustResult(true, "Trusted by OS trust store"))
            .ShowCertificate(certificate, cerPath);
        Assert.Contains("\u001b[1;32m✓\u001b[0m", trustedConsole.Output);
        Assert.Contains("Trusted by OS trust store", trustedConsole.Output);
        Assert.Contains(OperatingSystem.IsWindows() ? "No matching certificate found" : "lookup is not available",
            trustedConsole.Output);
    }

    [Fact]
    public void CorruptCerFileReportsCertificateErrorNotPfxPasswordError()
    {
        string corruptDer = Path.Combine(_directory, "corrupt.cer");
        File.WriteAllText(corruptDer, "not a valid certificate");

        CaToolException derError = Assert.Throws<CaToolException>(() =>
            CertificateEngine.ProbeCertificateFile(corruptDer));
        Assert.Contains("could not read certificate", derError.Message);
        Assert.DoesNotContain("PFX", derError.Message);

        string corruptPem = Path.Combine(_directory, "corrupt-pem.cer");
        File.WriteAllText(corruptPem, "-----BEGIN CERTIFICATE-----\nnot-valid-base64!!!\n-----END CERTIFICATE-----\n");

        CertificateEngine.CertificateFileProbe probe = CertificateEngine.ProbeCertificateFile(corruptPem);
        Assert.False(probe.IsPfx);
        Assert.True(probe.IsPem);
        CaToolException pemError = Assert.Throws<CaToolException>(() =>
            CertificateEngine.LoadProbedCertificate(probe, () => throw new InvalidOperationException("Should not ask for password.")));
        Assert.Contains("could not load certificate", pemError.Message);
        Assert.DoesNotContain("PFX", pemError.Message);
    }

    [Fact]
    public void CanUseOutputDirectoryHandlesLowercaseCertsOnWindows()
    {
        string lowerCerts = Path.Combine(_directory, "certs");
        Assert.Equal(OperatingSystem.IsWindows(), Program.CanUseOutputDirectory(lowerCerts));
    }

    private sealed class EmptyFormatExtension()
        : X509Extension(new Oid("1.2.3.4.5"), [0x01, 0x02, 0xAB], false)
    {
        public override string Format(bool multiLine) => "";
    }

    private sealed class BlankLineFormatExtension()
        : X509Extension(new Oid("1.2.3.4.6"), [0xDE, 0xAD], false)
    {
        public override string Format(bool multiLine) => "Line 1\n\nLine 2";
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

    private static void RemoveTemporaryStore(string storeName)
    {
        if (!OperatingSystem.IsWindows()) return;
        using var store = new X509Store(storeName, StoreLocation.CurrentUser);
        try
        {
            store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
            foreach (X509Certificate2 installed in store.Certificates)
            {
                using (installed)
                {
                    store.Remove(installed);
                    using ECDsa? ecdsa = installed.GetECDsaPrivateKey();
                    if (ecdsa is ECDsaCng ecdsaCng) ecdsaCng.Key.Delete();
                    using MLDsa? mlDsa = CertificateUsage.MlDsaName(installed.PublicKey.Oid.Value ?? "") is not null
                        ? installed.GetMLDsaPrivateKey() : null;
                    if (mlDsa is MLDsaCng mlDsaCng)
                    {
                        using CngKey key = mlDsaCng.GetKey();
                        key.Delete();
                    }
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

    public void Dispose()
    {
        Directory.Delete(_directory, recursive: true);
    }
}
