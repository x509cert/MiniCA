using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Spectre.Console.Testing;

namespace MiniCa.Tests;

public sealed class CertificateGraphTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "minica-graph-tests-" + Guid.NewGuid().ToString("N"));
    private const string Passphrase = "graph-test-passphrase";

    public CertificateGraphTests() => Directory.CreateDirectory(_directory);

    [Fact]
    public void LoadFolderBuildsThreeTierHierarchyAndPairsEncryptedPfx()
    {
        string rootPfx = Path.Combine(_directory, "TestRoot.root.pfx");
        using X509Certificate2 root = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Root,
            Subject = "CN=Graph Test Root CA",
            Days = 365,
        });
        Program.ExportCertificate(root, rootPfx, Passphrase);

        string subPfx = Path.Combine(_directory, "TestSub.intermediate.pfx");
        using X509Certificate2 sub = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Subordinate,
            Subject = "CN=Graph Test Issuing CA",
            Days = 180,
            PathLength = 0,
            IssuerPath = rootPfx,
            IssuerPassword = Passphrase,
        });
        Program.ExportCertificate(sub, subPfx, Passphrase);

        string leaf1Pfx = Path.Combine(_directory, "api.leaf.pfx");
        using X509Certificate2 leaf1 = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Leaf,
            Subject = "CN=api.example.test",
            DnsNames = "api.example.test",
            Days = 60,
            IssuerPath = subPfx,
            IssuerPassword = Passphrase,
        });
        Program.ExportCertificate(leaf1, leaf1Pfx, Passphrase);

        string leaf2Pfx = Path.Combine(_directory, "web.leaf.pfx");
        using X509Certificate2 leaf2 = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Leaf,
            Subject = "CN=web.example.test",
            DnsNames = "web.example.test",
            IpAddresses = "127.0.0.1",
            Days = 60,
            IssuerPath = subPfx,
            IssuerPassword = Passphrase,
        });
        Program.ExportCertificate(leaf2, leaf2Pfx, Passphrase);

        using CertificateGraph graph = CertificateGraph.LoadFolder(_directory);

        Assert.Equal(4, graph.AllNodes.Count);
        Assert.Equal(1, graph.RootCount);
        Assert.Equal(1, graph.IntermediateCount);
        Assert.Equal(2, graph.LeafCount);
        Assert.Empty(graph.OrphanGroups);
        Assert.Equal(4, graph.SkippedFiles.Count);
        Assert.All(graph.SkippedFiles, s => Assert.True(s.IsPairedEncryptedPfx));

        CertificateNode rootNode = Assert.Single(graph.TopLevelNodes);
        Assert.Equal("CN=Graph Test Root CA", rootNode.Certificate.Subject);
        Assert.True(rootNode.SignatureValid);
        Assert.Empty(rootNode.Warnings);

        CertificateNode subNode = Assert.Single(rootNode.Children);
        Assert.Equal("CN=Graph Test Issuing CA", subNode.Certificate.Subject);
        Assert.Equal(ParentMatchKind.AkiSki, subNode.MatchKind);
        Assert.True(subNode.SignatureValid);
        Assert.Equal(0, subNode.PathLengthConstraint);
        Assert.Equal(2, subNode.Children.Count);
        Assert.All(subNode.Children, leaf =>
        {
            Assert.Equal(ParentMatchKind.AkiSki, leaf.MatchKind);
            Assert.True(leaf.SignatureValid);
            Assert.Empty(leaf.Warnings);
        });

        using var console = CreateConsole();
        CertificateGraphRenderer.Render(console, graph);
        Assert.Contains("4 certificates (1 root, 1 intermediate, 2 leaves)", console.Output);
        Assert.Contains("ROOT CA", console.Output);
        Assert.Contains("INTERMEDIATE CA", console.Output);
        Assert.Contains("LEAF", console.Output);
        Assert.Contains("CN=Graph Test Root CA", console.Output);
        Assert.Contains("CN=Graph Test Issuing CA", console.Output);
        Assert.Contains("CN=api.example.test", console.Output);
        Assert.Contains("CN=web.example.test", console.Output);
        foreach (X509Certificate2 certificate in new[] { root, sub, leaf1, leaf2 })
            Assert.Contains(certificate.GetCertHashString(HashAlgorithmName.SHA256), console.Output);
        Assert.Contains("pathLen=0", console.Output);
        Assert.Contains("AKI+sig ok", console.Output);
        Assert.Contains("4 encrypted .pfx/.p12 files skipped", console.Output);
        Assert.DoesNotContain("Skipped files", console.Output);
    }

    [Fact]
    public void LoadFolderDisambiguatesSameSubjectIssuersUsingAkiSki()
    {
        string root1Pfx = Path.Combine(_directory, "root1.pfx");
        using X509Certificate2 root1 = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Root,
            Subject = "CN=Shared Root CA",
            Days = 365,
        });
        Program.ExportCertificate(root1, root1Pfx, Passphrase);

        string root2Pfx = Path.Combine(_directory, "root2.pfx");
        using X509Certificate2 root2 = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Root,
            Subject = "CN=Shared Root CA",
            Days = 365,
        });
        Program.ExportCertificate(root2, root2Pfx, Passphrase);

        using X509Certificate2 leaf1 = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Leaf,
            Subject = "CN=from-root1.test",
            Days = 30,
            IssuerPath = root1Pfx,
            IssuerPassword = Passphrase,
        });
        Program.ExportCertificate(leaf1, Path.Combine(_directory, "leaf1.pfx"), Passphrase);

        using X509Certificate2 leaf2 = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Leaf,
            Subject = "CN=from-root2.test",
            Days = 30,
            IssuerPath = root2Pfx,
            IssuerPassword = Passphrase,
        });
        Program.ExportCertificate(leaf2, Path.Combine(_directory, "leaf2.pfx"), Passphrase);

        using CertificateGraph graph = CertificateGraph.LoadFolder(_directory);

        Assert.Equal(2, graph.TopLevelNodes.Count);
        CertificateNode r1 = graph.TopLevelNodes.Single(n => n.Thumbprint == root1.GetCertHashString(HashAlgorithmName.SHA256));
        CertificateNode r2 = graph.TopLevelNodes.Single(n => n.Thumbprint == root2.GetCertHashString(HashAlgorithmName.SHA256));

        Assert.Equal("CN=from-root1.test", Assert.Single(r1.Children).Certificate.Subject);
        Assert.Equal("CN=from-root2.test", Assert.Single(r2.Children).Certificate.Subject);
    }

    [Fact]
    public void LoadFolderGroupsOrphansUnderMissingIssuerWhilePreservingSubtrees()
    {
        string rootPfx = Path.Combine(_directory, "external-root.pfx");
        using X509Certificate2 root = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Root,
            Subject = "CN=External Root CA",
            Days = 365,
        });
        Program.ExportCertificate(root, rootPfx, Passphrase);

        string subPfx = Path.Combine(_directory, "sub.pfx");
        using X509Certificate2 sub = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Subordinate,
            Subject = "CN=Present Issuing CA",
            Days = 180,
            IssuerPath = rootPfx,
            IssuerPassword = Passphrase,
        });
        Program.ExportCertificate(sub, subPfx, Passphrase);

        using X509Certificate2 leaf = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Leaf,
            Subject = "CN=orphan-child.test",
            Days = 60,
            IssuerPath = subPfx,
            IssuerPassword = Passphrase,
        });
        Program.ExportCertificate(leaf, Path.Combine(_directory, "leaf.pfx"), Passphrase);

        // Remove the root from the folder so the intermediate becomes an orphan root.
        File.Delete(rootPfx);
        File.Delete(Path.ChangeExtension(rootPfx, ".cer"));

        using CertificateGraph graph = CertificateGraph.LoadFolder(_directory);

        Assert.Empty(graph.TopLevelNodes);
        OrphanGroup group = Assert.Single(graph.OrphanGroups);
        Assert.Equal("CN=External Root CA", group.IssuerDisplay);
        CertificateNode subNode = Assert.Single(group.Nodes);
        Assert.Equal("CN=Present Issuing CA", subNode.Certificate.Subject);
        Assert.Equal("CN=orphan-child.test", Assert.Single(subNode.Children).Certificate.Subject);

        using var console = CreateConsole();
        CertificateGraphRenderer.Render(console, graph);
        Assert.Contains("MISSING ISSUER", console.Output);
        Assert.Contains("CN=External Root CA", console.Output);
        Assert.Contains("CN=Present Issuing CA", console.Output);
        Assert.Contains("CN=orphan-child.test", console.Output);
    }

    [Fact]
    public void LoadFolderFlagsOutlivingIssuerExpiredAndInvalidSignature()
    {
        var now = DateTimeOffset.UtcNow;
        string rootPfx = Path.Combine(_directory, "short-root.pfx");
        using X509Certificate2 root = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Root,
            Subject = "CN=Short Root CA",
            NotBefore = now.AddDays(-2),
            NotAfter = now.AddDays(30),
        });
        Program.ExportCertificate(root, rootPfx, Passphrase);

        using X509Certificate2 outlivingLeaf = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Leaf,
            Subject = "CN=outlives.test",
            NotBefore = now.AddHours(-1),
            NotAfter = now.AddDays(60),
            IssuerPath = rootPfx,
            IssuerPassword = Passphrase,
        });
        Program.ExportCertificate(outlivingLeaf, Path.Combine(_directory, "outlives.pfx"), Passphrase);

        using X509Certificate2 expiredLeaf = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Leaf,
            Subject = "CN=expired.test",
            NotBefore = now.AddDays(-10),
            NotAfter = now.AddDays(-1),
            IssuerPath = rootPfx,
            IssuerPassword = Passphrase,
        });
        Program.ExportCertificate(expiredLeaf, Path.Combine(_directory, "expired.pfx"), Passphrase);

        // Forge a certificate claiming Short Root CA as issuer, but signed by an unrelated key.
        using ECDsa rogueKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using ECDsa forgedLeafKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var req = new CertificateRequest("CN=forged.test", forgedLeafKey, HashAlgorithmName.SHA384);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        using X509Certificate2 forged = req.Create(
            root.SubjectName,
            X509SignatureGenerator.CreateForECDsa(rogueKey),
            now.AddHours(-1),
            now.AddDays(10),
            RandomNumberGenerator.GetBytes(16));
        File.WriteAllBytes(Path.Combine(_directory, "forged.cer"), forged.RawData);

        using CertificateGraph graph = CertificateGraph.LoadFolder(_directory);

        CertificateNode rootNode = Assert.Single(graph.TopLevelNodes);
        CertificateNode outlivingNode = rootNode.Children.Single(n => n.Certificate.Subject == "CN=outlives.test");
        Assert.Contains("outlives issuer", outlivingNode.Warnings);

        CertificateNode forgedNode = rootNode.Children.Single(n => n.Certificate.Subject == "CN=forged.test");
        Assert.False(forgedNode.SignatureValid);
        Assert.Contains("signature invalid", forgedNode.Warnings);

        using var console = CreateConsole();
        CertificateGraphRenderer.Render(console, graph);
        Assert.Contains("outlives issuer", console.Output);
        Assert.Contains("signature invalid", console.Output);
        Assert.Contains("expired", console.Output);
    }

    [Fact]
    public void LoadFolderSupportsMultiCertPemBundlesAndRecursiveFlag()
    {
        string rootPfx = Path.Combine(_directory, "root.pfx");
        using X509Certificate2 root = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Root,
            Subject = "CN=PEM Bundle Root",
            Days = 365,
        });
        Program.ExportCertificate(root, rootPfx, Passphrase);

        string subPfx = Path.Combine(_directory, "sub.pfx");
        using X509Certificate2 sub = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Subordinate,
            Subject = "CN=PEM Bundle Sub",
            Days = 180,
            IssuerPath = rootPfx,
            IssuerPassword = Passphrase,
        });
        Program.ExportCertificate(sub, subPfx, Passphrase);

        using X509Certificate2 leaf = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Leaf,
            Subject = "CN=nested.example.test",
            Days = 60,
            IssuerPath = subPfx,
            IssuerPassword = Passphrase,
        });

        string scanDir = Path.Combine(_directory, "scan");
        string nestedDir = Path.Combine(scanDir, "nested");
        Directory.CreateDirectory(nestedDir);

        File.WriteAllText(
            Path.Combine(scanDir, "bundle.pem"),
            root.ExportCertificatePem() + Environment.NewLine + sub.ExportCertificatePem());
        File.WriteAllText(Path.Combine(nestedDir, "leaf.pem"), leaf.ExportCertificatePem());

        using (CertificateGraph topOnly = CertificateGraph.LoadFolder(scanDir, recursive: false))
        {
            Assert.Equal(2, topOnly.AllNodes.Count);
            Assert.Single(Assert.Single(topOnly.TopLevelNodes).Children);
        }

        using (CertificateGraph recursive = CertificateGraph.LoadFolder(scanDir, recursive: true))
        {
            Assert.Equal(3, recursive.AllNodes.Count);
            CertificateNode subNode = Assert.Single(Assert.Single(recursive.TopLevelNodes).Children);
            CertificateNode leafNode = Assert.Single(subNode.Children);
            Assert.Equal(Path.Combine("nested", "leaf.pem"), Assert.Single(leafNode.Files));
        }
    }

    [Fact]
    public void LoadFolderHandlesPfxOnlyFolderWithAndWithoutPassword()
    {
        string rootPfx = Path.Combine(_directory, "only-root.pfx");
        using X509Certificate2 root = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Root,
            Subject = "CN=PFX Only Root",
            Days = 90,
        });
        Program.ExportCertificate(root, rootPfx, Passphrase);

        string leafPfx = Path.Combine(_directory, "only-leaf.pfx");
        using X509Certificate2 leaf = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Leaf,
            Subject = "CN=pfx-only.test",
            Days = 30,
            IssuerPath = rootPfx,
            IssuerPassword = Passphrase,
        });
        Program.ExportCertificate(leaf, leafPfx, Passphrase);

        File.Delete(Path.ChangeExtension(rootPfx, ".cer"));
        File.Delete(Path.ChangeExtension(leafPfx, ".cer"));

        using (CertificateGraph withoutPw = CertificateGraph.LoadFolder(_directory))
        {
            Assert.Empty(withoutPw.AllNodes);
            Assert.Equal(2, withoutPw.SkippedFiles.Count);
            Assert.All(withoutPw.SkippedFiles, s =>
            {
                Assert.False(s.IsPairedEncryptedPfx);
                Assert.Contains("encrypted PFX", s.Reason);
            });
        }

        using (CertificateGraph withPw = CertificateGraph.LoadFolder(_directory, pfxPassword: Passphrase))
        {
            Assert.Equal(2, withPw.AllNodes.Count);
            Assert.Empty(withPw.SkippedFiles);
            CertificateNode rootNode = Assert.Single(withPw.TopLevelNodes);
            Assert.True(rootNode.HasPrivateKey);
            CertificateNode leafNode = Assert.Single(rootNode.Children);
            Assert.True(leafNode.HasPrivateKey);
        }
    }

    [Fact]
    public void LoadFolderBreaksCrossSignedCyclesGracefully()
    {
        var now = DateTimeOffset.UtcNow;
        using ECDsa keyA = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using ECDsa keyB = ECDsa.Create(ECCurve.NamedCurves.nistP384);

        var dnA = new X500DistinguishedName("CN=Cross CA A");
        var dnB = new X500DistinguishedName("CN=Cross CA B");

        var reqA = new CertificateRequest(dnA, keyA, HashAlgorithmName.SHA384);
        reqA.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using X509Certificate2 certA = reqA.Create(dnB, X509SignatureGenerator.CreateForECDsa(keyB),
            now.AddHours(-1), now.AddDays(30), RandomNumberGenerator.GetBytes(16));

        var reqB = new CertificateRequest(dnB, keyB, HashAlgorithmName.SHA384);
        reqB.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using X509Certificate2 certB = reqB.Create(dnA, X509SignatureGenerator.CreateForECDsa(keyA),
            now.AddHours(-1), now.AddDays(30), RandomNumberGenerator.GetBytes(16));

        File.WriteAllBytes(Path.Combine(_directory, "a.cer"), certA.RawData);
        File.WriteAllBytes(Path.Combine(_directory, "b.cer"), certB.RawData);

        using CertificateGraph graph = CertificateGraph.LoadFolder(_directory);
        Assert.Equal(2, graph.AllNodes.Count);
        Assert.Contains(graph.AllNodes, n => n.Warnings.Any(w => w.Contains("cyclic issuer link")));

        using var console = CreateConsole();
        CertificateGraphRenderer.Render(console, graph);
        Assert.Contains("cyclic issuer link", console.Output);
    }

    [Fact]
    public void EmptyMissingFoldersAndSpectreMarkupAreHandledSafely()
    {
        Assert.Throws<CaToolException>(() => CertificateGraph.LoadFolder(Path.Combine(_directory, "does-not-exist")));

        using (CertificateGraph empty = CertificateGraph.LoadFolder(_directory))
        {
            using var emptyConsole = CreateConsole();
            CertificateGraphRenderer.Render(emptyConsole, empty);
            Assert.Contains("No certificates found in this folder.", emptyConsole.Output);
        }

        using X509Certificate2 weird = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Root,
            Subject = "CN=Literal [red] Bracket CA",
            Days = 30,
        });
        File.WriteAllBytes(Path.Combine(_directory, "weird.cer"), weird.RawData);

        using CertificateGraph loaded = CertificateGraph.LoadFolder(_directory);
        using var console = CreateConsole();
        CertificateGraphRenderer.Render(console, loaded);
        Assert.Contains("CN=Literal [red] Bracket CA", console.Output);
    }

    [Fact]
    public void CliTreeModeAndInteractiveToolboxVisualizeDirectory()
    {
        string rootPfx = Path.Combine(_directory, "cli-root.pfx");
        using X509Certificate2 root = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Root,
            Subject = "CN=CLI Tree Root",
            Days = 90,
        });
        Program.ExportCertificate(root, rootPfx, Passphrase);

        Assert.Equal(0, Program.Main(["-Tree", _directory]));
        Assert.Equal(0, Program.Main(["-Graph", "-Dir", _directory, "-Detailed"]));
        Assert.Equal(2, Program.Main(["-Tree", Path.Combine(_directory, "missing")]));

        using var console = CreateConsole();
        for (int i = 0; i < 5; i++) console.Input.PushKey(ConsoleKey.DownArrow);
        console.Input.PushKey(ConsoleKey.Enter);
        console.Input.PushTextWithEnter(_directory);
        console.Input.PushTextWithEnter("n"); // recursive
        console.Input.PushTextWithEnter("n"); // detailed
        if (OperatingSystem.IsWindows()) console.Input.PushTextWithEnter("n"); // decline Windows Certificate Viewer
        for (int i = 0; i < 8; i++) console.Input.PushKey(ConsoleKey.DownArrow);
        console.Input.PushKey(ConsoleKey.Enter);

        Assert.Equal(0, new CertToolbox(console).RunLoop());
        Assert.Contains("Certificate relationships", console.Output);
        Assert.Contains("Show detailed multi-line certificate info?", console.Output);
        Assert.DoesNotContain("PFX passphrase", console.Output);
        Assert.Contains("CN=CLI Tree Root", console.Output);
    }

    [Fact]
    public void InteractiveVisualizePromptsForPfxPassphraseAndSupportsMultiplePassphrases()
    {
        const string secondPassphrase = "second-pfx-passphrase";
        string rootPfx = Path.Combine(_directory, "first-root.pfx");
        using X509Certificate2 root = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Root,
            Subject = "CN=First Passphrase Root",
            Days = 90,
        });
        Program.ExportCertificate(root, rootPfx, Passphrase);

        string leafPfx = Path.Combine(_directory, "second-leaf.pfx");
        using X509Certificate2 leaf = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Leaf,
            Subject = "CN=second-pass.test",
            Days = 30,
            IssuerPath = rootPfx,
            IssuerPassword = Passphrase,
        });
        Program.ExportCertificate(leaf, leafPfx, secondPassphrase);

        // Remove sibling .cer files so both certificates can only come from decrypting the PFX files.
        File.Delete(Path.ChangeExtension(rootPfx, ".cer"));
        File.Delete(Path.ChangeExtension(leafPfx, ".cer"));

        using var console = CreateConsole();
        for (int i = 0; i < 5; i++) console.Input.PushKey(ConsoleKey.DownArrow);
        console.Input.PushKey(ConsoleKey.Enter);
        console.Input.PushTextWithEnter(_directory);
        console.Input.PushTextWithEnter("n"); // recursive
        console.Input.PushTextWithEnter("y"); // detailed multi-line view
        console.Input.PushTextWithEnter(Passphrase);
        console.Input.PushTextWithEnter("y"); // enter additional passphrase for the second PFX
        console.Input.PushTextWithEnter(secondPassphrase);
        if (OperatingSystem.IsWindows()) console.Input.PushTextWithEnter("n"); // decline Windows Certificate Viewer
        for (int i = 0; i < 8; i++) console.Input.PushKey(ConsoleKey.DownArrow);
        console.Input.PushKey(ConsoleKey.Enter);

        Assert.Equal(0, new CertToolbox(console).RunLoop());
        Assert.Contains("CN=First Passphrase Root", console.Output);
        Assert.Contains("CN=second-pass.test", console.Output);
        Assert.Contains("private key loaded", console.Output);
        Assert.Contains("Signature", console.Output);
        Assert.Contains("Constraints", console.Output);
        Assert.DoesNotContain(Passphrase, console.Output);
        Assert.DoesNotContain(secondPassphrase, console.Output);
    }

    [Fact]
    public void VisualizerLinksCerFilesAndCanLaunchWindowsCertificateViewer()
    {
        string rootPfx = Path.Combine(_directory, "ui-root.pfx");
        using X509Certificate2 root = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Root,
            Subject = "CN=UI Root CA",
            Days = 90,
        });
        Program.ExportCertificate(root, rootPfx, Passphrase);

        string leafPfx = Path.Combine(_directory, "ui-leaf.pfx");
        using X509Certificate2 leaf = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Leaf,
            Subject = "CN=ui-leaf.test",
            Days = 30,
            IssuerPath = rootPfx,
            IssuerPassword = Passphrase,
        });
        Program.ExportCertificate(leaf, leafPfx, Passphrase);

        using CertificateGraph graph = CertificateGraph.LoadFolder(_directory, recursive: false, Passphrase);
        using var linkConsole = CreateConsole();
        linkConsole.EmitAnsiSequences = true;
        linkConsole.Profile.Capabilities.Links = true;
        CertificateGraphRenderer.Render(linkConsole, graph, detailed: true);

        if (OperatingSystem.IsWindows())
        {
            string rootCerUri = new Uri(Path.GetFullPath(Path.ChangeExtension(rootPfx, ".cer"))).AbsoluteUri;
            string rootPfxUri = new Uri(Path.GetFullPath(rootPfx)).AbsoluteUri;
            Assert.Contains(rootCerUri, linkConsole.Output);
            Assert.DoesNotContain(rootPfxUri, linkConsole.Output);
        }

        if (!OperatingSystem.IsWindows()) return;

        using var console = CreateConsole();
        for (int i = 0; i < 5; i++) console.Input.PushKey(ConsoleKey.DownArrow);
        console.Input.PushKey(ConsoleKey.Enter); // Visualize certificate relationships
        console.Input.PushTextWithEnter(_directory);
        console.Input.PushTextWithEnter("n"); // recursive
        console.Input.PushTextWithEnter("n"); // detailed
        console.Input.PushTextWithEnter("y"); // Open a certificate in Windows Certificate Viewer
        console.Input.PushKey(ConsoleKey.Enter); // Select root (index 0)
        console.Input.PushKey(ConsoleKey.DownArrow);
        console.Input.PushKey(ConsoleKey.Enter); // Select leaf (index 1)
        console.Input.PushKey(ConsoleKey.Escape); // Exit picker
        console.Input.PushKey(ConsoleKey.Escape); // Exit main menu

        List<string> opened = [];
        var toolbox = new CertToolbox(console, openCertUi: (cert, _) => opened.Add(cert.Subject));

        Assert.Equal(0, toolbox.RunLoop());
        Assert.Equal(["CN=UI Root CA", "CN=ui-leaf.test"], opened);
    }

    [Fact]
    public void VisualizerDefaultsToDetailedViewAndShowsGreenOrRedTrustMarks()
    {
        string rootPfx = Path.Combine(_directory, "trust-root.pfx");
        using X509Certificate2 root = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Root,
            Subject = "CN=Trust Mark Root CA",
            Days = 90,
        });
        Program.ExportCertificate(root, rootPfx, Passphrase);

        string leafPfx = Path.Combine(_directory, "trust-leaf.pfx");
        using X509Certificate2 leaf = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Leaf,
            Subject = "CN=trust-mark.test",
            Days = 30,
            IssuerPath = rootPfx,
            IssuerPassword = Passphrase,
        });
        Program.ExportCertificate(leaf, leafPfx, Passphrase);

        // Verify interactive prompt defaults "Show detailed multi-line certificate info?" to Yes.
        using var interactiveConsole = CreateConsole();
        for (int i = 0; i < 5; i++) interactiveConsole.Input.PushKey(ConsoleKey.DownArrow);
        interactiveConsole.Input.PushKey(ConsoleKey.Enter); // Visualize certificate relationships
        interactiveConsole.Input.PushTextWithEnter(_directory);
        interactiveConsole.Input.PushTextWithEnter("n"); // recursive
        interactiveConsole.Input.PushKey(ConsoleKey.Enter); // accept default for detailed (Yes)
        if (OperatingSystem.IsWindows()) interactiveConsole.Input.PushTextWithEnter("n"); // decline viewer
        interactiveConsole.Input.PushKey(ConsoleKey.Escape); // exit

        Assert.Equal(0, new CertToolbox(interactiveConsole).RunLoop());
        Assert.Contains("Certificate relationships (detailed)", interactiveConsole.Output);
        Assert.Contains("Trust", interactiveConsole.Output);
        Assert.Contains("✗", interactiveConsole.Output);

        // Verify green ✓ for trusted cert and red ✗ for untrusted cert in both normal and detailed views.
        using CertificateGraph graph = CertificateGraph.LoadFolder(
            _directory,
            recursive: false,
            pfxPassword: Passphrase,
            trustEvaluator: (cert, _) => cert.Subject.Contains("Trust Mark Root CA", StringComparison.Ordinal)
                ? new CertificateTrustResult(true, "Trusted by OS trust store")
                : new CertificateTrustResult(false, "untrusted root"));

        using var detailedConsole = CreateConsole();
        detailedConsole.EmitAnsiSequences = true;
        detailedConsole.Profile.Capabilities.ColorSystem = Spectre.Console.ColorSystem.Standard;
        CertificateGraphRenderer.Render(detailedConsole, graph, detailed: true);
        Assert.Contains("\u001b[1;32m✓\u001b[0m", detailedConsole.Output);
        Assert.Contains("Trusted by OS trust store", detailedConsole.Output);
        Assert.Contains("Stores:", detailedConsole.Output);
        Assert.Contains("\u001b[1;91m✗\u001b[0m", detailedConsole.Output);
        Assert.Contains("Not trusted", detailedConsole.Output);

        using var compactConsole = CreateConsole();
        compactConsole.EmitAnsiSequences = true;
        compactConsole.Profile.Capabilities.ColorSystem = Spectre.Console.ColorSystem.Standard;
        CertificateGraphRenderer.Render(compactConsole, graph, detailed: false);
        Assert.Contains("\u001b[1;32m✓\u001b[0m", compactConsole.Output);
        Assert.Contains("\u001b[1;91m✗\u001b[0m", compactConsole.Output);
        Assert.Contains("trusted", compactConsole.Output);
        Assert.Contains("untrusted", compactConsole.Output);
        Assert.Contains("Stores:", compactConsole.Output);
    }

    [Fact]
    public void DetailedModeRendersOneExplainedFieldPerLine()
    {
        string rootPfx = Path.Combine(_directory, "root.pfx");
        using X509Certificate2 root = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Root,
            Subject = "CN=Detailed Root CA",
            Days = 365,
        });
        Program.ExportCertificate(root, rootPfx, Passphrase);

        string subPfx = Path.Combine(_directory, "sub.pfx");
        using X509Certificate2 sub = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Subordinate,
            Subject = "CN=Detailed Issuing CA",
            Days = 180,
            PathLength = 0,
            IssuerPath = rootPfx,
            IssuerPassword = Passphrase,
        });
        Program.ExportCertificate(sub, subPfx, Passphrase);

        string leafPfx = Path.Combine(_directory, "leaf.pfx");
        using X509Certificate2 leaf = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Leaf,
            Subject = "CN=api.example.test",
            Days = 60,
            DnsNames = "api.example.test,www.example.test",
            IpAddresses = "127.0.0.1",
            Eku = "serverAuth",
            IssuerPath = subPfx,
            IssuerPassword = Passphrase,
        });
        Program.ExportCertificate(leaf, leafPfx, Passphrase);

        using CertificateGraph graph = CertificateGraph.LoadFolder(_directory, recursive: false, pfxPassword: Passphrase);
        using var console = CreateConsole();
        CertificateGraphRenderer.Render(console, graph, detailed: true);

        string output = console.Output;
        Assert.Contains("(detailed)", output);
        Assert.Contains("╭─ROOT CA", output);
        Assert.Contains("╭─INTERMEDIATE CA", output);
        Assert.Contains("╭─LEAF", output);
        Assert.Contains("Key         :", output);
        Assert.Contains("SHA-256     :", output);
        foreach (X509Certificate2 certificate in new[] { root, sub, leaf })
            Assert.Contains(certificate.GetCertHashString(HashAlgorithmName.SHA256), output);
        Assert.Contains("Validity    :", output);
        Assert.Contains("Signature   :", output);
        Assert.Contains("Constraints :", output);
        Assert.Contains("Key Usage   :", output);
        Assert.Contains("EKU         :", output);
        Assert.Contains("SAN         :", output);
        Assert.Contains("SKI         :", output);
        Assert.Contains("AKI         :", output);
        Assert.Contains("Serial      :", output);
        Assert.Contains("Files       :", output);
        Assert.Contains("Verified (self-signed)", output);
        Assert.Contains("Verified (AKI matched issuer SKI + signature valid)", output);
        Assert.Contains("pathLen=0 (can issue end-entity certs only, not subordinate CAs)", output);
        Assert.Contains("End-entity (CA=false; cannot sign other certificates)", output);
        Assert.Contains("serverAuth (TLS server authentication)", output);
        Assert.Contains("DNS: api.example.test, www.example.test | IP: 127.0.0.1", output);

        using var outlineConsole = CreateConsole();
        List<string> outlinedSubjects = [];
        outlineConsole.Write(CertificateGraphRenderer.CreateChainOutline(leaf, certificate =>
        {
            outlinedSubjects.Add(certificate.Subject);
            return new CertificateTrustResult(false, "untrusted root");
        }, unicode: true, extraCertificates: [root, sub]));
        Assert.Equal([root.Subject, sub.Subject, leaf.Subject], outlinedSubjects);
        foreach (X509Certificate2 certificate in new[] { root, sub, leaf })
        {
            Assert.Contains($"CN: {Utils.ExtractCn(certificate.SubjectName)}", outlineConsole.Output);
            Assert.Contains(certificate.GetCertHashString(HashAlgorithmName.SHA256), outlineConsole.Output);
        }
        Assert.Contains("Key: ECDSA", outlineConsole.Output);
        Assert.Contains("Trust:", outlineConsole.Output);
        Assert.Contains("Not trusted", outlineConsole.Output);
        Assert.Contains("KU: keyCertSign", outlineConsole.Output);
        Assert.Contains("EKU: serverAuth", outlineConsole.Output);
        Assert.Contains("EKU: Not present or empty", outlineConsole.Output);

        using var partialConsole = CreateConsole();
        partialConsole.Write(CertificateGraphRenderer.CreateChainOutline(leaf,
            _ => new CertificateTrustResult(false, "incomplete chain"),
            unicode: true, extraCertificates: [sub]));
        Assert.Contains("Unresolved issuer: CN=Detailed Root CA", partialConsole.Output);
        Assert.Contains(leaf.GetCertHashString(HashAlgorithmName.SHA256), partialConsole.Output);
    }

    [Fact]
    public void DetailedSignatureAndInspectorIncludeSignatureAndKeySizes()
    {
        string rootPfx = Path.Combine(_directory, "rsa-root.pfx");
        using X509Certificate2 root = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Root,
            Subject = "CN=RSA Size Root",
            KeyType = KeyType.Rsa,
            KeySize = 2048,
            Days = 90,
        });
        Program.ExportCertificate(root, rootPfx, Passphrase);

        string leafPfx = Path.Combine(_directory, "ecc-leaf.pfx");
        using X509Certificate2 leaf = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Leaf,
            Subject = "CN=ecc-size.test",
            KeyType = KeyType.Ecc,
            Curve = "P256",
            Days = 30,
            IssuerPath = rootPfx,
            IssuerPassword = Passphrase,
        });
        Program.ExportCertificate(leaf, leafPfx, Passphrase);

        Assert.Equal(256, CertificateFormatter.GetSignatureByteLength(root));
        Assert.Equal(256, CertificateFormatter.GetSignatureByteLength(leaf));

        using CertificateGraph graph = CertificateGraph.LoadFolder(_directory, recursive: false);
        using var console = CreateConsole();
        CertificateGraphRenderer.Render(console, graph, detailed: true);

        string rootKeyBytes = $"{root.PublicKey.EncodedKeyValue.RawData.Length} bytes";
        string leafKeyBytes = $"{leaf.PublicKey.EncodedKeyValue.RawData.Length} bytes";
        string leafKeyDesc = CertificateFormatter.DescribePublicKey(leaf);
        Assert.Contains($"RSA 2048-bit ({rootKeyBytes})", console.Output);
        Assert.Contains($"{leafKeyDesc} ({leafKeyBytes})", console.Output);
        Assert.Contains($"(256 bytes); public key RSA 2048-bit ({rootKeyBytes})", console.Output);
        Assert.Contains($"(256 bytes); issuer key RSA 2048-bit ({rootKeyBytes})", console.Output);

        using var inspectConsole = CreateConsole();
        new CertToolbox(inspectConsole).ShowCertificate(root, Path.ChangeExtension(rootPfx, ".cer"));
        Assert.Contains("— 256 bytes", inspectConsole.Output);

        if (MLDsa.IsSupported)
        {
            using X509Certificate2 pqRoot = Program.CreateCertificate(new CertificateOptions
            {
                Role = CertRole.Root,
                Subject = "CN=PQ Size Root",
                KeyType = KeyType.MlDsa,
                MlDsaLevel = 87,
                Days = 90,
            });
            Assert.Equal(4627, CertificateFormatter.GetSignatureByteLength(pqRoot));
            Assert.Equal(2592, pqRoot.PublicKey.EncodedKeyValue.RawData.Length);
        }
    }

    [Fact]
    public void RendererAddsBlankGuideLineBeforeEachRootCa()
    {
        string root1Pfx = Path.Combine(_directory, "alpha-root.pfx");
        using X509Certificate2 root1 = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Root,
            Subject = "CN=Alpha Root",
            Days = 90,
        });
        Program.ExportCertificate(root1, root1Pfx, Passphrase);

        string leaf1Pfx = Path.Combine(_directory, "alpha-leaf.pfx");
        using X509Certificate2 leaf1 = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Leaf,
            Subject = "CN=alpha.test",
            Days = 30,
            IssuerPath = root1Pfx,
            IssuerPassword = Passphrase,
        });
        Program.ExportCertificate(leaf1, leaf1Pfx, Passphrase);

        string root2Pfx = Path.Combine(_directory, "beta-root.pfx");
        using X509Certificate2 root2 = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Root,
            Subject = "CN=Beta Root",
            Days = 90,
        });
        Program.ExportCertificate(root2, root2Pfx, Passphrase);

        using CertificateGraph graph = CertificateGraph.LoadFolder(_directory);
        using var console = CreateConsole();
        CertificateGraphRenderer.Render(console, graph);

        string[] lines = console.Output.ReplaceLineEndings("\n").Split('\n');
        int alphaSubjectIndex = Array.FindIndex(lines, l => l.Contains("CN=Alpha Root"));
        int betaSubjectIndex = Array.FindIndex(lines, l => l.Contains("CN=Beta Root"));

        Assert.True(alphaSubjectIndex > 1, "Expected Alpha Root in rendered output.");
        Assert.True(betaSubjectIndex > alphaSubjectIndex, "Expected Beta Root after Alpha Root.");
        Assert.Contains("╭─ROOT CA", lines[alphaSubjectIndex - 1]);
        Assert.Contains("╭─ROOT CA", lines[betaSubjectIndex - 1]);
        Assert.Equal("│", lines[alphaSubjectIndex - 2].Trim());
        Assert.Equal("│", lines[betaSubjectIndex - 2].Trim());
    }

    private static TestConsole CreateConsole()
    {
        var console = new TestConsole();
        console.Profile.Width = 200;
        console.Profile.Capabilities.Interactive = true;
        console.Profile.Capabilities.Unicode = true;
        return console;
    }

    public void Dispose() => Directory.Delete(_directory, recursive: true);
}
