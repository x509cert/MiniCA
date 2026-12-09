using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Spectre.Console;
using Spectre.Console.Rendering;

namespace MiniCa;

internal static class CertificateGraphRenderer
{
    internal static void Render(IAnsiConsole console, CertificateGraph graph, bool detailed = false)
    {
        List<string> qualifiers = [];
        if (graph.Recursive) qualifiers.Add("recursive");
        if (detailed) qualifiers.Add("detailed");
        string scope = qualifiers.Count > 0 ? $" ({string.Join(", ", qualifiers)})" : "";
        console.Write(new Rule($"[bold cyan]Certificate relationships[/][grey]{Markup.Escape(scope)}[/]").LeftJustified());
        console.MarkupLine($"[white]Folder:[/] [grey70]{Markup.Escape(graph.RootDirectory)}[/]");

        if (graph.AllNodes.Count == 0)
        {
            console.Write(new Panel(new Text("No certificates found in this folder.", new Style(Color.Yellow)))
                .Border(BoxBorder.Rounded));
            RenderSkipped(console, graph.SkippedFiles);
            return;
        }

        List<string> counts = [];
        if (graph.RootCount > 0) counts.Add($"{graph.RootCount} root{(graph.RootCount == 1 ? "" : "s")}");
        if (graph.IntermediateCount > 0) counts.Add($"{graph.IntermediateCount} intermediate{(graph.IntermediateCount == 1 ? "" : "s")}");
        if (graph.LeafCount > 0) counts.Add(graph.LeafCount == 1 ? "1 leaf" : $"{graph.LeafCount} leaves");
        if (graph.OrphanRootCount > 0) counts.Add($"[yellow]{graph.OrphanRootCount} missing issuer[/]");

        console.MarkupLine(
            $"[white]Found:[/] [grey70]{graph.AllNodes.Count} certificate{(graph.AllNodes.Count == 1 ? "" : "s")} " +
            $"({string.Join(", ", counts)})[/]");
        console.WriteLine();

        string rootLabel = Path.GetFileName(Path.TrimEndingDirectorySeparator(graph.RootDirectory)) is { Length: > 0 } name
            ? name
            : graph.RootDirectory;

        string continueGuide = TreeGuide.Line.GetPart(TreeGuidePart.Continue).TrimEnd();
        bool hasTopLevelSpacing = graph.TopLevelNodes.Count > 0 || graph.OrphanGroups.Count > 0;
        IRenderable treeRoot = hasTopLevelSpacing
            ? new Rows(new Markup($"[bold cyan]{Markup.Escape(rootLabel)}[/]"), new Text(continueGuide))
            : new Markup($"[bold cyan]{Markup.Escape(rootLabel)}[/]");
        var tree = new Tree(treeRoot);

        bool unicode = console.Profile.Capabilities.Unicode;
        int totalTopLevel = graph.TopLevelNodes.Count + graph.OrphanGroups.Count;
        int topIndex = 0;

        foreach (CertificateNode root in graph.TopLevelNodes)
        {
            bool addTrailingSpace = ++topIndex < totalTopLevel;
            AddSubtree(tree, root, graph.RootDirectory, detailed, unicode, addTrailingSpace);
        }

        foreach (OrphanGroup group in graph.OrphanGroups)
        {
            bool addTrailingSpace = ++topIndex < totalTopLevel;
            string missingHeader = $"[bold yellow]MISSING ISSUER[/] [yellow]{Markup.Escape(group.IssuerDisplay)}[/] [grey](not in folder)[/]";
            TreeNode groupNode = tree.AddNode(missingHeader);
            for (int i = 0; i < group.Nodes.Count; i++)
                AddSubtree(groupNode, group.Nodes[i], graph.RootDirectory, detailed, unicode, addTrailingSpace && i == group.Nodes.Count - 1);
        }

        console.Write(tree);

        RenderSkipped(console, graph.SkippedFiles);

        console.WriteLine();
        string legend = unicode ? "✓/✗" : "+/x";
        console.MarkupLine($"[grey]Relationships are inferred from AKI/SKI, issuer DN, and signature checks; trust ({legend}) is checked against the OS trust store (revocation not checked).[/]");
    }

    private static void AddSubtree(IHasTreeNodes parent, CertificateNode node, string rootDirectory, bool detailed, bool unicode, bool trailingBlankLine)
    {
        bool padThisNode = trailingBlankLine && node.Children.Count == 0;
        IRenderable content = FormatNode(node, rootDirectory, detailed, unicode, padThisNode);
        TreeNode treeNode = parent.AddNode(content);

        for (int i = 0; i < node.Children.Count; i++)
        {
            bool padChild = trailingBlankLine && i == node.Children.Count - 1;
            AddSubtree(treeNode, node.Children[i], rootDirectory, detailed, unicode, padChild);
        }
    }

    private static IRenderable FormatNode(CertificateNode node, string rootDirectory, bool detailed, bool unicode, bool trailingBlankLine)
    {
        X509Certificate2 cert = node.Certificate;
        DateTime now = DateTime.UtcNow;
        DateTime notBefore = cert.NotBefore.ToUniversalTime();
        DateTime notAfter = cert.NotAfter.ToUniversalTime();

        (string badge, Color borderColor) = node.InferredRole switch
        {
            CertRole.Root => ("[bold cyan]ROOT CA[/]", Color.Cyan),
            CertRole.Subordinate => ("[bold blue]INTERMEDIATE CA[/]", Color.Blue),
            _ when node.IsSelfIssued => ("[bold yellow]SELF-SIGNED[/]", Color.Yellow),
            _ => ("[bold white]LEAF[/]", Color.White),
        };

        string status = notBefore > now
            ? $"[yellow]not valid until {notBefore.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}[/]"
            : notAfter <= now
                ? $"[red]expired {notAfter.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}[/]"
                : $"[green]valid until {notAfter.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}[/]";

        string trustMark = FormatTrustMark(node.IsTrusted, unicode);
        string title = $"{trustMark} [bold white]{Markup.Escape(cert.Subject)}[/] [grey70]([/]{status}[grey70])[/]";

        IRenderable content;
        if (detailed)
        {
            var grid = new Grid();
            grid.AddColumn(new GridColumn().NoWrap().PadRight(1));
            grid.AddColumn(new GridColumn().PadRight(0));
            foreach ((string label, string valueMarkup) in FormatDetailedFields(node, rootDirectory, now, unicode))
                grid.AddRow(new Markup($"[white]{label,-11} :[/]"), new Markup(valueMarkup));

            List<IRenderable> rows = [new Markup(title), grid];
            if (node.Warnings.Count > 0)
                rows.Add(new Markup($"[bold red]![/] [yellow]{string.Join("; ", node.Warnings.Select(Markup.Escape))}[/]"));
            content = new Rows(rows);
        }
        else
        {
            List<string> lines =
            [
                title,
                FormatCompactDetailLine(node, rootDirectory),
                $"[grey70]SHA-256: {cert.GetCertHashString(HashAlgorithmName.SHA256)}[/]",
            ];
            if (node.IsTrusted)
                lines.Add($"[grey70]{Markup.Escape(WindowsCertificateStore.DescribeLocations(cert))}[/]");
            if (node.Warnings.Count > 0)
                lines.Add($"[bold red]![/] [yellow]{string.Join("; ", node.Warnings.Select(Markup.Escape))}[/]");
            content = new Markup(string.Join("\n", lines));
        }

        Panel panel = new Panel(content)
            .Header(badge)
            .Border(BoxBorder.Rounded)
            .BorderStyle(new Style(borderColor))
            .Padding(1, 0, 1, 0);

        return trailingBlankLine
            ? new Rows(panel, Text.Empty)
            : panel;
    }

    internal static string FormatTrustMark(bool isTrusted, bool unicode) =>
        isTrusted
            ? (unicode ? "[bold green]✓[/]" : "[bold green]+[/]")
            : (unicode ? "[bold red]✗[/]" : "[bold red]x[/]");

    private static string FormatCompactDetailLine(CertificateNode node, string rootDirectory)
    {
        X509Certificate2 cert = node.Certificate;
        List<string> details = [Markup.Escape(CertificateFormatter.DescribePublicKey(cert))];

        if (node.PathLengthConstraint is int pathLen)
            details.Add($"pathLen={pathLen}");

        if (node.HasPrivateKey)
            details.Add("+key");

        details.Add(node.IsTrusted ? "[green]trusted[/]" : "[red]untrusted[/]");

        if (node.SignatureValid == true)
            details.Add(node.MatchKind == ParentMatchKind.AkiSki ? "[green]AKI+sig ok[/]" : "[green]sig ok[/]");
        else if (node.MatchKind == ParentMatchKind.AkiSki)
            details.Add("AKI match");

        string? sanSummary = FormatSanSummary(cert);
        if (sanSummary is not null)
            details.Add($"SAN: {Markup.Escape(sanSummary)}");

        string? ekuSummary = FormatEkuSummary(cert);
        if (ekuSummary is not null)
            details.Add($"EKU: {Markup.Escape(ekuSummary)}");

        string fileSummary = FormatFilesMarkup(node, rootDirectory);
        if (fileSummary.Length > 0)
            details.Add(fileSummary);

        return $"[grey70]{string.Join(" | ", details)}[/]";
    }

    private static List<(string Label, string ValueMarkup)> FormatDetailedFields(CertificateNode node, string rootDirectory, DateTime now, bool unicode)
    {
        X509Certificate2 cert = node.Certificate;
        List<(string, string)> fields =
        [
            ("Key", DescribeDetailedKey(node)),
            ("SHA-256", $"[grey70]{cert.GetCertHashString(HashAlgorithmName.SHA256)}[/]"),
            ("Validity", DescribeDetailedValidity(cert, now)),
            ("Trust", DescribeDetailedTrust(cert, node.IsTrusted, node.TrustReason, unicode)),
            ("Signature", DescribeDetailedSignature(node)),
            ("Constraints", DescribeDetailedConstraints(node)),
        ];

        if (FormatDetailedKeyUsage(cert) is string ku)
            fields.Add(("Key Usage", $"[grey70]{Markup.Escape(ku)}[/]"));

        if (FormatDetailedEku(cert) is string eku)
            fields.Add(("EKU", $"[grey70]{Markup.Escape(eku)}[/]"));

        if (FormatDetailedSan(cert) is string san)
            fields.Add(("SAN", $"[grey70]{Markup.Escape(san)}[/]"));

        if (!string.IsNullOrEmpty(node.SubjectKeyId))
            fields.Add(("SKI", $"[grey70]{Markup.Escape(node.SubjectKeyId)}[/]"));

        if (!string.IsNullOrEmpty(node.AuthorityKeyId) || !string.IsNullOrEmpty(node.AuthoritySerial))
        {
            List<string> akiParts = [];
            if (!string.IsNullOrEmpty(node.AuthorityKeyId)) akiParts.Add(node.AuthorityKeyId);
            if (!string.IsNullOrEmpty(node.AuthoritySerial)) akiParts.Add($"issuer serial {node.AuthoritySerial}");
            fields.Add(("AKI", $"[grey70]{Markup.Escape(string.Join(" | ", akiParts))}[/]"));
        }

        if (!string.IsNullOrEmpty(cert.SerialNumber))
            fields.Add(("Serial", $"[grey70]{Markup.Escape(cert.SerialNumber)}[/]"));

        string fileSummary = FormatFilesMarkup(node, rootDirectory);
        if (fileSummary.Length > 0)
            fields.Add(("Files", $"[grey70]{fileSummary}[/]"));

        return fields;
    }

    internal static Tree CreateChainOutline(X509Certificate2 leaf,
        Func<X509Certificate2, CertificateTrustResult> evaluateTrust, bool unicode,
        IEnumerable<X509Certificate2>? extraCertificates = null)
    {
        using var chain = new X509Chain();
        List<X509Certificate2> certificates = [leaf];
        string? warning = null;
        try
        {
            CertificateEngine.ConfigureInspectionChain(chain, leaf, extraCertificates);
            chain.Build(leaf);
            if (chain.ChainElements.Count > 0)
                certificates = [.. chain.ChainElements.Cast<X509ChainElement>().Select(element => element.Certificate).Reverse()];
            if (chain.ChainStatus.Any(status => (status.Status & X509ChainStatusFlags.PartialChain) != 0))
                warning = $"Unresolved issuer: {certificates[0].Issuer}";
        }
        catch (Exception ex) when (ex is CryptographicException or NotSupportedException)
        {
            warning = $"Could not resolve the certificate chain: {ex.Message}";
        }

        var tree = new Tree("[bold cyan]Certificate chain (OS-resolved, root to leaf)[/]");
        IHasTreeNodes parent = warning is null ? tree :
            tree.AddNode(new Text(warning, new Style(Color.Yellow)));
        foreach (X509Certificate2 certificate in certificates)
        {
            CertificateTrustResult trust = evaluateTrust(certificate);
            var content = new Rows(
                new Text($"CN: {Utils.ExtractCn(certificate.SubjectName) ?? "(not present)"}", new Style(Color.White, decoration: Decoration.Bold)),
                new Text($"Key: {CertificateFormatter.DescribePublicKey(certificate)}"),
                new Markup($"Trust: {DescribeDetailedTrust(certificate, trust.IsTrusted, trust.Reason, unicode)}"),
                new Text($"SHA-256: {certificate.GetCertHashString(HashAlgorithmName.SHA256)}"),
                new Text($"KU: {FormatDetailedKeyUsage(certificate) ?? "Not present or empty"}"),
                new Text($"EKU: {FormatDetailedEku(certificate) ?? "Not present or empty"}"));
            parent = parent.AddNode(content);
        }
        return tree;
    }

    private static string DescribeDetailedKey(CertificateNode node)
    {
        string keyDesc = CertificateFormatter.DescribePublicKey(node.Certificate);
        int keyBytes = node.Certificate.PublicKey.EncodedKeyValue.RawData.Length;
        string details = keyDesc.StartsWith("ML-DSA", StringComparison.OrdinalIgnoreCase)
            ? $"{keyBytes} bytes, FIPS 204 post-quantum"
            : $"{keyBytes} bytes";

        string keyState = node.HasPrivateKey
            ? "private key loaded"
            : node.PairedPfxFiles.Count > 0
                ? "public key only (paired PFX encrypted)"
                : "public key only";

        return $"[grey70]{Markup.Escape($"{keyDesc} ({details}) — {keyState}")}[/]";
    }

    internal static string DescribeDetailedTrust(X509Certificate2 certificate, bool isTrusted, string? reason, bool unicode)
    {
        string mark = FormatTrustMark(isTrusted, unicode);
        if (isTrusted)
            return $"{mark} [green]Trusted by OS trust store[/]\n[grey70]{Markup.Escape(WindowsCertificateStore.DescribeLocations(certificate))}[/]";

        string detail = string.IsNullOrWhiteSpace(reason) ? "" : $" [grey70]({Markup.Escape(reason)})[/]";
        return $"{mark} [red]Not trusted[/]{detail}";
    }

    private static string DescribeDetailedValidity(X509Certificate2 cert, DateTime now)
    {
        DateTime notBefore = cert.NotBefore.ToUniversalTime();
        DateTime notAfter = cert.NotAfter.ToUniversalTime();
        string range = $"{notBefore.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)} to {notAfter.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)} UTC";

        if (notBefore > now)
        {
            string until = FormatDaySpan(notBefore - now);
            return $"[yellow]{range} (not valid yet; starts in {until})[/]";
        }

        if (notAfter <= now)
        {
            string ago = FormatDaySpan(now - notAfter);
            return $"[red]{range} (expired {ago} ago)[/]";
        }

        string remaining = FormatDaySpan(notAfter - now);
        return $"[green]{range} (valid; {remaining} remaining)[/]";
    }

    private static string FormatDaySpan(TimeSpan span)
    {
        int days = (int)Math.Ceiling(span.TotalDays);
        if (span.TotalDays < 1)
            return "< 1 day";
        return days == 1 ? "1 day" : $"{days} days";
    }

    private static string DescribeDetailedSignature(CertificateNode node)
    {
        Oid sigOid = node.Certificate.SignatureAlgorithm;
        string oidValue = sigOid.Value ?? "?";
        string sigAlg = sigOid.FriendlyName
            ?? CertificateUsage.MlDsaName(oidValue)
            ?? CertificateUsage.KnownOidName(oidValue)
            ?? oidValue;
        int? sigBytes = CertificateFormatter.GetSignatureByteLength(node.Certificate);
        string sigPart = sigBytes is int sb ? $"{sigAlg} ({sb} bytes)" : sigAlg;

        X509Certificate2? signerCert = node.Parent?.Certificate ?? (node.IsSelfIssued ? node.Certificate : null);
        string signerKeyPart = signerCert is not null
            ? $"; {(node.Parent is not null ? "issuer" : "public")} key {CertificateFormatter.DescribePublicKey(signerCert)} ({signerCert.PublicKey.EncodedKeyValue.RawData.Length} bytes)"
            : "";

        string signedWith = $"[grey70]— signed with {Markup.Escape($"{sigPart}{signerKeyPart}")}[/]";

        if (node.SignatureValid == true)
        {
            string status = node.IsSelfIssued && node.Parent is null
                ? "[green]Verified (self-signed)[/]"
                : node.MatchKind switch
                {
                    ParentMatchKind.AkiSki => "[green]Verified (AKI matched issuer SKI + signature valid)[/]",
                    ParentMatchKind.Signature => "[green]Verified (cryptographic signature valid)[/]",
                    _ => "[green]Verified (issuer DN + signature valid)[/]",
                };
            return $"{status} {signedWith}";
        }

        if (node.SignatureValid == false)
            return $"[red]Invalid signature[/] {signedWith}";

        if (node.Parent is not null)
        {
            string link = node.MatchKind == ParentMatchKind.AkiSki
                ? "[yellow]Linked by AKI/SKI (signature check unavailable)[/]"
                : "[yellow]Linked by issuer DN (signature check unavailable)[/]";
            return $"{link} {signedWith}";
        }

        if (node.IsSelfIssued)
            return $"[yellow]Self-issued (signature check unavailable)[/] {signedWith}";

        return $"[yellow]Not verified (issuer not in folder)[/] {signedWith}";
    }

    private static string DescribeDetailedConstraints(CertificateNode node)
    {
        string text = !node.IsCa
            ? "End-entity (CA=false; cannot sign other certificates)"
            : node.PathLengthConstraint switch
            {
                0 => "CA certificate — pathLen=0 (can issue end-entity certs only, not subordinate CAs)",
                int n => $"CA certificate — pathLen={n} (up to {n} subordinate CA{(n == 1 ? "" : "s")} below)",
                null => "CA certificate — no path length limit",
            };
        return $"[grey70]{text}[/]";
    }

    private static string? FormatDetailedKeyUsage(X509Certificate2 cert)
    {
        var ku = cert.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
        if (ku is null || ku.KeyUsages == X509KeyUsageFlags.None) return null;

        List<string> items = [];
        X509KeyUsageFlags remaining = ku.KeyUsages;
        foreach (KeyUsageChoice choice in CertificateUsage.KuChoices)
        {
            if (remaining.HasFlag(choice.Flag))
            {
                items.Add($"{choice.Name} ({choice.Label})");
                remaining &= ~choice.Flag;
            }
        }

        if (remaining != X509KeyUsageFlags.None)
            items.Add(remaining.ToString());

        return items.Count > 0 ? string.Join(", ", items) : null;
    }

    private static string? FormatDetailedEku(X509Certificate2 cert)
    {
        var eku = cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();
        if (eku is null || eku.EnhancedKeyUsages.Count == 0) return null;

        List<string> items = [];
        foreach (Oid oid in eku.EnhancedKeyUsages)
        {
            string value = oid.Value ?? "";
            EkuChoice? choice = CertificateUsage.EkuChoices.FirstOrDefault(c => c.Oid == value);
            if (choice is not null)
                items.Add($"{choice.Name} ({choice.Label})");
            else
                items.Add(oid.FriendlyName ?? CertificateUsage.KnownOidName(value) ?? value);
        }

        return string.Join(", ", items);
    }

    private static string? FormatDetailedSan(X509Certificate2 cert)
    {
        var san = cert.Extensions.OfType<X509SubjectAlternativeNameExtension>().FirstOrDefault();
        if (san is null) return null;

        List<string> dns = [.. san.EnumerateDnsNames()];
        List<string> ips = [.. san.EnumerateIPAddresses().Select(ip => ip.ToString())];
        List<string> parts = [];
        if (dns.Count > 0) parts.Add($"DNS: {string.Join(", ", dns)}");
        if (ips.Count > 0) parts.Add($"IP: {string.Join(", ", ips)}");
        return parts.Count > 0 ? string.Join(" | ", parts) : null;
    }

    private static string FormatFilesMarkup(CertificateNode node, string rootDirectory)
    {
        List<string> entries = [];
        foreach (string name in node.Files)
        {
            string escaped = Markup.Escape(name);
            string fullPath = Path.Combine(rootDirectory, name);
            entries.Add(WindowsCertificateStore.TryCreateCertificateFileUri(fullPath) is string uri
                ? $"[link={uri}]{escaped}[/]"
                : escaped);
        }
        foreach (string pfx in node.PairedPfxFiles)
            entries.Add($"{Markup.Escape(pfx)} (encrypted)");
        return string.Join(", ", entries);
    }

    private static string? FormatSanSummary(X509Certificate2 cert)
    {
        var san = cert.Extensions.OfType<X509SubjectAlternativeNameExtension>().FirstOrDefault();
        if (san is null) return null;

        List<string> entries = [];
        foreach (string dns in san.EnumerateDnsNames()) entries.Add(dns);
        foreach (IPAddress ip in san.EnumerateIPAddresses()) entries.Add(ip.ToString());
        if (entries.Count == 0) return null;

        const int maxShown = 3;
        return entries.Count <= maxShown
            ? string.Join(", ", entries)
            : $"{string.Join(", ", entries.Take(maxShown))} (+{entries.Count - maxShown} more)";
    }

    private static string? FormatEkuSummary(X509Certificate2 cert)
    {
        var eku = cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();
        if (eku is null || eku.EnhancedKeyUsages.Count == 0) return null;

        List<string> names = [];
        foreach (Oid oid in eku.EnhancedKeyUsages)
        {
            string value = oid.Value ?? "";
            string? shortName = CertificateUsage.EkuChoices.FirstOrDefault(c => c.Oid == value)?.Name;
            names.Add(shortName ?? oid.FriendlyName ?? CertificateUsage.KnownOidName(value) ?? value);
        }

        const int maxShown = 3;
        return names.Count <= maxShown
            ? string.Join(", ", names)
            : $"{string.Join(", ", names.Take(maxShown))} (+{names.Count - maxShown} more)";
    }

    private static void RenderSkipped(IAnsiConsole console, IReadOnlyList<SkippedCertificateFile> skipped)
    {
        List<SkippedCertificateFile> notable = [.. skipped.Where(s => !s.IsPairedEncryptedPfx)];
        int pairedCount = skipped.Count - notable.Count;

        if (notable.Count > 0)
        {
            console.WriteLine();
            var table = new Table().Border(TableBorder.Rounded).Title("[yellow]Skipped files[/]");
            table.AddColumn("File");
            table.AddColumn("Reason");
            foreach (SkippedCertificateFile item in notable)
                table.AddRow(new Text(item.RelativePath), new Text(item.Reason, new Style(Color.Grey)));
            console.Write(table);
        }

        if (pairedCount > 0)
        {
            console.WriteLine();
            console.MarkupLine(
                $"[grey]Note: {pairedCount} encrypted .pfx/.p12 file{(pairedCount == 1 ? "" : "s")} skipped because a sibling certificate file was already loaded. " +
                "Pass -Password to inspect PFX-only files.[/]");
        }
    }
}
