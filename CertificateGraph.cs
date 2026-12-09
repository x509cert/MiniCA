using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace MiniCa;

internal enum ParentMatchKind { None, AkiSki, Signature, IssuerName }

internal sealed record SkippedCertificateFile(
    string RelativePath,
    string Reason,
    bool IsPairedEncryptedPfx = false,
    bool IsEncryptedPfx = false);

internal sealed class CertificateNode
{
    public required X509Certificate2 Certificate { get; init; }
    public required string Thumbprint { get; init; }
    public required bool IsCa { get; init; }
    public required bool IsSelfIssued { get; init; }
    public required CertRole InferredRole { get; init; }
    public int? PathLengthConstraint { get; init; }
    public string? SubjectKeyId { get; init; }
    public string? AuthorityKeyId { get; init; }
    public string? AuthoritySerial { get; init; }
    public List<string> Files { get; } = [];
    public List<string> PairedPfxFiles { get; } = [];
    public bool HasPrivateKey { get; set; }
    public CertificateNode? Parent { get; set; }
    public List<CertificateNode> Children { get; } = [];
    public ParentMatchKind MatchKind { get; set; } = ParentMatchKind.None;
    public bool? SignatureValid { get; set; }
    public bool IsTrusted { get; set; }
    public string? TrustReason { get; set; }
    public List<string> Warnings { get; } = [];
}

internal sealed record OrphanGroup(string IssuerDisplay, IReadOnlyList<CertificateNode> Nodes);

internal sealed class CertificateGraph : IDisposable
{
    private static readonly string[] PublicExtensions = [".cer", ".crt", ".pem", ".der"];
    private static readonly string[] PfxExtensions = [".pfx", ".p12"];

    public required string RootDirectory { get; init; }
    public required bool Recursive { get; init; }
    public required IReadOnlyList<CertificateNode> AllNodes { get; init; }
    public required IReadOnlyList<CertificateNode> TopLevelNodes { get; init; }
    public required IReadOnlyList<OrphanGroup> OrphanGroups { get; init; }
    public required IReadOnlyList<SkippedCertificateFile> SkippedFiles { get; init; }

    public int RootCount => AllNodes.Count(n => n.InferredRole == CertRole.Root);
    public int IntermediateCount => AllNodes.Count(n => n.InferredRole == CertRole.Subordinate);
    public int LeafCount => AllNodes.Count(n => n.InferredRole == CertRole.Leaf);
    public int OrphanRootCount => OrphanGroups.Sum(g => g.Nodes.Count);

    public static CertificateGraph LoadFolder(
        string folderPath,
        bool recursive = false,
        string? pfxPassword = null,
        Func<X509Certificate2, IEnumerable<X509Certificate2>, CertificateTrustResult>? trustEvaluator = null) =>
        LoadFolder(folderPath, recursive, pfxPassword is null ? [] : [pfxPassword], trustEvaluator);

    public static CertificateGraph LoadFolder(
        string folderPath,
        bool recursive,
        IReadOnlyList<string> pfxPasswords,
        Func<X509Certificate2, IEnumerable<X509Certificate2>, CertificateTrustResult>? trustEvaluator = null)
    {
        if (string.IsNullOrWhiteSpace(folderPath))
            throw new CaToolException("specify a directory path.");
        string fullDirectory = Path.GetFullPath(folderPath);
        if (!Directory.Exists(fullDirectory))
            throw new CaToolException($"directory not found: {folderPath}");

        SearchOption searchOption = recursive ? SearchOption.AllDirectories : SearchOption.TopDirectoryOnly;
        string[] allFiles = [.. Directory.EnumerateFiles(fullDirectory, "*", searchOption)
            .OrderBy(p => Path.GetRelativePath(fullDirectory, p), StringComparer.OrdinalIgnoreCase)];

        List<string> publicFiles = [];
        List<string> pfxFiles = [];
        foreach (string file in allFiles)
        {
            string ext = Path.GetExtension(file);
            if (PublicExtensions.Contains(ext, StringComparer.OrdinalIgnoreCase))
                publicFiles.Add(file);
            else if (PfxExtensions.Contains(ext, StringComparer.OrdinalIgnoreCase))
                pfxFiles.Add(file);
        }

        var nodesByThumbprint = new Dictionary<string, CertificateNode>(StringComparer.OrdinalIgnoreCase);
        var publicStemToNode = new Dictionary<string, CertificateNode>(
            OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        List<SkippedCertificateFile> skipped = [];

        foreach (string file in publicFiles)
        {
            string relPath = Path.GetRelativePath(fullDirectory, file);
            try
            {
                List<X509Certificate2> loaded = LoadPublicFile(file, pfxPasswords);
                if (loaded.Count == 0)
                {
                    skipped.Add(new SkippedCertificateFile(relPath, "no certificates found in file"));
                    continue;
                }

                string stemKey = StemKey(file);
                foreach (X509Certificate2 cert in loaded)
                {
                    CertificateNode node = AddOrMerge(nodesByThumbprint, cert, relPath);
                    publicStemToNode.TryAdd(stemKey, node);
                }
            }
            catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException or ArgumentException or CaToolException)
            {
                skipped.Add(new SkippedCertificateFile(relPath, ex.Message));
            }
        }

        foreach (string file in pfxFiles)
        {
            string relPath = Path.GetRelativePath(fullDirectory, file);
            string stemKey = StemKey(file);
            try
            {
                X509Certificate2Collection collection = LoadPkcs12Collection(file, pfxPasswords);
                try
                {
                    if (collection.Count == 0)
                    {
                        skipped.Add(new SkippedCertificateFile(relPath, "no certificates found in PFX"));
                        continue;
                    }

                    foreach (X509Certificate2 cert in collection)
                        AddOrMerge(nodesByThumbprint, cert, relPath, transferOwnership: false);
                }
                finally
                {
                    foreach (X509Certificate2 cert in collection)
                        cert.Dispose();
                }
            }
            catch (CryptographicException) when (pfxPasswords.Count == 0)
            {
                if (publicStemToNode.TryGetValue(stemKey, out CertificateNode? paired))
                {
                    paired.PairedPfxFiles.Add(relPath);
                    skipped.Add(new SkippedCertificateFile(relPath, "encrypted PFX (sibling certificate loaded)", IsPairedEncryptedPfx: true, IsEncryptedPfx: true));
                }
                else
                {
                    skipped.Add(new SkippedCertificateFile(relPath, "encrypted PFX (supply -Password to include)", IsEncryptedPfx: true));
                }
            }
            catch (CryptographicException)
            {
                bool hasPaired = publicStemToNode.TryGetValue(stemKey, out CertificateNode? paired);
                if (hasPaired)
                    paired!.PairedPfxFiles.Add(relPath);
                skipped.Add(new SkippedCertificateFile(relPath, "could not decrypt PFX (wrong passphrase?)", IsPairedEncryptedPfx: hasPaired, IsEncryptedPfx: true));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
            {
                skipped.Add(new SkippedCertificateFile(relPath, ex.Message));
            }
        }

        List<CertificateNode> nodes = [.. nodesByThumbprint.Values];
        LinkRelationships(nodes);
        BreakCycles(nodes);
        AnnotateNodes(nodes, trustEvaluator ?? CertificateEngine.EvaluateTrust);

        foreach (CertificateNode node in nodes)
            SortNodes(node.Children);

        List<CertificateNode> topLevel = [.. nodes.Where(n => n.Parent is null && n.IsSelfIssued)];
        SortNodes(topLevel);

        List<CertificateNode> orphans = [.. nodes.Where(n => n.Parent is null && !n.IsSelfIssued)];
        List<OrphanGroup> orphanGroups = [.. orphans
            .GroupBy(n => n.Certificate.Issuer, StringComparer.OrdinalIgnoreCase)
            .OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
            .Select(g =>
            {
                List<CertificateNode> groupNodes = [.. g];
                SortNodes(groupNodes);
                return new OrphanGroup(groupNodes[0].Certificate.Issuer, groupNodes);
            })];

        SortNodes(nodes);

        return new CertificateGraph
        {
            RootDirectory = fullDirectory,
            Recursive = recursive,
            AllNodes = nodes,
            TopLevelNodes = topLevel,
            OrphanGroups = orphanGroups,
            SkippedFiles = skipped,
        };
    }

    public void Dispose()
    {
        foreach (CertificateNode node in AllNodes)
            node.Certificate.Dispose();
    }

    private static List<X509Certificate2> LoadPublicFile(string path, IReadOnlyList<string> pfxPasswords) =>
        LoadPublicFile(File.ReadAllBytes(path), pfxPasswords);

    internal static List<X509Certificate2> LoadPublicFile(byte[] raw, IReadOnlyList<string> pfxPasswords)
    {
        string text = Encoding.UTF8.GetString(raw);
        if (text.Contains("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal))
        {
            var collection = new X509Certificate2Collection();
            collection.ImportFromPem(text);
            if (collection.Count == 0)
                throw new CaToolException("could not parse PEM certificate");
            return [.. collection.Cast<X509Certificate2>()];
        }

        X509ContentType contentType = X509Certificate2.GetCertContentType(raw);
        if (contentType == X509ContentType.Pkcs12)
        {
            X509Certificate2Collection collection = LoadPkcs12Collection(raw, pfxPasswords);
            try
            {
                return [.. collection.Cast<X509Certificate2>().Select(c => X509CertificateLoader.LoadCertificate(c.RawData))];
            }
            finally
            {
                foreach (X509Certificate2 cert in collection)
                    cert.Dispose();
            }
        }

        return [X509CertificateLoader.LoadCertificate(raw)];
    }

    private static X509Certificate2Collection LoadPkcs12Collection(string path, IReadOnlyList<string> passwords) =>
        LoadPkcs12Collection(File.ReadAllBytes(path), passwords);

    private static X509Certificate2Collection LoadPkcs12Collection(byte[] raw, IReadOnlyList<string> passwords)
    {
        X509KeyStorageFlags flags = OperatingSystem.IsMacOS()
            ? X509KeyStorageFlags.DefaultKeySet
            : X509KeyStorageFlags.EphemeralKeySet;

        List<string> candidates = [.. passwords];
        if (!candidates.Contains("", StringComparer.Ordinal))
            candidates.Add("");

        CryptographicException? lastError = null;
        foreach (string candidate in candidates)
        {
            try
            {
                return X509CertificateLoader.LoadPkcs12Collection(raw, candidate, flags, CertificateEngine.PfxLoaderLimits);
            }
            catch (CryptographicException ex)
            {
                lastError = ex;
            }
        }

        throw lastError!;
    }

    private static CertificateNode AddOrMerge(
        Dictionary<string, CertificateNode> byThumbprint,
        X509Certificate2 cert,
        string relativePath,
        bool transferOwnership = true)
    {
        string thumbprint = cert.GetCertHashString(HashAlgorithmName.SHA256);
        if (byThumbprint.TryGetValue(thumbprint, out CertificateNode? existing))
        {
            if (!existing.Files.Contains(relativePath, StringComparer.OrdinalIgnoreCase))
                existing.Files.Add(relativePath);
            if (cert.HasPrivateKey)
                existing.HasPrivateKey = true;
            if (transferOwnership)
                cert.Dispose();
            return existing;
        }

        // For PFX collections that will be disposed by caller, copy the public certificate bytes so ownership is clean.
        X509Certificate2 stored = transferOwnership
            ? cert
            : X509CertificateLoader.LoadCertificate(cert.RawData);

        var bc = stored.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault();
        bool isCa = bc?.CertificateAuthority == true;
        bool isSelfIssued = stored.SubjectName.RawData.AsSpan().SequenceEqual(stored.IssuerName.RawData);
        CertRole role = !isCa
            ? CertRole.Leaf
            : isSelfIssued
                ? CertRole.Root
                : CertRole.Subordinate;

        var ski = stored.Extensions.OfType<X509SubjectKeyIdentifierExtension>().FirstOrDefault();
        var aki = stored.Extensions.OfType<X509AuthorityKeyIdentifierExtension>().FirstOrDefault();

        var node = new CertificateNode
        {
            Certificate = stored,
            Thumbprint = thumbprint,
            IsCa = isCa,
            IsSelfIssued = isSelfIssued,
            InferredRole = role,
            PathLengthConstraint = isCa && bc?.HasPathLengthConstraint == true ? bc.PathLengthConstraint : null,
            SubjectKeyId = ski?.SubjectKeyIdentifier,
            AuthorityKeyId = aki?.KeyIdentifier is { } kid ? Convert.ToHexString(kid.Span) : null,
            AuthoritySerial = aki?.SerialNumber is { } sn ? Convert.ToHexString(sn.Span) : null,
            HasPrivateKey = cert.HasPrivateKey,
        };
        node.Files.Add(relativePath);
        byThumbprint[thumbprint] = node;
        return node;
    }

    private static void LinkRelationships(List<CertificateNode> nodes)
    {
        DateTime now = DateTime.UtcNow;

        foreach (CertificateNode child in nodes)
        {
            if (child.IsSelfIssued) continue;

            List<CertificateNode> candidates = FindIssuerCandidates(child, nodes);
            if (candidates.Count == 0) continue;

            CertificateNode? bestParent = null;
            ParentMatchKind bestMatch = ParentMatchKind.None;
            bool? bestSigValid = null;
            int bestScore = int.MinValue;

            foreach (CertificateNode candidate in candidates)
            {
                bool akiKeyMatches = child.AuthorityKeyId is not null &&
                    candidate.SubjectKeyId is not null &&
                    string.Equals(child.AuthorityKeyId, candidate.SubjectKeyId, StringComparison.OrdinalIgnoreCase);
                bool akiSerialMatches = child.AuthoritySerial is not null &&
                    string.Equals(child.AuthoritySerial, candidate.Certificate.SerialNumber, StringComparison.OrdinalIgnoreCase);
                bool akiKeyMismatches = child.AuthorityKeyId is not null &&
                    candidate.SubjectKeyId is not null &&
                    !akiKeyMatches;

                bool? sigValid = VerifySignature(child.Certificate, candidate.Certificate);

                int score = 0;
                if (akiKeyMatches) score += 100;
                if (akiSerialMatches) score += 50;
                if (akiKeyMismatches) score -= 80;
                if (sigValid == true) score += 40;
                else if (sigValid == false) score -= 100;
                if (candidate.IsCa) score += 10;
                if (candidate.Certificate.NotBefore.ToUniversalTime() <= now &&
                    candidate.Certificate.NotAfter.ToUniversalTime() > now)
                    score += 5;

                if (score > bestScore)
                {
                    bestScore = score;
                    bestParent = candidate;
                    bestSigValid = sigValid;
                    bestMatch = akiKeyMatches || akiSerialMatches
                        ? ParentMatchKind.AkiSki
                        : sigValid == true
                            ? ParentMatchKind.Signature
                            : ParentMatchKind.IssuerName;
                }
            }

            if (bestParent is not null)
            {
                child.Parent = bestParent;
                child.MatchKind = bestMatch;
                child.SignatureValid = bestSigValid;
                bestParent.Children.Add(child);
            }
        }
    }

    private static List<CertificateNode> FindIssuerCandidates(CertificateNode child, List<CertificateNode> allNodes)
    {
        ReadOnlySpan<byte> issuerRaw = child.Certificate.IssuerName.RawData;
        List<CertificateNode> exact = [];
        foreach (CertificateNode candidate in allNodes)
        {
            if (ReferenceEquals(candidate, child)) continue;
            if (candidate.Certificate.SubjectName.RawData.AsSpan().SequenceEqual(issuerRaw))
                exact.Add(candidate);
        }

        if (exact.Count > 0) return exact;

        // Fallback for string-equivalent DNs encoded with different ASN.1 string types.
        List<CertificateNode> fallback = [];
        foreach (CertificateNode candidate in allNodes)
        {
            if (ReferenceEquals(candidate, child)) continue;
            if (string.Equals(candidate.Certificate.Subject, child.Certificate.Issuer, StringComparison.OrdinalIgnoreCase))
                fallback.Add(candidate);
        }
        return fallback;
    }

    private static void BreakCycles(List<CertificateNode> nodes)
    {
        var state = new Dictionary<CertificateNode, int>(); // 0 = unvisited, 1 = visiting, 2 = visited
        foreach (CertificateNode start in nodes)
        {
            if (state.GetValueOrDefault(start) != 0) continue;

            List<CertificateNode> path = [];
            CertificateNode? current = start;
            while (current is not null && state.GetValueOrDefault(current) == 0)
            {
                state[current] = 1;
                path.Add(current);
                current = current.Parent;
            }

            if (current is not null && state.GetValueOrDefault(current) == 1)
            {
                int cycleStart = path.IndexOf(current);
                List<CertificateNode> cycle = path[cycleStart..];
                // Break the cycle at the deterministically last node so tree rendering is stable.
                CertificateNode toDetach = cycle
                    .OrderByDescending(n => n.Certificate.Subject, StringComparer.OrdinalIgnoreCase)
                    .ThenByDescending(n => n.Thumbprint, StringComparer.OrdinalIgnoreCase)
                    .First();
                CertificateNode cycleIssuer = toDetach.Parent!;
                cycleIssuer.Children.Remove(toDetach);
                toDetach.Parent = null;
                toDetach.Warnings.Add($"cyclic issuer link to {cycleIssuer.Certificate.Subject}");
            }

            foreach (CertificateNode node in path)
                state[node] = 2;
        }
    }

    private static void AnnotateNodes(
        List<CertificateNode> nodes,
        Func<X509Certificate2, IEnumerable<X509Certificate2>, CertificateTrustResult> trustEvaluator)
    {
        List<X509Certificate2> caCerts = [.. nodes.Where(n => n.IsCa).Select(n => n.Certificate)];

        foreach (CertificateNode node in nodes)
        {
            CertificateTrustResult trust = trustEvaluator(node.Certificate, caCerts);
            node.IsTrusted = trust.IsTrusted;
            node.TrustReason = trust.Reason;

            if (node.IsSelfIssued)
            {
                node.SignatureValid = VerifySignature(node.Certificate, node.Certificate);
                if (node.SignatureValid == false)
                    node.Warnings.Add("self-signature invalid");
                continue;
            }

            if (node.Parent is not { } parent) continue;

            if (node.SignatureValid == false)
                node.Warnings.Add("signature invalid");

            if (!parent.IsCa)
                node.Warnings.Add("issuer is not a CA");

            var parentKu = parent.Certificate.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
            if (parentKu is not null && !parentKu.KeyUsages.HasFlag(X509KeyUsageFlags.KeyCertSign))
                node.Warnings.Add("issuer lacks keyCertSign");

            if (node.IsCa && parent.PathLengthConstraint == 0)
                node.Warnings.Add("exceeds issuer pathLen=0");

            if (node.Certificate.NotAfter.ToUniversalTime() > parent.Certificate.NotAfter.ToUniversalTime())
                node.Warnings.Add("outlives issuer");
        }
    }

    internal static bool? VerifySignature(X509Certificate2 subject, X509Certificate2 issuer)
    {
        if (!MLDsa.IsSupported &&
            CertificateUsage.MlDsaName(issuer.PublicKey.Oid?.Value ?? "") is not null)
            return null;

        try
        {
            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(issuer);
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.DisableCertificateDownloads = true;
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllFlags;

            chain.Build(subject);

            // Check element 0 (the subject certificate) for signature failure.
            if (chain.ChainElements.Count > 0)
            {
                foreach (X509ChainStatus status in chain.ChainElements[0].ChainElementStatus)
                {
                    if (status.Status.HasFlag(X509ChainStatusFlags.NotSignatureValid))
                        return false;
                }

                // If the chain linked subject directly to issuer (2 elements for non-self-issued,
                // or 1 element for self-issued) with no NotSignatureValid flag, the signature verified.
                if (ReferenceEquals(subject, issuer) ||
                    subject.Thumbprint.Equals(issuer.Thumbprint, StringComparison.OrdinalIgnoreCase))
                    return true;

                if (chain.ChainElements.Count >= 2 &&
                    chain.ChainElements[1].Certificate.Thumbprint.Equals(issuer.Thumbprint, StringComparison.OrdinalIgnoreCase))
                    return true;
            }

            return null;
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException or NotSupportedException)
        {
            return null;
        }
    }

    private static string StemKey(string fullPath)
    {
        string dir = Path.GetDirectoryName(fullPath) ?? "";
        string stem = Path.GetFileNameWithoutExtension(fullPath);
        return Path.Combine(dir, stem);
    }

    private static void SortNodes(List<CertificateNode> nodes) =>
        nodes.Sort((a, b) =>
        {
            int roleCmp = a.InferredRole.CompareTo(b.InferredRole);
            if (roleCmp != 0) return roleCmp;
            int subjCmp = StringComparer.OrdinalIgnoreCase.Compare(a.Certificate.Subject, b.Certificate.Subject);
            if (subjCmp != 0) return subjCmp;
            int expCmp = b.Certificate.NotAfter.ToUniversalTime().CompareTo(a.Certificate.NotAfter.ToUniversalTime());
            if (expCmp != 0) return expCmp;
            return StringComparer.OrdinalIgnoreCase.Compare(a.Thumbprint, b.Thumbprint);
        });
}
