using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace MiniCa;

internal sealed record CleanupCertificate(string Fingerprint, string Subject, string PublicKey);
internal sealed record CleanupFile(string Path, string ContentHash, IReadOnlyList<string> Certificates, string Description);
internal sealed record CleanupSelection(IReadOnlySet<string> Files, IReadOnlySet<string> StoreEntries, IReadOnlySet<string> Keys);
internal sealed record CleanupResult(IReadOnlyList<string> Deleted, IReadOnlyList<string> Retained, IReadOnlyList<string> Errors);

internal sealed class CertificateCleanup
{
    internal required string Folder { get; init; }
    internal required IReadOnlyList<CleanupCertificate> Certificates { get; init; }
    internal required IReadOnlyList<CleanupFile> Files { get; init; }
    internal required WindowsStoreInventory Inventory { get; init; }
    internal required IReadOnlyList<string> Warnings { get; init; }
    internal required int LockedPfxCount { get; init; }
    internal IReadOnlyList<WindowsStoreEntry> StoreEntries =>
        [.. Inventory.Entries.Where(entry => Certificates.Any(certificate => certificate.Fingerprint == entry.Fingerprint))];
    internal IReadOnlyList<WindowsKeyReference> Keys =>
        [.. StoreEntries.Where(entry => entry.Key is not null).Select(entry => entry.Key!).DistinctBy(key => key.Id)];

    internal static CertificateCleanup Scan(string folder, IReadOnlyList<string> passwords)
    {
        string fullFolder = Path.TrimEndingDirectorySeparator(Path.GetFullPath(folder));
        if (!Directory.Exists(fullFolder)) throw new CaToolException("The cleanup folder does not exist.");
        Dictionary<string, CleanupCertificate> certificates = [];
        List<CleanupFile> files = [];
        List<string> warnings = [];
        int lockedPfxCount = 0;
        foreach (string path in Directory.EnumerateFiles(fullFolder).Order(StringComparer.OrdinalIgnoreCase))
        {
            string extension = Path.GetExtension(path).ToLowerInvariant();
            if (extension is not (".cer" or ".crt" or ".der" or ".pem" or ".pfx" or ".p12" or ".key")) continue;
            try
            {
                if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                {
                    warnings.Add($"Skipped link: {path}");
                    continue;
                }
                byte[] raw = File.ReadAllBytes(path);
                string contentHash = Convert.ToHexString(SHA256.HashData(raw));
                try
                {
                    List<X509Certificate2> loaded = CertificateGraph.LoadPublicFile(raw, passwords);
                    List<string> hashes = [];
                    try
                    {
                        foreach (X509Certificate2 certificate in loaded)
                        {
                            string hash = certificate.GetCertHashString(HashAlgorithmName.SHA256);
                            hashes.Add(hash);
                            certificates.TryAdd(hash, new CleanupCertificate(hash, certificate.Subject,
                                CertificateFormatter.DescribePublicKey(certificate)));
                        }
                    }
                    finally
                    {
                        foreach (X509Certificate2 certificate in loaded) certificate.Dispose();
                    }
                    files.Add(new CleanupFile(path, contentHash, hashes, $"File ({hashes.Count} certificate(s))"));
                }
                catch (Exception ex) when (ex is CryptographicException or CaToolException or ArgumentException or NotSupportedException)
                {
                    if (extension is ".pfx" or ".p12")
                    {
                        lockedPfxCount++;
                        warnings.Add($"{path}: could not inspect PFX (passphrase or file format): {ex.Message}");
                        files.Add(new CleanupFile(path, contentHash, [], "Unverified PFX: file deletion only; store/key matches unknown"));
                    }
                    else if (ContainsPrivateKey(Encoding.UTF8.GetString(raw)))
                    {
                        files.Add(new CleanupFile(path, contentHash, [], "PEM private-key file: file deletion only"));
                    }
                    else
                    {
                        warnings.Add($"Skipped unrecognized certificate/key file {path}: {ex.Message}");
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
            {
                warnings.Add($"Could not inspect {path}: {ex.Message}");
            }
        }
        WindowsStoreInventory inventory = OperatingSystem.IsWindows()
            ? WindowsCertificateStore.ReadInventory() : new WindowsStoreInventory([], []);
        warnings.AddRange(inventory.Errors);
        if (inventory.Errors.Count > 0)
            warnings.Add("Private keys will be retained because store enumeration was incomplete.");
        return new CertificateCleanup
        {
            Folder = fullFolder,
            Certificates = [.. certificates.Values.OrderBy(certificate => certificate.Subject, StringComparer.OrdinalIgnoreCase)],
            Files = files,
            Inventory = inventory,
            Warnings = warnings,
            LockedPfxCount = lockedPfxCount,
        };
    }

    private static bool ContainsPrivateKey(ReadOnlySpan<char> text)
    {
        while (PemEncoding.TryFind(text, out PemFields fields))
        {
            ReadOnlySpan<char> label = text[fields.Label];
            if (label is "PRIVATE KEY" or "ENCRYPTED PRIVATE KEY" or "RSA PRIVATE KEY" or "EC PRIVATE KEY")
                return true;
            text = text[fields.Location.End..];
        }
        return false;
    }

    internal CleanupSelection SelectAll() => new(
        Files.Select(file => file.Path).ToHashSet(StringComparer.OrdinalIgnoreCase),
        StoreEntries.Select(entry => entry.Id).ToHashSet(StringComparer.OrdinalIgnoreCase),
        Keys.Select(key => key.Id).ToHashSet(StringComparer.Ordinal));

    internal CleanupResult Delete(CleanupSelection selection)
    {
        CleanupSelection all = SelectAll();
        if (!selection.Files.IsSubsetOf(all.Files) || !selection.StoreEntries.IsSubsetOf(all.StoreEntries) ||
            !selection.Keys.IsSubsetOf(all.Keys))
            throw new ArgumentException("Cleanup selection contains a target not present in the preview.", nameof(selection));

        List<string> deleted = [];
        List<string> retained = [];
        List<string> errors = [];
        foreach (CleanupFile file in Files.Where(file => selection.Files.Contains(file.Path)))
        {
            try { ValidateFile(file); }
            catch (Exception ex) when (IsCleanupError(ex)) { errors.Add($"{file.Path}: {ex.Message}"); }
        }
        if (selection.Keys.Count > 0 && Inventory.Errors.Count > 0)
            errors.Add("Store enumeration was incomplete. No changes made; rescan with sufficient access or deselect private keys.");
        if (errors.Count > 0) return new CleanupResult([], [], errors);
        HashSet<string> blockedCertificates = [];
        foreach (WindowsStoreEntry entry in StoreEntries.Where(entry => selection.StoreEntries.Contains(entry.Id)))
        {
            try
            {
                WindowsCertificateStore.RemoveCertificate(entry);
                deleted.Add($"Store entry: {entry.Id}");
            }
            catch (Exception ex) when (IsCleanupError(ex))
            {
                errors.Add($"{entry.Id}: {ex.Message}");
                blockedCertificates.Add(entry.Fingerprint);
            }
        }

        if (selection.Keys.Count > 0)
        {
            WindowsStoreInventory current = WindowsCertificateStore.ReadInventory();
            foreach (WindowsKeyReference key in Keys.Where(key => selection.Keys.Contains(key.Id)))
            {
                if (Inventory.Errors.Count > 0 || current.Errors.Count > 0)
                {
                    errors.Add($"Key retained because store enumeration was incomplete: {key.Description}");
                    foreach (WindowsStoreEntry entry in StoreEntries.Where(entry => entry.Key?.Id == key.Id))
                        blockedCertificates.Add(entry.Fingerprint);
                    continue;
                }
                if (current.Entries.Any(entry => entry.Key?.Id == key.Id))
                {
                    retained.Add($"Key still referenced by a retained certificate: {key.Description}");
                    continue;
                }
                try
                {
                    WindowsCertificateStore.DeleteKey(key);
                    deleted.Add($"Private key: {key.Description}");
                }
                catch (Exception ex) when (IsCleanupError(ex))
                {
                    errors.Add($"{key.Description}: {ex.Message}");
                    foreach (WindowsStoreEntry entry in StoreEntries.Where(entry => entry.Key?.Id == key.Id))
                        blockedCertificates.Add(entry.Fingerprint);
                }
            }
            errors.AddRange(current.Errors);
        }

        foreach (CleanupFile file in Files.Where(file => selection.Files.Contains(file.Path)))
        {
            if (file.Certificates.Any(blockedCertificates.Contains))
            {
                retained.Add($"File retained after a store/key cleanup failure: {file.Path}");
                continue;
            }
            try
            {
                ValidateFile(file);
                File.Delete(file.Path);
                deleted.Add($"File: {file.Path}");
            }
            catch (Exception ex) when (IsCleanupError(ex))
            {
                errors.Add($"{file.Path}: {ex.Message}");
            }
        }
        return new CleanupResult(deleted, retained, errors);
    }

    private void ValidateFile(CleanupFile file)
    {
        StringComparison comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (!string.Equals(Path.GetDirectoryName(Path.GetFullPath(file.Path)), Folder, comparison) ||
            (File.GetAttributes(file.Path) & FileAttributes.ReparsePoint) != 0 ||
            Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(file.Path))) != file.ContentHash)
            throw new CaToolException("File path or contents changed after the preview; rescan before deleting.");
    }

    private static bool IsCleanupError(Exception ex) =>
        ex is CaToolException or CryptographicException or IOException or UnauthorizedAccessException or SecurityException;
}
