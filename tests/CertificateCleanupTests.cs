using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32;
using Spectre.Console.Testing;

namespace MiniCa.Tests;

public sealed class CertificateCleanupTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "minica-cleanup-" + Guid.NewGuid().ToString("N"));
    private const string Password = "cleanup-test-only";

    public CertificateCleanupTests() => Directory.CreateDirectory(_folder);

    private static X509Certificate2 CreateCertificate(string subject = "CN=Cleanup Test", ECDsa? key = null)
    {
        using ECDsa? generated = key is null ? ECDsa.Create(ECCurve.NamedCurves.nistP384) : null;
        var request = new CertificateRequest(subject, key ?? generated!, HashAlgorithmName.SHA384);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(10));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void BulkUiPreviewsThenDeletesOnlyAfterConfirmation(bool confirm)
    {
        using X509Certificate2 certificate = CreateCertificate();
        CertificateFiles files = Program.ExportCertificate(certificate, Path.Combine(_folder, "sample.pfx"), Password);
        string unrelated = Path.Combine(_folder, "keep.txt");
        File.WriteAllText(unrelated, "unrelated");
        string nested = Path.Combine(_folder, "nested");
        Directory.CreateDirectory(nested);
        string nestedCertificate = Path.Combine(nested, "keep.cer");
        File.WriteAllBytes(nestedCertificate, certificate.RawData);
        using var console = new TestConsole();
        console.Profile.Width = 200;
        console.Profile.Capabilities.Interactive = true;
        console.Input.PushTextWithEnter(_folder);
        console.Input.PushTextWithEnter(Password);
        console.Input.PushKey(ConsoleKey.DownArrow); // Delete all listed matches.
        console.Input.PushKey(ConsoleKey.Enter);
        console.Input.PushTextWithEnter(confirm ? "y" : "n");

        new CertToolbox(console).CleanupCertificates();

        Assert.Contains("Cleanup preview", console.Output);
        Assert.Contains(certificate.GetCertHashString(HashAlgorithmName.SHA256), console.Output);
        Assert.True(console.Output.IndexOf("sample.cer", StringComparison.Ordinal) <
            console.Output.IndexOf("Delete 2 selected", StringComparison.Ordinal));
        Assert.Equal(!confirm, File.Exists(files.CerPath));
        Assert.Equal(!confirm, File.Exists(files.PfxPath));
        Assert.True(File.Exists(unrelated));
        Assert.True(File.Exists(nestedCertificate));
        Assert.DoesNotContain(Password, console.Output);
    }

    [Theory]
    [InlineData("RSA")]
    [InlineData("ML-DSA")]
    public void WindowsCleanupDeletesPersistedPfxKeys(string algorithm)
    {
        if (!OperatingSystem.IsWindows() || (algorithm == "ML-DSA" && !MLDsa.IsSupported)) return;
        using RSA? rsa = algorithm == "RSA" ? RSA.Create(2048) : null;
        using MLDsa? mlDsa = algorithm == "ML-DSA" ? MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44) : null;
        CertificateRequest request = rsa is not null
            ? new CertificateRequest("CN=Cleanup Algorithm", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest("CN=Cleanup Algorithm", mlDsa!);
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        CertificateFiles files = Program.ExportCertificate(certificate, Path.Combine(_folder, "sample.pfx"), Password);
        string storeName = "MiniCa.Cleanup.Tests." + Guid.NewGuid().ToString("N");
        using var store = new X509Store(storeName, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        store.Close();
        WindowsKeyReference? key = null;
        try
        {
            WindowsCertificateStore.ImportToStore(files, Password, StoreLocation.CurrentUser, storeName, includePrivateKey: true);
            CertificateCleanup plan = CertificateCleanup.Scan(_folder, [Password]);
            Assert.Empty(plan.Inventory.Errors);
            key = Assert.Single(plan.Keys);
            Assert.True(CngKey.Exists(key.Name, new CngProvider(key.Provider)));

            CleanupResult result = plan.Delete(plan.SelectAll());

            Assert.Empty(result.Errors);
            Assert.Equal(4, result.Deleted.Count); // PFX, CER, store entry, key.
            Assert.False(File.Exists(files.CerPath));
            Assert.False(File.Exists(files.PfxPath));
            Assert.False(CngKey.Exists(key.Name, new CngProvider(key.Provider)));
        }
        finally
        {
            store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
            foreach (X509Certificate2 remaining in store.Certificates)
            {
                using (remaining) store.Remove(remaining);
            }
            store.Close();
            Registry.CurrentUser.DeleteSubKeyTree(@"Software\Microsoft\SystemCertificates\" + storeName, throwOnMissingSubKey: false);
            if (key is not null && CngKey.Exists(key.Name, new CngProvider(key.Provider)))
                WindowsCertificateStore.DeleteKey(key);
        }
    }

    [Fact]
    public void PerCertificateUiAllowsCerToBeKeptWhileDeletingPfx()
    {
        using X509Certificate2 certificate = CreateCertificate();
        CertificateFiles files = Program.ExportCertificate(certificate, Path.Combine(_folder, "sample.pfx"), Password);
        using var console = new TestConsole();
        console.Profile.Width = 200;
        console.Profile.Capabilities.Interactive = true;
        console.Input.PushTextWithEnter(_folder);
        console.Input.PushTextWithEnter(Password);
        console.Input.PushKey(ConsoleKey.Enter); // Review each certificate/file.
        console.Input.PushKey(ConsoleKey.Spacebar); // Deselect the first (CER) file.
        console.Input.PushKey(ConsoleKey.Enter);
        console.Input.PushTextWithEnter("y");

        new CertToolbox(console).CleanupCertificates();

        Assert.True(File.Exists(files.CerPath));
        Assert.False(File.Exists(files.PfxPath));
    }

    [Fact]
    public void ChangedFileAbortsBeforeOtherFilesAreDeleted()
    {
        using X509Certificate2 certificate = CreateCertificate();
        CertificateFiles files = Program.ExportCertificate(certificate, Path.Combine(_folder, "sample.pfx"), Password);
        CertificateCleanup plan = CertificateCleanup.Scan(_folder, [Password]);
        File.WriteAllText(files.CerPath, "replaced after preview");

        CleanupResult result = plan.Delete(plan.SelectAll());

        Assert.Empty(result.Deleted);
        Assert.Contains(result.Errors, error => error.Contains("changed after the preview", StringComparison.Ordinal));
        Assert.Equal("replaced after preview", File.ReadAllText(files.CerPath));
        Assert.True(File.Exists(files.PfxPath));
    }

    [Fact]
    public void WindowsCleanupDeletesLegacyCspContainer()
    {
        if (!OperatingSystem.IsWindows()) return;
        string storeName = "MiniCa.Cleanup.Tests." + Guid.NewGuid().ToString("N");
        var parameters = new CspParameters(24, "Microsoft Enhanced RSA and AES Cryptographic Provider", storeName)
        {
            Flags = CspProviderFlags.NoPrompt,
        };
        using var store = new X509Store(storeName, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        try
        {
            using (var rsa = new RSACryptoServiceProvider(2048, parameters))
            {
                rsa.PersistKeyInCsp = true;
                var request = new CertificateRequest("CN=Cleanup CSP", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
                File.WriteAllBytes(Path.Combine(_folder, "legacy.cer"), certificate.RawData);
                store.Add(certificate);
            }
            store.Close();
            CertificateCleanup plan = CertificateCleanup.Scan(_folder, []);
            Assert.Equal(24u, Assert.Single(plan.Keys).ProviderType);

            CleanupResult result = plan.Delete(plan.SelectAll());

            Assert.Empty(result.Errors);
            Assert.Contains(result.Deleted, message => message.StartsWith("Private key:", StringComparison.Ordinal));
            parameters.Flags |= CspProviderFlags.UseExistingKey;
            Assert.Throws<CryptographicException>(() =>
            {
                if (OperatingSystem.IsWindows())
                {
                    using var missing = new RSACryptoServiceProvider(parameters);
                }
            });
        }
        finally
        {
            store.Close();
            store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
            foreach (X509Certificate2 certificate in store.Certificates)
            {
                using (certificate) store.Remove(certificate);
            }
            store.Close();
            Registry.CurrentUser.DeleteSubKeyTree(@"Software\Microsoft\SystemCertificates\" + storeName, throwOnMissingSubKey: false);
            parameters.Flags |= CspProviderFlags.UseExistingKey;
            try
            {
                using var remaining = new RSACryptoServiceProvider(parameters);
                remaining.PersistKeyInCsp = false;
                remaining.Clear();
            }
            catch (CryptographicException ex) when (ex.HResult == unchecked((int)0x80090016)) { }
        }
    }

    [Fact]
    public void LockedPfxAndPrivatePemAreExplicitFileOnlyTargets()
    {
        using X509Certificate2 certificate = CreateCertificate();
        string pfx = Path.Combine(_folder, "locked.pfx");
        File.WriteAllBytes(pfx, certificate.Export(X509ContentType.Pkcs12, Password));
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        string pem = Path.Combine(_folder, "private.key");
        File.WriteAllText(pem, key.ExportPkcs8PrivateKeyPem());
        File.WriteAllText(Path.Combine(_folder, "not-a-key.pem"), "keep unknown data");

        CertificateCleanup plan = CertificateCleanup.Scan(_folder, []);
        Assert.Empty(plan.Certificates);
        Assert.Empty(plan.StoreEntries);
        Assert.Equal(2, plan.Files.Count);
        Assert.Equal(1, plan.LockedPfxCount);
        Assert.Contains(plan.Warnings, warning => warning.Contains("Skipped unrecognized", StringComparison.Ordinal));
        CleanupResult result = plan.Delete(plan.SelectAll());

        Assert.Empty(result.Errors);
        Assert.False(File.Exists(pfx));
        Assert.False(File.Exists(pem));
        Assert.True(File.Exists(Path.Combine(_folder, "not-a-key.pem")));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void WindowsCleanupDeletesExactMatchesAndRetainsKeysSharedWithOtherCertificates(bool sharedKey)
    {
        if (!OperatingSystem.IsWindows()) return;
        string storeName = "MiniCa.Cleanup.Tests." + Guid.NewGuid().ToString("N");
        string keyName = storeName + ".key";
        CngProvider provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;
        using CngKey key = CngKey.Create(CngAlgorithm.ECDsaP384, keyName, new CngKeyCreationParameters
        {
            Provider = provider,
            ExportPolicy = CngExportPolicies.AllowExport | CngExportPolicies.AllowPlaintextExport,
        });
        using var algorithm = new ECDsaCng(key);
        using X509Certificate2 target = CreateCertificate(key: algorithm);
        using X509Certificate2 unrelated = CreateCertificate(key: sharedKey ? algorithm : null);
        using X509Certificate2 publicUnrelated = X509CertificateLoader.LoadCertificate(unrelated.RawData);
        string path = Path.Combine(_folder, "target.cer");
        File.WriteAllBytes(path, target.RawData);
        using var store = new X509Store(storeName, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        store.Add(target);
        store.Add(sharedKey ? unrelated : publicUnrelated);
        store.Close();
        try
        {
            CertificateCleanup plan = CertificateCleanup.Scan(_folder, []);
            Assert.Empty(plan.Inventory.Errors);
            WindowsStoreEntry entry = Assert.Single(plan.StoreEntries);
            Assert.Equal(target.RawData, entry.RawData);
            Assert.Equal(keyName, Assert.Single(plan.Keys).Name);

            CleanupResult result = plan.Delete(plan.SelectAll());

            Assert.Empty(result.Errors);
            Assert.False(File.Exists(path));
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            X509Certificate2Collection remaining = store.Certificates;
            try { Assert.Equal(unrelated.RawData, Assert.Single(remaining.Cast<X509Certificate2>()).RawData); }
            finally { foreach (X509Certificate2 certificate in remaining) certificate.Dispose(); }
            Assert.Equal(sharedKey, CngKey.Exists(keyName, provider));
            if (sharedKey)
                Assert.Contains(result.Retained, message => message.Contains("still referenced", StringComparison.Ordinal));
            else
                Assert.Contains(result.Deleted, message => message.StartsWith("Private key:", StringComparison.Ordinal));
        }
        finally
        {
            store.Close();
            store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
            foreach (X509Certificate2 certificate in store.Certificates)
            {
                using (certificate) store.Remove(certificate);
            }
            store.Close();
            Registry.CurrentUser.DeleteSubKeyTree(@"Software\Microsoft\SystemCertificates\" + storeName, throwOnMissingSubKey: false);
            if (CngKey.Exists(keyName, provider)) key.Delete();
        }
    }

    public void Dispose() => Directory.Delete(_folder, recursive: true);
}
