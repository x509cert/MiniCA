using System.Collections.Frozen;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32;

namespace MiniCa;

internal sealed record WindowsKeyReference(string Provider, string Name, uint ProviderType, bool MachineKey)
{
    internal string Id => $"{ProviderType}:{MachineKey}:{Provider.ToUpperInvariant()}\0{Name.ToUpperInvariant()}";
    internal string Description => $"{(ProviderType == 0 ? "CNG" : "CAPI")} {Provider}; {Name}; {(MachineKey ? "LocalMachine" : "CurrentUser")}";
}

internal sealed record WindowsStoreEntry(StoreLocation Location, string StoreName,
    string Fingerprint, byte[] RawData, bool HasPrivateKey, WindowsKeyReference? Key)
{
    internal string Path => $@"Cert:\{Location}\{StoreName}";
    internal string Id => $"{Path}\\{Fingerprint}";
}

internal sealed record WindowsStoreInventory(IReadOnlyList<WindowsStoreEntry> Entries, IReadOnlyList<string> Errors);

internal static partial class WindowsCertificateStore
{
    private const uint CertStoreCertificateContext = 1;
    private const uint CertificateKeyProviderInfoProperty = 2;
    private const uint DeleteKeySet = 0x10;
    private const uint MachineKeySet = 0x20;
    private const uint SilentProvider = 0x40;

    private static readonly FrozenSet<string> TrustStores = new[]
    {
        "Root", "CA", "TrustedPeople", "TrustedPublisher",
    }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    internal static void ImportToStore(CertificateFiles files, string password, StoreLocation location,
        string storeName, bool includePrivateKey)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Certificate-store installation is only available on Windows.");
        ImportToWindowsStore(files, password, location, storeName, includePrivateKey);
    }

    internal static void OpenCertificateUi(X509Certificate2 certificate, string? title = null)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("The Windows Certificate Viewer is only available on Windows.");
        OpenWindowsCertificateUi(certificate, title);
    }

    internal static string DescribeLocations(X509Certificate2 certificate)
    {
        if (!OperatingSystem.IsWindows())
            return "Stores: Windows certificate-store lookup is not available on this platform.";
        return DescribeWindowsLocations(certificate);
    }

    internal static X509Certificate2 LoadMatchingCertificate(X509Certificate2 expected,
        StoreLocation location, string storeName)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Windows certificate-store selection is only available on Windows.");
        using var store = new X509Store(storeName, location);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        X509Certificate2Collection certificates = store.Certificates;
        try
        {
            foreach (X509Certificate2 certificate in certificates)
            {
                if (!certificate.RawData.AsSpan().SequenceEqual(expected.RawData)) continue;
                if (!certificate.HasPrivateKey)
                    throw new CaToolException($@"The matching certificate in Cert:\{location}\{storeName} has no private-key association.");
                return new X509Certificate2(certificate);
            }
            throw new CaToolException($@"Certificate {expected.Thumbprint} (SHA-1 thumbprint) was not found in Cert:\{location}\{storeName}.");
        }
        finally
        {
            foreach (X509Certificate2 certificate in certificates)
                certificate.Dispose();
        }
    }

    [SupportedOSPlatform("windows")]
    private static string DescribeWindowsLocations(X509Certificate2 certificate)
    {
        byte[] rawData = certificate.RawData;
        WindowsStoreInventory inventory = ReadInventory();
        string[] matches = [.. inventory.Entries.Where(entry => entry.RawData.AsSpan().SequenceEqual(rawData))
            .Select(entry => $"{entry.Path} ({(entry.HasPrivateKey ? "private key associated" : "certificate only; no private key")})")];
        string description = matches.Length > 0
            ? $"Stores (logical): {string.Join("; ", matches)}"
            : inventory.Errors.Count > 0
                ? "Stores: No matching certificate found in readable stores."
                : "Stores: No matching certificate found in CurrentUser or LocalMachine stores (may be file/in-memory only).";
        if (inventory.Errors.Count > 0)
            description += $"\nStore lookup errors: {string.Join("; ", inventory.Errors)}";
        return description;
    }

    internal static WindowsStoreInventory ReadInventory()
    {
        if (!OperatingSystem.IsWindows())
            return new WindowsStoreInventory([], ["Windows certificate stores are not available on this platform."]);
        return ReadWindowsInventory();
    }

    [SupportedOSPlatform("windows")]
    private static WindowsStoreInventory ReadWindowsInventory()
    {
        List<WindowsStoreEntry> entries = [];
        List<string> errors = [];
        foreach (StoreLocation location in new[] { StoreLocation.CurrentUser, StoreLocation.LocalMachine })
        {
            string[] storeNames;
            try
            {
                using RegistryKey? stores = (location == StoreLocation.CurrentUser ? Registry.CurrentUser : Registry.LocalMachine)
                    .OpenSubKey(@"Software\Microsoft\SystemCertificates");
                storeNames = stores?.GetSubKeyNames() ?? [];
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
            {
                errors.Add($"{location}: {ex.Message}");
                continue;
            }

            foreach (string storeName in storeNames.Order(StringComparer.OrdinalIgnoreCase))
            {
                string path = $@"Cert:\{location}\{storeName}";
                try
                {
                    using var store = new X509Store(storeName, location);
                    store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                    X509Certificate2Collection certificates = store.Certificates;
                    try
                    {
                        foreach (X509Certificate2 stored in certificates)
                        {
                            WindowsKeyReference? key = null;
                            try
                            {
                                if (stored.HasPrivateKey)
                                {
                                    key = ReadKeyReference(stored);
                                    if (key is null)
                                        errors.Add($"{path}\\{stored.Thumbprint}: private-key container metadata is unavailable.");
                                }
                            }
                            catch (CryptographicException ex)
                            {
                                errors.Add($"{path}\\{stored.Thumbprint}: {ex.Message}");
                            }
                            entries.Add(new WindowsStoreEntry(location, storeName,
                                stored.GetCertHashString(HashAlgorithmName.SHA256), stored.RawData, stored.HasPrivateKey, key));
                        }
                    }
                    finally
                    {
                        foreach (X509Certificate2 stored in certificates)
                            stored.Dispose();
                    }
                }
                catch (Exception ex) when (ex is CryptographicException or UnauthorizedAccessException or SecurityException or IOException)
                {
                    errors.Add($"{path}: {ex.Message}");
                }
            }
        }

        return new WindowsStoreInventory(entries, errors);
    }

    internal static void RemoveCertificate(WindowsStoreEntry entry)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Windows certificate-store cleanup is only available on Windows.");
        using var store = new X509Store(entry.StoreName, entry.Location);
        store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
        X509Certificate2Collection certificates = store.Certificates;
        try
        {
            foreach (X509Certificate2 certificate in certificates)
            {
                if (!certificate.RawData.AsSpan().SequenceEqual(entry.RawData)) continue;
                WindowsKeyReference? currentKey = ReadKeyReference(certificate);
                if (currentKey?.Id != entry.Key?.Id || certificate.HasPrivateKey != entry.HasPrivateKey)
                    throw new CaToolException($"{entry.Id}: private-key association changed after the preview; rescan before deleting.");
                store.Remove(certificate);
                return;
            }
            throw new CaToolException($"{entry.Id}: certificate is no longer present; rescan before deleting.");
        }
        finally
        {
            foreach (X509Certificate2 certificate in certificates) certificate.Dispose();
        }
    }

    internal static void DeleteKey(WindowsKeyReference key)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Windows private-key cleanup is only available on Windows.");
        if (key.ProviderType == 0)
        {
            using CngKey existing = CngKey.Open(key.Name, new CngProvider(key.Provider),
                CngKeyOpenOptions.Silent | (key.MachineKey ? CngKeyOpenOptions.MachineKey : CngKeyOpenOptions.None));
            existing.Delete();
        }
        else if (!CryptAcquireContext(out _, key.Name, key.Provider, key.ProviderType,
            DeleteKeySet | SilentProvider | (key.MachineKey ? MachineKeySet : 0u)))
        {
            int error = Marshal.GetLastPInvokeError();
            throw new CryptographicException($"Could not delete the key container: {new System.ComponentModel.Win32Exception(error).Message} (0x{error:X8}).");
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct KeyProviderInfo
    {
        internal nint ContainerName;
        internal nint ProviderName;
        internal uint ProviderType;
        internal uint Flags;
        internal uint ParameterCount;
        internal nint Parameters;
        internal uint KeySpec;
    }

    private static WindowsKeyReference? ReadKeyReference(X509Certificate2 certificate)
    {
        uint size = 0;
        bool available = CertGetCertificateContextProperty(certificate.Handle, CertificateKeyProviderInfoProperty, nint.Zero, ref size);
        int propertyError = Marshal.GetLastPInvokeError();
        GC.KeepAlive(certificate);
        if (!available)
        {
            if (propertyError == unchecked((int)0x80092004)) return null; // CRYPT_E_NOT_FOUND.
            throw new CryptographicException(propertyError);
        }
        nint buffer = Marshal.AllocHGlobal(checked((int)size));
        try
        {
            if (!CertGetCertificateContextProperty(certificate.Handle, CertificateKeyProviderInfoProperty, buffer, ref size))
                throw new CryptographicException(Marshal.GetLastPInvokeError());
            KeyProviderInfo info = Marshal.PtrToStructure<KeyProviderInfo>(buffer);
            string? name = Marshal.PtrToStringUni(info.ContainerName);
            string? provider = Marshal.PtrToStringUni(info.ProviderName);
            if (string.IsNullOrEmpty(name) || string.IsNullOrEmpty(provider))
                throw new CryptographicException("The private-key container or provider name is missing.");
            return new WindowsKeyReference(provider, name, info.ProviderType, (info.Flags & MachineKeySet) != 0);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
            GC.KeepAlive(certificate);
        }
    }

    [LibraryImport("crypt32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CertGetCertificateContextProperty(nint certificate, uint property, nint data, ref uint size);

    [LibraryImport("advapi32.dll", EntryPoint = "CryptAcquireContextW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptAcquireContext(out nint provider, string container, string providerName, uint providerType, uint flags);

    internal static string? TryCreateCertificateFileUri(string path)
    {
        if (!OperatingSystem.IsWindows()) return null;
        string ext = Path.GetExtension(path);
        if (!string.Equals(ext, ".cer", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(ext, ".crt", StringComparison.OrdinalIgnoreCase))
            return null;
        try
        {
            return new Uri(Path.GetFullPath(path)).AbsoluteUri;
        }
        catch (Exception ex) when (ex is UriFormatException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    [SupportedOSPlatform("windows")]
    private static void ImportToWindowsStore(CertificateFiles files, string password, StoreLocation location,
        string storeName, bool includePrivateKey)
    {
        if (includePrivateKey && TrustStores.Contains(storeName))
            throw new CaToolException("Install private keys in Personal or Web Hosting, not a trust store.");
        using var store = new X509Store(storeName, location);
        store.Open(OpenFlags.ReadWrite);
        X509KeyStorageFlags flags = X509KeyStorageFlags.PersistKeySet |
            (location == StoreLocation.LocalMachine ? X509KeyStorageFlags.MachineKeySet : X509KeyStorageFlags.UserKeySet);
        using X509Certificate2 certificate = includePrivateKey
            ? X509CertificateLoader.LoadPkcs12FromFile(files.PfxPath, password, flags, CertificateEngine.PfxLoaderLimits)
            : X509CertificateLoader.LoadCertificateFromFile(files.CerPath);
        if (includePrivateKey && !certificate.HasPrivateKey)
            throw new CaToolException("The PFX does not contain a private key.");
        store.Add(certificate);
    }

    [SupportedOSPlatform("windows")]
    private static void OpenWindowsCertificateUi(X509Certificate2 certificate, string? title)
    {
        bool opened = CryptUIDlgViewContext(CertStoreCertificateContext, certificate.Handle, nint.Zero, title, 0, nint.Zero);
        GC.KeepAlive(certificate);
        if (!opened)
        {
            int error = Marshal.GetLastPInvokeError();
            if (error == 1223) return; // ERROR_CANCELLED
            string detail = error != 0 ? $" {new System.ComponentModel.Win32Exception(error).Message}" : "";
            throw new CaToolException($"Could not open the Windows Certificate Viewer.{detail}");
        }
    }

    [LibraryImport("cryptui.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptUIDlgViewContext(
        uint dwContextType,
        nint pvContext,
        nint hwnd,
        string? pwszTitle,
        uint dwFlags,
        nint pvReserved);
}
