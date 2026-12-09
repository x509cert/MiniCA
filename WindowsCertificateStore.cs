using System.Collections.Frozen;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;

namespace MiniCa;

internal static partial class WindowsCertificateStore
{
    private const uint CertStoreCertificateContext = 1;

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
