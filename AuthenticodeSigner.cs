using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace MiniCa;

internal sealed record AuthenticodeSigningResult(string Path, string Subject, string CertificateSha256);

internal static partial class AuthenticodeSigner
{
    internal const string DefaultTimestampUrl = "http://timestamp.digicert.com";

    internal static string? ResolveTimestampUrl(string? value, bool defaultToDigiCert)
    {
        string? candidate = string.IsNullOrWhiteSpace(value)
            ? (defaultToDigiCert ? DefaultTimestampUrl : null)
            : value.Trim();
        if (candidate is null)
            return null;
        if (candidate.Equals("none", StringComparison.OrdinalIgnoreCase) ||
            candidate.Equals("off", StringComparison.OrdinalIgnoreCase) ||
            candidate.Equals("false", StringComparison.OrdinalIgnoreCase) ||
            candidate == "0")
            return null;
        if (!Uri.TryCreate(candidate, UriKind.Absolute, out Uri? uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
            throw new CaToolException("Timestamp server must be an absolute http:// or https:// URL, or 'none' to disable timestamping.");
        return uri.AbsoluteUri;
    }

    internal static AuthenticodeSigningResult Sign(string path, string certificatePath, string? password) =>
        Sign(path, certificatePath, password, timestampUrl: null);

    internal static AuthenticodeSigningResult Sign(string path, string certificatePath, string? password, string? timestampUrl)
    {
        if (!OperatingSystem.IsWindows())
            throw new CaToolException("Authenticode signing requires Windows.");
        timestampUrl = ResolveTimestampUrl(timestampUrl, defaultToDigiCert: false);

        string fullPath = Path.GetFullPath(path);
        if (!File.Exists(fullPath))
            throw new CaToolException($"file to sign not found: {path}");
        CertificateEngine.CertificateFileProbe probe = CertificateEngine.ProbeCertificateFile(certificatePath);
        if (!probe.IsPfx)
            throw new CaToolException("Authenticode signing requires a PFX or P12 containing the signing certificate and private key.");
        if (string.Equals(fullPath, Path.GetFullPath(certificatePath), StringComparison.OrdinalIgnoreCase))
            throw new CaToolException("The file to sign must not be the signing PFX.");

        X509Certificate2Collection certificates;
        try
        {
            // The Windows signer needs a temporary key container, not an ephemeral CNG key.
            certificates = probe.Raw is not null
                ? X509CertificateLoader.LoadPkcs12Collection(probe.Raw, password,
                    X509KeyStorageFlags.DefaultKeySet, CertificateEngine.PfxLoaderLimits)
                : X509CertificateLoader.LoadPkcs12CollectionFromFile(probe.Path, password,
                    X509KeyStorageFlags.DefaultKeySet, CertificateEngine.PfxLoaderLimits);
        }
        catch (CryptographicException ex)
        {
            throw new CaToolException($"could not open signing PFX (wrong passphrase?): {ex.Message}");
        }

        try
        {
            X509Certificate2[] signers = [.. certificates.Cast<X509Certificate2>().Where(cert => cert.HasPrivateKey)];
            if (signers.Length != 1)
                throw new CaToolException("The signing PFX must contain exactly one certificate with a private key.");
            X509Certificate2 signer = signers[0];
            ValidateCertificate(signer);

            string temporaryPath = Path.Combine(Path.GetDirectoryName(fullPath)!,
                $".minica-sign-{Guid.NewGuid():N}{Path.GetExtension(fullPath)}");
            try
            {
                File.Copy(fullPath, temporaryPath);
                SignNative(temporaryPath, signer, certificates, timestampUrl);
                File.Move(temporaryPath, fullPath, overwrite: true);
            }
            finally
            {
                File.Delete(temporaryPath);
            }
            return new AuthenticodeSigningResult(fullPath, signer.Subject,
                signer.GetCertHashString(HashAlgorithmName.SHA256));
        }
        finally
        {
            foreach (X509Certificate2 certificate in certificates)
                certificate.Dispose();
        }
    }

    internal static void ValidateCertificate(X509Certificate2 certificate)
    {
        if (!certificate.HasPrivateKey)
            throw new CaToolException("The Authenticode signing certificate must have a private key.");
        if (certificate.Extensions.OfType<X509BasicConstraintsExtension>().Any(ext => ext.CertificateAuthority))
            throw new CaToolException("Choose a leaf code-signing certificate, not a CA certificate.");
        DateTime now = DateTime.UtcNow;
        if (now < certificate.NotBefore.ToUniversalTime() || now > certificate.NotAfter.ToUniversalTime())
            throw new CaToolException("The Authenticode signing certificate is not currently valid.");
        if (!certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>()
            .Any(ext => ext.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == CertificateUsage.CodeSigningOid)))
            throw new CaToolException("The Authenticode signing certificate must explicitly allow Code Signing (codeSigning).");
        if (certificate.Extensions.OfType<X509KeyUsageExtension>()
            .Any(ext => !ext.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature)))
            throw new CaToolException("The Authenticode signing certificate must allow digital signatures.");
        using RSA? rsa = certificate.GetRSAPrivateKey();
        using MLDsa? mlDsa = CertificateUsage.MlDsaName(certificate.PublicKey.Oid.Value ?? "") is not null
            ? certificate.GetMLDsaPrivateKey() : null;
        if (rsa is null && mlDsa is null)
            throw new CaToolException("Authenticode signing requires an RSA or ML-DSA certificate. ECDSA is not supported.");
    }

    [SupportedOSPlatform("windows")]
    private static unsafe void SignNative(string path, X509Certificate2 certificate, X509Certificate2Collection certificates,
        string? timestampUrl)
    {
        nint store = CertOpenStore(2, 0, 0, 0, 0); // CERT_STORE_PROV_MEMORY
        if (store == 0)
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        try
        {
            using var chain = new X509Chain();
            CertificateEngine.ConfigureInspectionChain(chain, certificate, certificates);
            // Collect the available chain without requiring the test CA to be trusted.
            _ = chain.Build(certificate);
            foreach (X509ChainElement element in chain.ChainElements)
            {
                X509Certificate2 item = element.Certificate;
                if (!item.RawData.AsSpan().SequenceEqual(certificate.RawData) &&
                    item.SubjectName.RawData.AsSpan().SequenceEqual(item.IssuerName.RawData))
                    continue;
                if (!CertAddCertificateContextToStore(store, item.Handle, 4, 0)) // CERT_STORE_ADD_ALWAYS
                    throw new Win32Exception(Marshal.GetLastPInvokeError());
            }
            using var fileHandle = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.Read);
            fixed (char* fileName = path)
            fixed (char* timestamp = timestampUrl)
            {
                uint index = 0;
                var file = new SignerFileInfo
                {
                    Size = (uint)sizeof(SignerFileInfo),
                    FileName = fileName,
                    File = fileHandle.DangerousGetHandle(),
                };
                var subject = new SignerSubjectInfo
                {
                    Size = (uint)sizeof(SignerSubjectInfo),
                    Index = &index,
                    Choice = 1,
                    File = &file,
                };
                var storeInfo = new SignerCertStoreInfo
                {
                    Size = (uint)sizeof(SignerCertStoreInfo),
                    Certificate = certificate.Handle,
                    Policy = 1,
                    Store = store, // SIGNER_CERT_POLICY_STORE: embed the explicitly collected non-root chain.
                };
                var signer = new SignerCert
                {
                    Size = (uint)sizeof(SignerCert),
                    Choice = 2,
                    StoreInfo = &storeInfo,
                };
                var signature = new SignerSignatureInfo
                {
                    Size = (uint)sizeof(SignerSignatureInfo),
                    HashAlgorithm = 0x800c, // CALG_SHA_256
                };
                int result = SignerSignEx(0, &subject, &signer, &signature, 0, (nint)timestamp, 0, 0, out nint context);
                try
                {
                    if (result < 0)
                    {
                        string details = timestampUrl is null
                            ? "The file format must have a registered Windows Authenticode SIP provider."
                            : "The file format must have a registered Windows Authenticode SIP provider, and the timestamp server must be reachable.";
                        throw new CaToolException($"Authenticode signing failed (0x{result:X8}): " +
                            $"{Marshal.GetExceptionForHR(result)?.Message} " +
                            details);
                    }
                }
                finally
                {
                    if (context != 0) _ = SignerFreeSignerContext(context);
                }
            }
        }
        finally
        {
            CertCloseStore(store, 0);
            GC.KeepAlive(certificates);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct SignerFileInfo
    {
        internal uint Size;
        internal char* FileName;
        internal nint File;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct SignerSubjectInfo
    {
        internal uint Size;
        internal uint* Index;
        internal uint Choice;
        internal SignerFileInfo* File;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SignerCertStoreInfo
    {
        internal uint Size;
        internal nint Certificate;
        internal uint Policy;
        internal nint Store;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct SignerCert
    {
        internal uint Size;
        internal uint Choice;
        internal SignerCertStoreInfo* StoreInfo;
        internal nint Window;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SignerSignatureInfo
    {
        internal uint Size;
        internal uint HashAlgorithm;
        internal uint AttributeChoice;
        internal nint AuthenticodeAttributes;
        internal nint AuthenticatedAttributes;
        internal nint UnauthenticatedAttributes;
    }

    [LibraryImport("mssign32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int SignerSignEx(uint flags, SignerSubjectInfo* subject, SignerCert* certificate,
        SignerSignatureInfo* signature, nint provider, nint timestamp, nint request, nint sipData, out nint context);

    [LibraryImport("mssign32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int SignerFreeSignerContext(nint context);

    [LibraryImport("crypt32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint CertOpenStore(nint provider, uint encoding, nint cryptProvider, uint flags, nint parameter);

    [LibraryImport("crypt32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CertAddCertificateContextToStore(nint store, nint certificate, uint disposition, nint context);

    [LibraryImport("crypt32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CertCloseStore(nint store, uint flags);
}
