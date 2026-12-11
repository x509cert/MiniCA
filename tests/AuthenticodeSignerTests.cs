using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Spectre.Console.Testing;

namespace MiniCa.Tests;

public sealed class AuthenticodeSignerTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "minica-sign-" + Guid.NewGuid().ToString("N"));
    private const string Password = "signing-test-only";

    public AuthenticodeSignerTests() => Directory.CreateDirectory(_directory);

    [Theory]
    [InlineData("ascii")]
    [InlineData("utf8")]
    [InlineData("unicode")]
    [InlineData("dll")]
    public void CliCreatesSha256AuthenticodeSignaturesThatDetectTampering(string format)
    {
        if (!OperatingSystem.IsWindows()) return;
        using X509Certificate2 certificate = CreateCertificate();
        string pfx = Path.Combine(_directory, "publisher.pfx");
        Program.ExportCertificate(certificate, pfx, Password);
        string path = Path.Combine(_directory, $"signed [object] 'test.{(format == "dll" ? "dll" : "ps1")}");
        Encoding encoding = format switch
        {
            "unicode" => Encoding.Unicode,
            "utf8" => new UTF8Encoding(encoderShouldEmitUTF8Identifier: true),
            _ => Encoding.ASCII,
        };
        if (format == "dll")
            File.Copy(typeof(Program).Assembly.Location, path);
        else
            File.WriteAllText(path, "Write-Output 'Hello from a signed script'\r\n", encoding);

        Assert.Equal(0, Program.Main(["-Sign", "-In", path, "-Certificate", pfx, "-Password", Password, "-Timestamp", "none"]));
        SignatureResult signature = InspectSignature(path);
        Assert.Equal(certificate.Thumbprint, signature.Thumbprint);
        Assert.Equal("Authenticode", signature.SignatureType);
        AssertSignatureTrust(signature);
        if (format != "dll")
        {
            string text = File.ReadAllText(path);
            Assert.StartsWith("Write-Output 'Hello from a signed script'", text);
            Assert.Contains("# SIG # Begin signature block", text);
            Assert.Equal("2.16.840.1.101.3.4.2.1", signature.DigestAlgorithm);

            AuthenticodeSigner.Sign(path, pfx, Password);
            Assert.Single(File.ReadAllText(path).Split("# SIG # Begin signature block").Skip(1));
            AssertSignatureTrust(InspectSignature(path));
            File.WriteAllText(path, File.ReadAllText(path).Replace("Hello", "Jello", StringComparison.Ordinal), encoding);
        }
        else
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.ReadWrite);
            stream.Position = 0x40; // Change the hashed DOS stub without damaging the PE headers.
            int original = stream.ReadByte();
            stream.Position--;
            stream.WriteByte((byte)(original ^ 1));
        }
        Assert.Equal("HashMismatch", InspectSignature(path).Status);
        Assert.Empty(Directory.GetFiles(_directory, ".minica-sign-*"));
    }

    [Theory]
    [InlineData("ca", "leaf code-signing")]
    [InlineData("public-only", "private key")]
    [InlineData("expired", "not currently valid")]
    [InlineData("future", "not currently valid")]
    [InlineData("server-only", "Code Signing")]
    [InlineData("no-eku", "Code Signing")]
    [InlineData("wrong-ku", "digital signatures")]
    [InlineData("ecc", "RSA or ML-DSA")]
    public void RejectsUnsuitableCertificates(string kind, string message)
    {
        using X509Certificate2 certificate = CreateCertificate(kind);
        Assert.Contains(message, Assert.Throws<CaToolException>(
            () => AuthenticodeSigner.ValidateCertificate(certificate)).Message);
    }

    [Fact]
    public void AcceptsMlDsaCertificatesForAuthenticodeSigning()
    {
        if (!MLDsa.IsSupported) return;
        using X509Certificate2 certificate = CreateCertificate("mldsa");
        AuthenticodeSigner.ValidateCertificate(certificate);
    }

    [Theory]
    [InlineData(null, "http://timestamp.digicert.com/")]
    [InlineData("none", null)]
    [InlineData("off", null)]
    [InlineData("http://timestamp.digicert.com", "http://timestamp.digicert.com/")]
    public void TimestampResolutionSupportsDefaultOverrideAndDisable(string? input, string? expected)
    {
        Assert.Equal(expected, AuthenticodeSigner.ResolveTimestampUrl(input, defaultToDigiCert: true));
    }

    [Fact]
    public void TimestampResolutionRejectsUnsupportedSchemes()
    {
        Assert.Contains("http:// or https://", Assert.Throws<CaToolException>(
            () => AuthenticodeSigner.ResolveTimestampUrl("file://timestamp", defaultToDigiCert: false)).Message);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void SigningFailuresPreserveTheOriginalFileAndRemoveTemporaryFiles(bool wrongPassword)
    {
        if (!OperatingSystem.IsWindows()) return;
        using X509Certificate2 certificate = CreateCertificate();
        string pfx = Path.Combine(_directory, "publisher.pfx");
        Program.ExportCertificate(certificate, pfx, Password);
        string path = Path.Combine(_directory, wrongPassword ? "script.ps1" : "unsupported.txt");
        byte[] original = Encoding.ASCII.GetBytes("Write-Output 'Do not change me'\r\n");
        File.WriteAllBytes(path, original);

        CaToolException error = Assert.Throws<CaToolException>(
            () => AuthenticodeSigner.Sign(path, pfx, wrongPassword ? "incorrect" : Password));

        Assert.Contains(wrongPassword ? "passphrase" : "SIP provider", error.Message);
        Assert.Equal(original, File.ReadAllBytes(path));
        Assert.Empty(Directory.GetFiles(_directory, ".minica-sign-*"));
    }

    [Fact]
    public void EmbedsTheBundledIntermediateWithoutInstallingOrEmbeddingTheRoot()
    {
        if (!OperatingSystem.IsWindows()) return;
        var options = new CertificateOptions
        {
            Role = CertRole.Root,
            Subject = "CN=Authenticode Chain Test Root",
            KeyType = KeyType.Rsa,
            KeySize = 2048,
            Days = 20,
        };
        using X509Certificate2 root = Program.CreateCertificate(options);
        string rootPath = Path.Combine(_directory, "root.pfx");
        Program.ExportCertificate(root, rootPath, Password);
        using X509Certificate2 intermediate = Program.CreateCertificate(options with
        {
            Role = CertRole.Subordinate,
            Subject = "CN=Authenticode Chain Test Issuer",
            Days = 10,
            IssuerPath = rootPath,
            IssuerPassword = Password,
            Eku = "codeSigning",
        });
        string issuerPath = Path.Combine(_directory, "issuer.pfx");
        Program.ExportCertificate(intermediate, issuerPath, Password);
        using X509Certificate2 leaf = Program.CreateCertificate(options with
        {
            Role = CertRole.Leaf,
            Subject = "CN=Authenticode Chain Test Publisher",
            Days = 5,
            IssuerPath = issuerPath,
            IssuerPassword = Password,
            Eku = "codeSigning",
            KeyUsage = "digitalSignature",
        });
        using X509Certificate2 publicIntermediate = X509CertificateLoader.LoadCertificate(intermediate.RawData);
        using X509Certificate2 publicRoot = X509CertificateLoader.LoadCertificate(root.RawData);
        var bundle = new X509Certificate2Collection { leaf, publicIntermediate, publicRoot };
        string pfx = Path.Combine(_directory, "bundle.pfx");
        File.WriteAllBytes(pfx, bundle.Export(X509ContentType.Pkcs12, Password)!);
        string path = Path.Combine(_directory, "script.ps1");
        File.WriteAllText(path, "Write-Output 'Hello'\r\n", Encoding.ASCII);

        AuthenticodeSigner.Sign(path, pfx, Password);

        SignatureResult signature = InspectSignature(path);
        Assert.Equal(leaf.Thumbprint, signature.Thumbprint);
        Assert.Contains(intermediate.Thumbprint, signature.EmbeddedCertificates);
        Assert.DoesNotContain(root.Thumbprint, signature.EmbeddedCertificates);
        Assert.False(CertificateEngine.EvaluateTrust(leaf, [intermediate, root]).IsTrusted);
    }

    [Theory]
    [InlineData("-Sign")]
    [InlineData("-Sign", "script.ps1")]
    [InlineData("-Sign", "-Root")]
    [InlineData("-Sign", "one.ps1", "two.ps1", "-Certificate", "publisher.pfx")]
    public void CliRejectsMissingInputsConflictingModesAndExtraPositionals(params string[] args)
    {
        Assert.Equal(2, Program.Main(args));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ToolboxSignsOnlyAfterConfirmationWithoutDisplayingThePassphrase(bool confirm)
    {
        if (!OperatingSystem.IsWindows()) return;
        using X509Certificate2 certificate = CreateCertificate();
        string pfx = Path.Combine(_directory, "publisher.pfx");
        Program.ExportCertificate(certificate, pfx, Password);
        string path = Path.Combine(_directory, "script.ps1");
        const string Original = "Write-Output 'Hello'\r\n";
        File.WriteAllText(path, Original, Encoding.ASCII);
        using var console = new TestConsole();
        console.Profile.Width = 200;
        console.Profile.Capabilities.Interactive = true;
        Select(console, 8);
        Select(console, CertToolbox.CertificateFileChoices("*.pfx", "*.p12").Length);
        console.Input.PushTextWithEnter(pfx);
        console.Input.PushTextWithEnter(Password);
        string workingDirectory = Environment.CurrentDirectory;
        Select(console, CertToolbox.SigningFileChoices(workingDirectory).Length
            + Directory.GetDirectories(workingDirectory).Length
            + (Directory.GetParent(workingDirectory) is null ? 0 : 1));
        console.Input.PushTextWithEnter(_directory);
        Select(console, 0);
        console.Input.PushTextWithEnter("none");
        console.Input.PushTextWithEnter(confirm ? "y" : "n");
        Select(console, 9);

        Assert.Equal(0, new CertToolbox(console).RunLoop());

        Assert.Contains("Review Authenticode signing", console.Output);
        Assert.Contains("script.ps1", console.Output);
        Assert.DoesNotContain(Password, console.Output);
        Assert.DoesNotContain("Operation failed", console.Output);
        Assert.Equal(confirm, console.Output.Contains("Authenticode signed", StringComparison.Ordinal));
        if (confirm)
            Assert.Equal(certificate.Thumbprint, InspectSignature(path).Thumbprint);
        else
            Assert.Equal(Original, File.ReadAllText(path));
    }

    private static X509Certificate2 CreateCertificate(string kind = "signer")
    {
        using RSA rsa = RSA.Create(2048);
        using ECDsa? ecc = kind == "ecc" ? ECDsa.Create(ECCurve.NamedCurves.nistP384) : null;
        using MLDsa? mlDsa = kind == "mldsa" ? MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44) : null;
        CertificateRequest request = mlDsa is not null ? new("CN=Authenticode Test Publisher", mlDsa)
            : ecc is not null ? new("CN=Authenticode Test Publisher", ecc, HashAlgorithmName.SHA384)
            : new("CN=Authenticode Test Publisher", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(kind == "ca", false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            kind == "wrong-ku" ? X509KeyUsageFlags.KeyEncipherment : X509KeyUsageFlags.DigitalSignature, true));
        if (kind != "no-eku")
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection
            {
                new(kind == "server-only" ? CertificateUsage.ServerAuthOid : CertificateUsage.CodeSigningOid),
            }, false));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        X509Certificate2 certificate = request.CreateSelfSigned(
            kind == "future" ? now.AddDays(1) : now.AddDays(-2),
            kind == "expired" ? now.AddDays(-1) : now.AddDays(2));
        if (kind != "public-only") return certificate;
        using (certificate)
            return X509CertificateLoader.LoadCertificate(certificate.RawData);
    }

    private sealed record SignatureResult(string Status, string? Thumbprint, string SignatureType, string? DigestAlgorithm,
        string StatusMessage, string[] EmbeddedCertificates);

    private static void AssertSignatureTrust(SignatureResult signature)
    {
        // Windows PowerShell reports CERT_E_UNTRUSTEDROOT as UnknownError for these self-signed test certificates.
        if (signature.Status == "UnknownError")
            Assert.Equal(new Win32Exception(unchecked((int)0x800B0109)).Message.Trim().TrimEnd('.'),
                signature.StatusMessage.Trim().TrimEnd('.'));
        else
            Assert.Contains(signature.Status, new[] { "Valid", "NotTrusted" });
    }

    private static SignatureResult InspectSignature(string path)
    {
        var startInfo = new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),
            @"WindowsPowerShell\v1.0\powershell.exe"))
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        startInfo.ArgumentList.Add("-NoProfile");
        startInfo.ArgumentList.Add("-NonInteractive");
        startInfo.ArgumentList.Add("-Command");
        startInfo.ArgumentList.Add("""
            $ErrorActionPreference = 'Stop'
            Import-Module Microsoft.PowerShell.Security
            $s = Get-AuthenticodeSignature -LiteralPath $env:MINICA_SIGNED_FILE
            $digest = $null
            $embedded = @()
            if ([IO.Path]::GetExtension($env:MINICA_SIGNED_FILE) -eq '.ps1') {
                Add-Type -AssemblyName System.Security
                $text = [IO.File]::ReadAllText($env:MINICA_SIGNED_FILE)
                $block = (($text -split '# SIG # Begin signature block')[1] -split '# SIG # End signature block')[0]
                $cms = New-Object System.Security.Cryptography.Pkcs.SignedCms
                $cms.Decode([Convert]::FromBase64String($block.Replace('#', '')))
                $cms.CheckSignature($true)
                $digest = $cms.SignerInfos[0].DigestAlgorithm.Value
                $embedded = @($cms.Certificates | ForEach-Object { $_.Thumbprint })
            }
            @{ Status = $s.Status.ToString(); Thumbprint = $s.SignerCertificate.Thumbprint; SignatureType = $s.SignatureType.ToString(); DigestAlgorithm = $digest; StatusMessage = $s.StatusMessage; EmbeddedCertificates = $embedded } | ConvertTo-Json -Compress
            """);
        startInfo.Environment["MINICA_SIGNED_FILE"] = path;
        startInfo.Environment["PSModulePath"] = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),
            @"WindowsPowerShell\v1.0\Modules");
        using var process = Process.Start(startInfo)!;
        Task<string> output = process.StandardOutput.ReadToEndAsync();
        Task<string> error = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(30000))
        {
            process.Kill(entireProcessTree: true);
            throw new TimeoutException("Windows PowerShell signature verification timed out.");
        }
        Assert.True(process.ExitCode == 0, error.GetAwaiter().GetResult());
        return JsonSerializer.Deserialize<SignatureResult>(output.GetAwaiter().GetResult())!;
    }

    private static void Select(TestConsole console, int index)
    {
        for (int i = 0; i < index; i++) console.Input.PushKey(ConsoleKey.DownArrow);
        console.Input.PushKey(ConsoleKey.Enter);
    }

    public void Dispose() => Directory.Delete(_directory, recursive: true);
}
