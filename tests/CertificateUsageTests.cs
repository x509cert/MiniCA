using System.Security.Cryptography.X509Certificates;
using Spectre.Console.Testing;

namespace MiniCa.Tests;

public sealed class CertificateUsageTests
{
    [Theory]
    [InlineData(0, "serverAuth", X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment)]
    [InlineData(0, "clientAuth", X509KeyUsageFlags.DigitalSignature)]
    [InlineData(0, "codeSigning", X509KeyUsageFlags.DigitalSignature)]
    [InlineData(0, "emailProtection", X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment)]
    [InlineData(0, "serverAuth,clientAuth,codeSigning", X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment)]
    [InlineData(1, "serverAuth", X509KeyUsageFlags.DigitalSignature)]
    [InlineData(2, "emailProtection", X509KeyUsageFlags.DigitalSignature)]
    [InlineData(0, "1.3.6.1.5.5.7.3.3", X509KeyUsageFlags.DigitalSignature)]
    public void EkuSelectionsSuggestCompatibleKeyUsages(int keyType, string eku, X509KeyUsageFlags expected)
    {
        X509KeyUsageFlags actual = CertificateUsage.Suggest(CertRole.Leaf, (KeyType)keyType, eku);
        Assert.Equal(expected, actual);
        Assert.Empty(CertificateUsage.Check(CertRole.Leaf, (KeyType)keyType, eku, actual).Errors);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public void CaPurposeRestrictionsDoNotReplaceCaSigningUsages(int role)
    {
        var suggested = CertificateUsage.Suggest((CertRole)role, KeyType.Ecc, "serverAuth");
        Assert.Equal(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, suggested);
        var check = CertificateUsage.Check((CertRole)role, KeyType.Ecc, "serverAuth", suggested);
        Assert.Empty(check.Errors);
        Assert.Contains(check.Warnings, warning => warning.Contains("limit the purposes"));
    }

    [Theory]
    [InlineData("", "codeSigning")]
    [InlineData("any", "codeSigning")]
    [InlineData("any", "")]
    [InlineData("1.2.3.4.5", "1.2.3.4.5")]
    public void IssuerPurposeChecksSupportUnrestrictedAndCustomEkus(string issuerEku, string childEku)
    {
        using X509Certificate2 issuer = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Root,
            Subject = "CN=Issuer Purpose Policy",
            Days = 30,
            Eku = issuerEku,
        });
        CertificateUsage.ValidateIssuerEkus(issuer, childEku);
    }

    [Fact]
    public void IntermediateCheckboxesRequireCorrectingPurposesForbiddenByTheIssuer()
    {
        using X509Certificate2 issuer = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Root,
            Subject = "CN=Client Issuer",
            Days = 30,
            Eku = "clientAuth",
        });
        using var console = Console();
        console.Input.PushKey(ConsoleKey.Enter);
        console.Input.PushKey(ConsoleKey.Enter);
        console.Input.PushKey(ConsoleKey.Enter);
        console.Input.PushKey(ConsoleKey.Spacebar);
        console.Input.PushKey(ConsoleKey.DownArrow);
        console.Input.PushKey(ConsoleKey.Spacebar);
        console.Input.PushKey(ConsoleKey.Enter);
        console.Input.PushKey(ConsoleKey.Enter);
        console.Input.PushTextWithEnter("y");

        var selected = new CertToolbox(console).ConfigureUsages(new CertificateOptions
        {
            Role = CertRole.Subordinate,
            Eku = "serverAuth",
        }, CertificateUsage.IssuerEkuOids(issuer));

        Assert.Equal("clientAuth", selected.Eku);
        Assert.Equal("keyCertSign,crlSign", selected.KeyUsage);
        Assert.Contains("Issuer EKU restrictions do not permit", console.Output);
    }

    [Theory]
    [InlineData(2, 0, "", X509KeyUsageFlags.None, "at least one")]
    [InlineData(0, 1, "", X509KeyUsageFlags.DigitalSignature, "CA needs")]
    [InlineData(2, 0, "", X509KeyUsageFlags.KeyCertSign, "leaf cannot")]
    [InlineData(2, 2, "serverAuth", X509KeyUsageFlags.KeyEncipherment, "cannot use key encipherment")]
    [InlineData(2, 0, "clientAuth", X509KeyUsageFlags.KeyEncipherment, "TLS client authentication")]
    [InlineData(2, 0, "codeSigning", X509KeyUsageFlags.KeyEncipherment, "Code signing")]
    [InlineData(2, 0, "", X509KeyUsageFlags.KeyAgreement, "cannot use key agreement")]
    [InlineData(2, 1, "", X509KeyUsageFlags.EncipherOnly, "require key agreement")]
    public void SanityChecksRejectIncompatibleRolesKeysAndPurposes(
        int role, int keyType, string eku, X509KeyUsageFlags flags, string expected)
    {
        var check = CertificateUsage.Check((CertRole)role, (KeyType)keyType, eku, flags);
        Assert.Contains(check.Errors, error => error.Contains(expected));
    }

    [Fact]
    public void SigningOnlyRsaTlsServerIsAllowedWithoutKeyEncipherment()
    {
        var check = CertificateUsage.Check(CertRole.Leaf, KeyType.Rsa, "serverAuth", X509KeyUsageFlags.DigitalSignature);
        Assert.Empty(check.Errors);
        Assert.Empty(check.Warnings);
    }

    [Fact]
    public void CheckboxDefaultsFollowTheEkuAndCanSuppressTheExtension()
    {
        using var console = Console();
        console.Input.PushKey(ConsoleKey.Enter);
        console.Input.PushKey(ConsoleKey.Enter);
        var selected = new CertToolbox(console).ConfigureUsages(new CertificateOptions
        {
            Role = CertRole.Leaf,
            KeyType = KeyType.Rsa,
            Eku = "codeSigning",
        });
        Assert.Equal("codeSigning", selected.Eku);
        Assert.Equal("digitalSignature", selected.KeyUsage);
        Assert.Contains("Default key usage", console.Output);
        Assert.Contains("digitalSignature: Digital signature", console.Output);

        using var none = Console();
        none.Input.PushKey(ConsoleKey.Spacebar);
        none.Input.PushKey(ConsoleKey.Enter);
        none.Input.PushKey(ConsoleKey.Enter);
        var withoutEku = new CertToolbox(none).ConfigureUsages(new CertificateOptions
        {
            Role = CertRole.Leaf,
            KeyType = KeyType.Rsa,
            Eku = "serverAuth",
        });
        Assert.Equal("", withoutEku.Eku);
        Assert.Equal("digitalSignature", withoutEku.KeyUsage);
        Assert.Equal("", ArgMap.Parse(withoutEku.ToArguments()).Get("Eku"));
    }

    [Fact]
    public void InvalidKeyUsageSelectionMustBeFixedBeforeItIsAccepted()
    {
        using var console = Console();
        console.Input.PushKey(ConsoleKey.Enter);
        // Remove the preselected digitalSignature, then select incompatible RSA key encipherment.
        console.Input.PushKey(ConsoleKey.Spacebar);
        console.Input.PushKey(ConsoleKey.DownArrow);
        console.Input.PushKey(ConsoleKey.DownArrow);
        console.Input.PushKey(ConsoleKey.Spacebar);
        console.Input.PushKey(ConsoleKey.Enter);
        console.Input.PushKey(ConsoleKey.Enter);
        console.Input.PushKey(ConsoleKey.Enter);
        console.Input.PushKey(ConsoleKey.Enter);
        var selected = new CertToolbox(console).ConfigureUsages(new CertificateOptions
        {
            Role = CertRole.Leaf,
            KeyType = KeyType.Rsa,
            Eku = "codeSigning",
        });
        Assert.Equal("digitalSignature", selected.KeyUsage);
        Assert.Contains("KU / EKU conflicts", console.Output);
        Assert.Contains("Code signing needs", console.Output);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ChecklistChoicesAreEncodedInTheCertificate(bool omitEku)
    {
        string directory = Directory.CreateTempSubdirectory("minica-usage-tests-").FullName;
        try
        {
            using var console = Console();
            if (omitEku) console.Input.PushKey(ConsoleKey.Spacebar);
            console.Input.PushKey(ConsoleKey.Enter);
            console.Input.PushKey(ConsoleKey.Enter);
            const string password = "temporary-test-only";
            string issuerPath = Path.Combine(directory, "issuer.pfx");
            using X509Certificate2 issuer = Program.CreateCertificate(new CertificateOptions
            {
                Role = CertRole.Root,
                Subject = "CN=Usage Test Root",
                Days = 40,
            });
            Program.ExportCertificate(issuer, issuerPath, password);
            var options = new CertToolbox(console).ConfigureUsages(new CertificateOptions
            {
                Role = CertRole.Leaf,
                KeyType = KeyType.Rsa,
                Subject = "CN=Usage Test Leaf",
                Eku = omitEku ? "serverAuth" : "codeSigning",
                Days = 10,
                IssuerPath = issuerPath,
                IssuerPassword = password,
            });
            using X509Certificate2 certificate = Program.CreateCertificate(options);
            Assert.Equal(X509KeyUsageFlags.DigitalSignature,
                certificate.Extensions.OfType<X509KeyUsageExtension>().Single().KeyUsages);
            if (omitEku)
                Assert.Empty(certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>());
            else
                Assert.Equal("1.3.6.1.5.5.7.3.3",
                    certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single().EnhancedKeyUsages[0].Value);
        }
        finally
        {
            foreach (string file in Directory.GetFiles(directory)) File.Delete(file);
            Directory.Delete(directory);
        }
    }

    [Fact]
    public void CustomOidsAreValidatedAndRequireAcknowledgingTheUnknownProfile()
    {
        using var console = Console();
        for (int i = 0; i < 7; i++) console.Input.PushKey(ConsoleKey.DownArrow);
        console.Input.PushKey(ConsoleKey.Spacebar);
        console.Input.PushKey(ConsoleKey.Enter);
        console.Input.PushTextWithEnter("1..2");
        console.Input.PushTextWithEnter("1.2.3.4.5");
        console.Input.PushKey(ConsoleKey.Enter);
        console.Input.PushTextWithEnter("y");
        var selected = new CertToolbox(console).ConfigureUsages(new CertificateOptions
        {
            Role = CertRole.Leaf,
            KeyType = KeyType.Ecc,
            Eku = "",
        });
        Assert.Equal("1.2.3.4.5", selected.Eku);
        Assert.Equal("digitalSignature", selected.KeyUsage);
        Assert.Contains("Custom EKU OIDs need application-specific KU checks", console.Output);
        Assert.Contains("accepted with warnings", console.Output);
    }

    [Fact]
    public void CancelCheckboxCancelsUsageSelection()
    {
        using var console = Console();
        for (int i = 0; i < 9; i++) console.Input.PushKey(ConsoleKey.DownArrow);
        console.Input.PushKey(ConsoleKey.Spacebar);
        console.Input.PushKey(ConsoleKey.Enter);
        Assert.Throws<OperationCanceledException>(() => new CertToolbox(console).ConfigureUsages(new CertificateOptions()));
    }

    [Fact]
    public void KnownOidNameRecognizesAnyExtendedKeyUsage()
    {
        Assert.Equal("Any Extended Key Usage", CertificateUsage.KnownOidName("2.5.29.37.0"));
    }

    [Fact]
    public void IssuerLifetimeDaysReflectsActualRemainingUtcDays()
    {
        var now = DateTimeOffset.UtcNow;
        using X509Certificate2 oneAndHalfDays = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Root,
            Subject = "CN=Short Lived Root",
            NotBefore = now.AddHours(-1),
            NotAfter = now.AddHours(36),
        });
        Assert.Equal(1, CertificateUsage.IssuerLifetimeDays(oneAndHalfDays));

        using X509Certificate2 underOneDay = Program.CreateCertificate(new CertificateOptions
        {
            Role = CertRole.Root,
            Subject = "CN=Expiring Soon Root",
            NotBefore = now.AddHours(-1),
            NotAfter = now.AddHours(12),
        });
        Assert.Equal(0, CertificateUsage.IssuerLifetimeDays(underOneDay));
        Assert.Throws<CaToolException>(() => CertificateUsage.ValidateIssuer(underOneDay, CertRole.Leaf));
    }

    private static TestConsole Console()
    {
        var console = new TestConsole();
        console.Profile.Width = 200;
        console.Profile.Capabilities.Interactive = true;
        return console;
    }
}
