using System.Globalization;
using System.Text;

namespace MiniCa;

internal sealed record CertificateFiles(string PfxPath, string CerPath);

internal sealed record CertificateOptions
{
    public CertRole Role { get; init; }
    public string Subject { get; init; } = "";
    public KeyType KeyType { get; init; } = KeyType.Ecc;
    public int KeySize { get; init; } = 3072;
    public string Curve { get; init; } = "nistP384";
    public int? MlDsaLevel { get; init; }
    public DateTimeOffset? NotBefore { get; init; }
    public DateTimeOffset? NotAfter { get; init; }
    public int? Days { get; init; }
    public string? IssuerPath { get; init; }
    public string? IssuerPassword { get; init; }
    public string OutputPath { get; init; } = "";
    public string? DnsNames { get; init; }
    public string? IpAddresses { get; init; }
    public string? Eku { get; init; }
    public string? KeyUsage { get; init; }
    public string? Cdp { get; init; }
    public int? PathLength { get; init; }

    public string[] ToArguments(bool includeSecrets = true)
    {
        List<string> args =
        [
            Role switch { CertRole.Root => "-Root", CertRole.Subordinate => "-Subord", _ => "-Leaf" },
        ];
        if (!string.IsNullOrEmpty(Subject)) Add("Subject", Subject);
        Add("KeyType", KeyType switch { KeyType.Rsa => "RSA", KeyType.Ecc => "ECC", _ => "ML-DSA" });
        if (KeyType == KeyType.Rsa) Add("KeySize", Number(KeySize));
        if (KeyType == KeyType.Ecc) Add("Curve", Curve);
        if (KeyType == KeyType.MlDsa && MlDsaLevel is int level) Add("MLDsaLevel", Number(level));
        if (NotBefore is DateTimeOffset nb) Add("NotBefore", nb.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
        if (NotAfter is DateTimeOffset na) Add("NotAfter", na.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
        else if (Days is int days) Add("Days", Number(days));
        Add("Issuer", IssuerPath);
        if (includeSecrets) Add("IssuerPassword", IssuerPassword);
        if (!string.IsNullOrEmpty(OutputPath)) Add("Out", OutputPath);
        if (!string.IsNullOrEmpty(DnsNames)) Add("Dns", DnsNames);
        if (!string.IsNullOrEmpty(IpAddresses)) Add("Ip", IpAddresses);
        Add("Eku", Eku);
        Add("KeyUsage", KeyUsage);
        if (!string.IsNullOrEmpty(Cdp)) Add("Cdp", Cdp);
        if (PathLength is int length) Add("PathLength", Number(length));
        return [.. args];

        void Add(string name, string? value)
        {
            if (value is not null)
            {
                args.Add("-" + name);
                args.Add(value);
            }
        }
    }

    public string CommandLine => "minica " + string.Join(" ", ToArguments(includeSecrets: false)
        .Select((a, i) => i == 0 || i % 2 == 1 ? a : "'" + a.Replace("'", "''") + "'"));

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Role = ").Append(Role);
        builder.Append(", Subject = ").Append(Subject);
        builder.Append(", KeyType = ").Append(KeyType);
        builder.Append(", KeySize = ").Append(KeySize);
        builder.Append(", Curve = ").Append(Curve);
        builder.Append(", MlDsaLevel = ").Append(MlDsaLevel);
        builder.Append(", NotBefore = ").Append(NotBefore);
        builder.Append(", NotAfter = ").Append(NotAfter);
        builder.Append(", Days = ").Append(Days);
        builder.Append(", IssuerPath = ").Append(IssuerPath);
        builder.Append(", IssuerPassword = ").Append(IssuerPassword is null ? "" : "[REDACTED]");
        builder.Append(", OutputPath = ").Append(OutputPath);
        builder.Append(", DnsNames = ").Append(DnsNames);
        builder.Append(", IpAddresses = ").Append(IpAddresses);
        builder.Append(", Eku = ").Append(Eku);
        builder.Append(", KeyUsage = ").Append(KeyUsage);
        builder.Append(", Cdp = ").Append(Cdp);
        builder.Append(", PathLength = ").Append(PathLength);
        return true;
    }

    private static string Number(int value) => value.ToString(CultureInfo.InvariantCulture);
}
