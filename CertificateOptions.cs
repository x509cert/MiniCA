using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

namespace MiniCa;

internal sealed record CertificateFiles(string PfxPath, string CerPath);

internal sealed record CertificateOptions
{
    public CertRole Role { get; init; }
    public string Subject { get; init; } = "";
    public KeyType KeyType { get; init; } = KeyType.Ecc;
    public int KeySize { get; init; } = 3072;
    public string Curve { get; init; } = "nistP384";
    public int MlDsaLevel { get; init; } = 65;
    public int Days { get; init; }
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
        var args = new List<string>
        {
            Role switch { CertRole.Root => "-Root", CertRole.Subordinate => "-Subord", _ => "-Leaf" },
        };
        Add("Subject", Subject);
        Add("KeyType", KeyType switch { KeyType.Rsa => "RSA", KeyType.Ecc => "ECC", _ => "ML-DSA" });
        if (KeyType == KeyType.Rsa) Add("KeySize", Number(KeySize));
        if (KeyType == KeyType.Ecc) Add("Curve", Curve);
        if (KeyType == KeyType.MlDsa) Add("MLDsaLevel", Number(MlDsaLevel));
        Add("Days", Number(Days));
        Add("Issuer", IssuerPath);
        if (includeSecrets) Add("IssuerPassword", IssuerPassword);
        Add("Out", OutputPath);
        Add("Dns", DnsNames);
        Add("Ip", IpAddresses);
        Add("Eku", Eku);
        Add("KeyUsage", KeyUsage);
        Add("Cdp", Cdp);
        if (PathLength is int length) Add("PathLength", Number(length));
        return args.ToArray();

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

    private static string Number(int value) => value.ToString(CultureInfo.InvariantCulture);
}
