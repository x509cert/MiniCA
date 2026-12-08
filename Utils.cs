// minica - a small X.509 certificate authority for testing.
// Utility and helper methods.

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace MiniCa;

internal sealed class CaToolException(string message) : Exception(message);

internal static class Utils
{
    // --------------------------------------------------------------------
    //  Parsing helpers
    // --------------------------------------------------------------------

    public static int ParseInt(string s, string what)
    {
        if (int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out int v)) return v;
        throw new CaToolException($"{what} must be an integer, got '{s}'.");
    }

    public static IEnumerable<string> SplitList(string? s) =>
        string.IsNullOrWhiteSpace(s)
            ? []
            : s.Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    public static string? ExtractCn(X500DistinguishedName dn)
    {
        foreach (X500RelativeDistinguishedName rdn in dn.EnumerateRelativeDistinguishedNames())
            if (rdn.GetSingleElementType().Value == "2.5.4.3")
                return rdn.GetSingleElementValue();
        return null;
    }

    public static void ValidateIntermediateCn(X500DistinguishedName subject, X500DistinguishedName issuer)
    {
        string? commonName = ExtractCn(subject);
        string? issuerCommonName = ExtractCn(issuer);
        if (!string.IsNullOrWhiteSpace(commonName) && !string.IsNullOrWhiteSpace(issuerCommonName) &&
            string.Equals(commonName.Trim(), issuerCommonName.Trim(), StringComparison.OrdinalIgnoreCase))
            throw new CaToolException("The intermediate CN must differ from its issuer's CN.");
    }

    public static bool LooksLikeHostname(string s) =>
        !IPAddress.TryParse(s, out _) &&
        (string.Equals(s, "localhost", StringComparison.OrdinalIgnoreCase) ||
            (s.Contains('.') && !s.Contains(' ') && !s.Contains('@')));

    public static void ValidateDnsNames(string value)
    {
        string[] names = SplitList(value).ToArray();
        if (names.Length == 0) throw new CaToolException("Enter at least one DNS name.");
        var builder = new SubjectAlternativeNameBuilder();
        foreach (string name in names)
        {
            if (IPAddress.TryParse(name, out _))
                throw new CaToolException($"'{name}' is an IP address, not a DNS name. Put it in IP addresses (-Ip), not DNS names (-Dns).");
            string hostname = name.StartsWith("*.", StringComparison.Ordinal) ? name[2..] : name;
            if (Uri.CheckHostName(hostname) != UriHostNameType.Dns)
                throw new CaToolException($"'{name}' is not a valid DNS name.");
            builder.AddDnsName(name);
        }
        builder.Build();
    }

    public static X509SubjectAlternativeNameExtension? BuildSubjectAlternativeNames(
        X500DistinguishedName subject, string? dns, string? ips)
    {
        string[] names = SplitList(dns).ToArray();
        string[] addresses = SplitList(ips).ToArray();
        if (names.Length == 0 && ExtractCn(subject) is string cn && LooksLikeHostname(cn))
            names = [cn];
        var builder = new SubjectAlternativeNameBuilder();
        if (names.Length > 0) ValidateDnsNames(string.Join(",", names));
        foreach (string name in names) builder.AddDnsName(name);
        foreach (string address in addresses)
        {
            if (!IPAddress.TryParse(address, out IPAddress? ip))
                throw new CaToolException($"'{address}' is not a valid IP address. Use IPv4 or IPv6 addresses with -Ip.");
            builder.AddIpAddress(ip);
        }
        return names.Length + addresses.Length > 0
            ? new X509SubjectAlternativeNameExtension(builder.Build().RawData, critical: false)
            : null;
    }

    // --------------------------------------------------------------------
    //  Console secrets
    // --------------------------------------------------------------------

    public static string ResolvePassword(ArgMap a, bool confirm)
    {
        if (a.Get("Password", "Pass") is string given) return given;

        Console.Write("Enter passphrase to protect the private key: ");
        string p1 = ReadSecret();
        if (confirm)
        {
            Console.Write("Confirm passphrase: ");
            string p2 = ReadSecret();
            if (!string.Equals(p1, p2, StringComparison.Ordinal))
                throw new CaToolException("passphrases do not match.");
        }
        if (p1.Length == 0) throw new CaToolException("empty passphrase is not allowed.");
        return p1;
    }

    public static string PromptOnce(string prompt, bool allowEmpty)
    {
        Console.Write(prompt);
        string s = ReadSecret();
        if (!allowEmpty && s.Length == 0) throw new CaToolException("a passphrase is required.");
        return s;
    }

    public static string ReadSecret()
    {
        if (Console.IsInputRedirected)
            return Console.ReadLine() ?? string.Empty;

        var sb = new StringBuilder();
        while (true)
        {
            ConsoleKeyInfo k = Console.ReadKey(intercept: true);
            if (k.Key == ConsoleKey.Enter) { Console.WriteLine(); break; }
            if (k.Key == ConsoleKey.Backspace)
            {
                if (sb.Length > 0) { sb.Length--; Console.Write("\b \b"); }
                continue;
            }
            if (!char.IsControl(k.KeyChar)) { sb.Append(k.KeyChar); Console.Write('*'); }
        }
        return sb.ToString();
    }

    // --------------------------------------------------------------------
    //  Usage
    // --------------------------------------------------------------------

    public static void PrintUsage()
    {
        Console.WriteLine(
            """
            minica - a small X.509 certificate authority (for testing)

            USAGE
              minica -Root   [options]
              minica -Subord -Issuer <ca.pfx> [options]
              minica -Leaf   -Issuer <ca.pfx> [options]
              minica -Dump   <file | -In <file>>
              minica -Interactive                    guided CertToolbox interface

            KEY OPTIONS
              -KeyType   RSA | ECC | ML-DSA           (default: ECC)
              -KeySize   <bits>                       RSA only (default: 3072)
              -Curve     nistP256 | nistP384 | nistP521   ECC only (default: nistP384)
                           nistP256 (P-256) is deprecated in MiniCA but remains selectable
              -MLDsaLevel 44 | 65 | 87                ML-DSA only (default: 65)

            SUBJECT / VALIDITY
              -Subject   "CN=..., O=..., C=..."       distinguished name
              -NotBefore <date>                       e.g. 2026-01-01 or 2026-01-01T00:00:00Z
              -NotAfter  <date>
              -Days      <n>                          lifetime in days from NotBefore (defaults: root 730, subordinate 365, leaf 90)

            EXTENSIONS
              -KeyUsage  digitalSignature,keyCertSign,crlSign,keyEncipherment,...
              -Eku       serverAuth,clientAuth,codeSigning,...   (or raw OIDs)
              -PathLength <n>                         CA basic-constraints path length
              -Dns       host1,host2                  leaf SAN DNS names
              -Ip        10.0.0.1,...                 leaf SAN IP addresses
              -Cdp       http://crl.example/ca.crl    CRL distribution point

            SIGNING / OUTPUT
              -Issuer          <ca.pfx>               required for -Subord / -Leaf
              -IssuerPassword  <pw>                   prompted if omitted
              -Out             <out.pfx>              default: Certs\<CN-no-spaces>.<role>.pfx; also writes a sibling .cer
                                                     role: root, intermediate, or leaf
              -Password        <pw>                   prompted (with confirm) if omitted

            EXAMPLES
              minica -Root -Subject "CN=PQ Root CA" -KeyType ML-DSA -MLDsaLevel 65
              minica -Subord -Issuer Certs\PQRootCA.root.pfx -Subject "CN=PQ Issuing CA" -KeyType ECC
              minica -Leaf -Issuer Certs\PQIssuingCA.intermediate.pfx -Subject "CN=test.local" -Dns test.local,www.test.local \
                     -Cdp http://crl.test.local/sub.crl
              minica -Dump Certs\test.local.leaf.pfx

            ML-DSA EXAMPLES (post-quantum, FIPS 204)
              # Self-signed root CA at each security level (44 / 65 / 87)
              minica -Root -KeyType ML-DSA -MLDsaLevel 44 -Subject "CN=PQ Root CA 44"
              minica -Root -KeyType ML-DSA -MLDsaLevel 65 -Subject "CN=PQ Root CA 65"
              minica -Root -KeyType ML-DSA -MLDsaLevel 87 -Subject "CN=PQ Root CA 87"

              # Full post-quantum chain: root -> subordinate -> leaf
              # NOTE: an ML-DSA certificate can only be signed by an ML-DSA issuer.
              minica -Root   -KeyType ML-DSA -MLDsaLevel 87 -Subject "CN=PQ Root CA"
              minica -Subord -KeyType ML-DSA -MLDsaLevel 65 -Issuer Certs\PQRootCA.root.pfx -Subject "CN=PQ Issuing CA"
              minica -Leaf   -KeyType ML-DSA -MLDsaLevel 65 -Issuer Certs\PQIssuingCA.intermediate.pfx -Subject "CN=test.local" -Dns test.local

              # Confirm the algorithm on any output (look for "ML-DSA-65")
              minica -Dump Certs\test.local.leaf.pfx
            """);
    }
}

// --------------------------------------------------------------------
//  Argument map
// --------------------------------------------------------------------

internal sealed class ArgMap
{
    private static readonly FrozenSet<string> BoolFlags = new string[]
    {
        "Root", "Subord", "Subordinate", "Leaf", "End", "Dump", "Help", "h", "?", "Interactive",
    }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    private readonly Dictionary<string, string> _opts = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _flags = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _positional = [];

    public IReadOnlyList<string> Positional => _positional;

    public static ArgMap Parse(string[] args)
    {
        var m = new ArgMap();
        for (int i = 0; i < args.Length; i++)
        {
            string tok = args[i];
            if (tok.Length == 0) continue;

            if (tok[0] != '-')
            {
                m._positional.Add(tok);
                continue;
            }

            string key = tok.TrimStart('-');
            if (key.Length == 0) throw new CaToolException("a bare '-' is not a valid option.");

            if (BoolFlags.Contains(key))
            {
                m._flags.Add(key);
                continue;
            }

            if (i + 1 >= args.Length) throw new CaToolException($"option '-{key}' requires a value.");
            m._opts[key] = args[++i];
        }
        return m;
    }

    public bool Flag(params ReadOnlySpan<string> names)
    {
        foreach (string n in names)
            if (_flags.Contains(n)) return true;
        return false;
    }

    public string? Get(params ReadOnlySpan<string> names)
    {
        foreach (string n in names)
            if (_opts.TryGetValue(n, out string? v)) return v;
        return null;
    }

    public string Require(string name) =>
        Get(name) ?? throw new CaToolException($"missing required option -{name}.");
}
