// minica - a small X.509 certificate authority for testing.
// Utility and helper methods.

using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace MiniCa;

internal sealed class CaToolException(string message) : Exception(message);

internal static class Utils
{
    private static readonly char[] ListSeparators = [',', ';', ' '];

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
            : s.Split(ListSeparators, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    public static X500DistinguishedName ParseDistinguishedName(string subject)
    {
        try
        {
            return new X500DistinguishedName(subject);
        }
        catch (CryptographicException ex)
        {
            throw new CaToolException($"invalid distinguished name '{subject}': {ex.Message}");
        }
    }

    public static X500DistinguishedName BuildCommonName(string commonName)
    {
        var builder = new X500DistinguishedNameBuilder();
        builder.AddCommonName(commonName);
        return builder.Build();
    }

    public static string? ExtractCn(X500DistinguishedName dn)
    {
        foreach (X500RelativeDistinguishedName rdn in dn.EnumerateRelativeDistinguishedNames())
            if (!rdn.HasMultipleElements && rdn.GetSingleElementType().Value == "2.5.4.3")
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

    public static bool LooksLikeHostname(string s)
    {
        if (string.IsNullOrWhiteSpace(s) || IPAddress.TryParse(s, out _))
            return false;
        if (string.Equals(s, "localhost", StringComparison.OrdinalIgnoreCase))
            return true;
        if (!s.Contains('.') || s.Contains(' ') || s.Contains('@'))
            return false;
        string hostname = s.StartsWith("*.", StringComparison.Ordinal) ? s[2..] : s;
        return Uri.CheckHostName(hostname) == UriHostNameType.Dns;
    }

    public static void ValidateCdpUri(string uri)
    {
        if (!Uri.TryCreate(uri, UriKind.Absolute, out _) || !Ascii.IsValid(uri))
            throw new CaToolException($"'{uri}' is not a valid absolute ASCII URI for a CRL distribution point.");
    }

    public static void ValidateDnsNames(string value)
    {
        string[] names = [.. SplitList(value)];
        if (names.Length == 0) throw new CaToolException("Enter at least one DNS name.");
        var builder = new SubjectAlternativeNameBuilder();
        AddValidatedDnsNames(builder, names);
        builder.Build();
    }

    private static void AddValidatedDnsNames(SubjectAlternativeNameBuilder builder, IEnumerable<string> names)
    {
        foreach (string name in names)
        {
            if (IPAddress.TryParse(name, out _))
                throw new CaToolException($"'{name}' is an IP address, not a DNS name. Put it in IP addresses (-Ip), not DNS names (-Dns).");
            string hostname = name.StartsWith("*.", StringComparison.Ordinal) ? name[2..] : name;
            if (Uri.CheckHostName(hostname) != UriHostNameType.Dns)
                throw new CaToolException($"'{name}' is not a valid DNS name.");
            try
            {
                builder.AddDnsName(name);
            }
            catch (ArgumentException)
            {
                throw new CaToolException($"'{name}' is not a valid DNS name.");
            }
        }
    }

    public static X509SubjectAlternativeNameExtension? BuildSubjectAlternativeNames(
        X500DistinguishedName subject, string? dns, string? ips, bool inferDnsFromCn = true)
    {
        string[] names = [.. SplitList(dns)];
        string[] addresses = [.. SplitList(ips)];
        if (inferDnsFromCn && names.Length == 0 && ExtractCn(subject) is string cn && LooksLikeHostname(cn))
            names = [cn];
        if (names.Length + addresses.Length == 0)
            return null;

        var builder = new SubjectAlternativeNameBuilder();
        if (names.Length > 0) AddValidatedDnsNames(builder, names);
        foreach (string address in addresses)
        {
            if (!IPAddress.TryParse(address, out IPAddress? ip))
                throw new CaToolException($"'{address}' is not a valid IP address. Use IPv4 or IPv6 addresses with -Ip.");
            builder.AddIpAddress(ip);
        }
        return new X509SubjectAlternativeNameExtension(builder.Build().RawData, critical: false);
    }

    // --------------------------------------------------------------------
    //  Console secrets
    // --------------------------------------------------------------------

    public static string ResolvePassword(ArgMap a, bool confirm)
    {
        if (a.Get("Password", "Pass") is string given)
        {
            if (given.Length == 0) throw new CaToolException("empty passphrase is not allowed.");
            return given;
        }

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
              minica -Tree   [folder | -Dir <folder>] [-Recursive] [-Detailed] [-Password <pw>]
              minica -Sign   <file | -In <file>> -Certificate <signer.pfx> [-Password <pw>] [-Timestamp <url|none>]
              minica -Interactive                    guided CertToolbox interface

            KEY OPTIONS
              -KeyType   RSA | ECC | ML-DSA           (default: ECC)
              -KeySize   <bits>                       RSA only (default: 3072)
              -Curve     nistP256 | nistP384 | nistP521   ECC only (default: nistP384)
                           nistP256 (P-256) is deprecated in MiniCA but remains selectable
              -MLDsaLevel 44 | 65 | 87                ML-DSA defaults: root 87, intermediate 65, leaf 44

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
              -Out             <out.pfx>              default: Certs\<CN-no-spaces>.<role>.<key>.pfx; also writes a sibling .cer
                                                     role: root, intermediate, or leaf
                                                     key: rsa<bits>, ecdsa<curve-bits>, or mldsa<44|65|87>; explicit paths are unchanged
              -Password        <pw>                   prompted (with confirm) if omitted

            AUTHENTICODE (Windows only)
              -Certificate     <signer.pfx>           RSA or ML-DSA leaf certificate with Code Signing EKU and private key
              -In              <file>                 file to sign in place, including .ps1, .exe, .dll, .msi
              -Password        <pw>                   signing PFX passphrase; prompted once if omitted
              -Timestamp       <url|none>             timestamp server URL (default: http://timestamp.digicert.com)
                                                     use 'none' to disable timestamping
                                                     SHA-256; replaces existing signatures
                                                     file format needs a registered Windows SIP provider

            EXAMPLES
              minica -Root -Subject "CN=PQ Root CA" -KeyType ML-DSA
              minica -Subord -Issuer Certs\PQRootCA.root.mldsa87.pfx -Subject "CN=PQ Issuing CA" -KeyType ECC
              minica -Leaf -Issuer Certs\PQIssuingCA.intermediate.ecdsa384.pfx -Subject "CN=test.local" -Dns test.local,www.test.local \
                     -Cdp http://crl.test.local/sub.crl
              minica -Dump Certs\test.local.leaf.ecdsa384.pfx
              minica -Tree Certs                     visualize certificate relationships in a folder
              minica -Sign -In script.ps1 -Certificate Certs\Publisher.leaf.rsa3072.pfx

            ML-DSA EXAMPLES (post-quantum, FIPS 204)
              # Self-signed root CA at each security level (44 / 65 / 87)
              minica -Root -KeyType ML-DSA -MLDsaLevel 44 -Subject "CN=PQ Root CA 44"
              minica -Root -KeyType ML-DSA -MLDsaLevel 65 -Subject "CN=PQ Root CA 65"
              minica -Root -KeyType ML-DSA -MLDsaLevel 87 -Subject "CN=PQ Root CA 87"

              # Full post-quantum chain using role defaults: 87 -> 65 -> 44
              minica -Root   -KeyType ML-DSA -Subject "CN=PQ Root CA"
              minica -Subord -KeyType ML-DSA -Issuer Certs\PQRootCA.root.mldsa87.pfx -Subject "CN=PQ Issuing CA"
              minica -Leaf   -KeyType ML-DSA -Issuer Certs\PQIssuingCA.intermediate.mldsa65.pfx -Subject "CN=test.local" -Dns test.local

              # Confirm the leaf public key is ML-DSA-44 (its issuer signs with ML-DSA-65)
              minica -Dump Certs\test.local.leaf.mldsa44.pfx
            """);
    }
}
