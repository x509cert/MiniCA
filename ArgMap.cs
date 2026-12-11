using System.Collections.Frozen;

namespace MiniCa;

internal sealed class ArgMap
{
    private static readonly FrozenSet<string> BoolFlags = new[]
    {
        "Root", "Subord", "Subordinate", "Leaf", "End", "Dump", "Tree", "Graph", "Sign",
        "Recursive", "Recurse", "r", "Detailed", "Details", "Verbose", "v",
        "Help", "h", "?", "Interactive",
    }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    private static readonly FrozenSet<string> ValueOptions = new[]
    {
        "Subject", "Subj", "CN",
        "KeyType", "Key",
        "KeySize", "RsaSize", "Bits",
        "Curve", "EcCurve",
        "MLDsaLevel", "Level", "MlDsa",
        "NotBefore", "NotAfter", "Days",
        "KeyUsage", "Usage",
        "Eku", "ExtendedKeyUsage",
        "PathLength", "PathLen",
        "Dns", "DnsName",
        "Ip", "IpAddress",
        "Cdp", "Crl",
        "Issuer", "IssuerPassword", "IssuerPass",
        "Out", "Output",
        "Password", "Pass",
        "Timestamp", "TimestampUrl", "TimestampServer",
        "In", "File", "Path", "Dir", "Folder",
        "Certificate", "Cert",
    }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    private readonly Dictionary<string, string> _opts = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _flags = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _positional = [];

    public IReadOnlyList<string> Positional => _positional;

    public static ArgMap Parse(string[] args)
    {
        var map = new ArgMap();
        for (int i = 0; i < args.Length; i++)
        {
            string tok = args[i];
            if (tok.Length == 0) continue;

            if (tok[0] != '-')
            {
                map._positional.Add(tok);
                continue;
            }

            string key = tok.TrimStart('-');
            if (key.Length == 0) throw new CaToolException("a bare '-' is not a valid option.");

            if (BoolFlags.Contains(key))
            {
                map._flags.Add(key);
                continue;
            }

            if (!ValueOptions.Contains(key))
                throw new CaToolException($"unknown option '-{key}'. Use -Help for available options.");

            if (i + 1 >= args.Length) throw new CaToolException($"option '-{key}' requires a value.");
            map._opts[key] = args[++i];
        }
        return map;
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

    public void EnsureMaxPositional(int maxCount)
    {
        if (_positional.Count > maxCount)
            throw new CaToolException($"unexpected argument '{_positional[maxCount]}'. Use -Help for usage.");
    }
}
