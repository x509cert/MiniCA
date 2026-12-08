using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Spectre.Console;

namespace MiniCa;

internal sealed class CertToolbox(IAnsiConsole console,
    Action<CertificateFiles, string, StoreLocation, string, bool>? importToStore = null)
{
    private const string Cancel = "Cancel wizard";
    private const string Continue = "Continue";
    private readonly IAnsiConsole _console = console;
    private readonly Action<CertificateFiles, string, StoreLocation, string, bool> _importToStore = importToStore ?? ImportToStore;

    public static int Run()
    {
        if (Console.IsInputRedirected || Console.IsOutputRedirected ||
            !AnsiConsole.Profile.Capabilities.Interactive)
            throw new CaToolException("-Interactive needs an interactive terminal. Use -Help for scriptable commands.");
        return new CertToolbox(AnsiConsole.Console).RunLoop();
    }

    internal int RunLoop()
    {
        _console.Write(new Rule());
        _console.Write(new Text("""
             __  __ _       _  ____    _
            |  \/  (_)_ __ (_)/ ___|  / \
            | |\/| | | '_ \| | |     / _ \
            |_|  |_|_|_| |_|_|\____|/_/ \_\
            """, new Style(Color.Cyan1)));
        _console.WriteLine();
        _console.Write(new Rule());
        _console.MarkupLine("[white]Certificate testing toolbox. For testing and educational purposes only. DO NOT use in production[/]");

        while (true)
        {
            _console.WriteLine();
            string action = Choose("What would you like to make?", [
                "Create a root CA", "Create an issuing CA", "Create a leaf certificate",
                "Build a complete test chain", "Inspect a certificate", "Exit",
            ]);
            try
            {
                switch (action)
                {
                    case "Create a root CA": Create(CertRole.Root); break;
                    case "Create an issuing CA": Create(CertRole.Subordinate); break;
                    case "Create a leaf certificate": Create(CertRole.Leaf); break;
                    case "Build a complete test chain": CreateChain(); break;
                    case "Inspect a certificate": Inspect(); break;
                    default:
                        _console.MarkupLine("[cyan]CertToolbox closed.[/]");
                        return 0;
                }
            }
            catch (OperationCanceledException)
            {
                _console.MarkupLine("[grey]Cancelled. Back at CertToolbox.[/]");
            }
            catch (Exception ex) when (ex is CaToolException or CryptographicException or
                IOException or UnauthorizedAccessException or ArgumentException)
            {
                _console.Write(new Panel(new Text(ex.Message, new Style(Color.Red)))
                    .Header("[red]Operation failed[/]").Border(BoxBorder.Rounded));
                _console.MarkupLine("[grey]Any files already written are left in place. Check the output paths before retrying.[/]");
            }
        }
    }

    private void Create(CertRole role)
    {
        Step("1. Shape your certificate");
        string? issuerPath = role == CertRole.Root ? null : PickFile("Choose an issuer PFX", "*.pfx", "*.p12");
        string? issuerPassword = role == CertRole.Root ? null : Password(confirm: false, label: "Issuer passphrase");
        using X509Certificate2? issuer = issuerPath is null ? null : OpenIssuer(issuerPath, issuerPassword!, role);
        // The loaded key is used only to validate the issuer; signing reloads it through the shared engine.
        var options = new CertificateOptions
        {
            Role = role,
            Subject = "CN=",
            Days = (int)Program.DefaultLifetime(role).TotalDays,
            IssuerPath = role == CertRole.Root ? null : issuerPath,
            IssuerPassword = role == CertRole.Root ? null : issuerPassword,
        };

        bool localhostPreset = false;
        if (role == CertRole.Leaf)
        {
            string preset = Choose("Start with a preset", [
                "Localhost HTTPS", "TLS server", "TLS client", "Custom leaf", Cancel,
            ]);
            localhostPreset = preset == "Localhost HTTPS";
            options = options with
            {
                Eku = preset switch { "TLS server" or "Localhost HTTPS" => "serverAuth", "TLS client" => "clientAuth", _ => null },
                DnsNames = preset == "Localhost HTTPS" ? "localhost" : null,
                IpAddresses = preset == "Localhost HTTPS" ? "127.0.0.1,::1" : null,
            };
        }

        options = options with
        {
            Subject = Ask("Subject distinguished name (CN=...)", options.Subject,
                value => ValidateSubject(value, role == CertRole.Subordinate ? issuer?.SubjectName : null),
                editableDefault: true),
        };
        options = ConfigureKey(options, issuer is null || IsMlDsa(issuer));
        options = options with
        {
            KeyUsage = string.Join(",", CertificateUsage.KuNames(CertificateUsage.Suggest(
                role, options.KeyType, options.Eku ?? (role == CertRole.Leaf ? "serverAuth,clientAuth" : "")))),
        };
        int maximumDays = issuer is null ? int.MaxValue : IssuerLifetimeDays(issuer);
        options = options with
        {
            Days = AskDays(Math.Min(options.Days, maximumDays), maximumDays),
        };
        if (role == CertRole.Leaf)
        {
            options = options with
            {
                DnsNames = Ask("DNS names (not IP addresses; blank uses a hostname-like CN)", options.DnsNames,
                    value => Validate(() =>
                    {
                        Utils.ValidateDnsNames(value);
                        if (localhostPreset && !Utils.SplitList(value).Contains("localhost", StringComparer.OrdinalIgnoreCase))
                            throw new CaToolException("The Localhost HTTPS preset needs DNS: localhost. Keep localhost in DNS names; put 127.0.0.1 and ::1 in IP addresses.");
                    }), optional: !localhostPreset),
                IpAddresses = Ask("IP addresses (comma-separated; optional)", options.IpAddresses, ValidateIps, optional: true),
            };
            X509Extension? san = Utils.BuildSubjectAlternativeNames(
                new X500DistinguishedName(options.Subject), options.DnsNames, options.IpAddresses);
            if (san is X509SubjectAlternativeNameExtension names)
                options = options with { DnsNames = string.Join(",", names.EnumerateDnsNames()) };
        }

        ShowKeyUsage(CertificateUsage.EffectiveKeyUsage(options), "Key usage if you make no changes");
        if (role == CertRole.Root)
        {
            _console.MarkupLine("[grey]Root CAs have no EKU restriction by default.[/]");
            if (Confirm("Choose EKU restrictions and key usages for this root CA?", defaultValue: false))
                options = ConfigureUsages(options);
        }
        else if (role == CertRole.Subordinate)
        {
            options = ConfigureUsages(options, issuer);
        }
        if (Confirm("Configure advanced extensions?", defaultValue: false))
            options = ConfigureExtensions(options, configureUsages: role == CertRole.Leaf, issuer: issuer);
        if (issuer is not null)
            CertificateUsage.ValidateIssuerEkus(issuer, options.Eku ?? (role == CertRole.Leaf ? "serverAuth,clientAuth" : null));
        options = options with
        {
            OutputPath = Ask("Output private-key file (.pfx or .p12)",
                Program.DefaultOut(role, options.Subject), ValidateOutput),
        };
        ValidateDestinations([options]);

        Step("2. Review");
        Review(options);
        if (!Confirm("Create this certificate?", defaultValue: false)) return;
        ConfirmReplacement([options]);
        string password = Password(confirm: true);

        Step("3. Bring it to life");
        CertificateFiles files = Generate(options, password, "Generating key, signing, and protecting your private key...");
        Success(files);
        if (OperatingSystem.IsWindows()) OfferStoreImport(files, role, password);
    }

    private X509Certificate2 OpenIssuer(string path, string password, CertRole role)
    {
        X509Certificate2 issuer = Program.LoadIssuer(path, password);
        try
        {
            if (!issuer.HasPrivateKey)
                throw new CaToolException("The issuer does not contain a private key.");
            var constraints = issuer.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault();
            if (constraints?.CertificateAuthority != true)
                throw new CaToolException("Choose a CA certificate, not a leaf certificate.");
            if (role == CertRole.Subordinate && constraints.HasPathLengthConstraint && constraints.PathLengthConstraint == 0)
                throw new CaToolException("This issuer's path length permits leaf certificates only.");
            var usage = issuer.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
            if (usage is not null && !usage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyCertSign))
                throw new CaToolException("The issuer's key usage does not permit certificate signing.");
            if (issuer.NotBefore.ToUniversalTime() > DateTime.UtcNow || IssuerLifetimeDays(issuer) < 1)
                throw new CaToolException("Choose an issuer that is valid now and has at least one day remaining.");
            if (IsMlDsa(issuer) && !MLDsa.IsSupported)
                throw new CaToolException("This platform cannot use the selected ML-DSA issuer.");
            _console.Write(new Panel(new Text($"{issuer.Subject}\n{Program.DescribePublicKey(issuer)}\nExpires {issuer.NotAfter.ToUniversalTime():u}"))
                .Header("[cyan]Signing with[/]").Border(BoxBorder.Rounded));
            return issuer;
        }
        catch
        {
            issuer.Dispose();
            throw;
        }
    }

    internal CertificateOptions ConfigureKey(CertificateOptions options, bool allowMlDsa)
    {
        const string recommended = "ML-DSA (post-quantum, recommended)";
        var choices = new List<string>();
        if (allowMlDsa && MLDsa.IsSupported) choices.Add(recommended);
        choices.AddRange(["ECDSA", "RSA"]);
        choices.Add(Cancel);
        string key = Choose("Subject key algorithm", choices);
        if (key == "RSA")
            return options with
            {
                KeyType = KeyType.Rsa,
                KeySize = int.Parse(Choose("RSA key size", ["3072", "2048", "4096", Cancel]), CultureInfo.InvariantCulture),
            };
        if (key == recommended)
            return options with
            {
                KeyType = KeyType.MlDsa,
                MlDsaLevel = int.Parse(Choose("ML-DSA security level", ["65", "44", "87", Cancel]), CultureInfo.InvariantCulture),
            };
        return options with
        {
            KeyType = KeyType.Ecc,
            Curve = Choose("ECDSA curve", ["nistP384", "nistP256", "nistP521", Cancel],
                curve => curve == "nistP256" ? "nistP256 (deprecated)" : curve),
        };
    }

    private CertificateOptions ConfigureExtensions(CertificateOptions options, bool configureUsages, X509Certificate2? issuer = null)
    {
        if (options.Role != CertRole.Leaf)
        {
            string length = Ask("CA path length (blank = unconstrained; 0 = leaf signing only)",
                options.PathLength?.ToString(CultureInfo.InvariantCulture),
                s => int.TryParse(s, out int n) && n >= 0 ? ValidationResult.Success() :
                    ValidationResult.Error("Enter a nonnegative integer."), optional: true);
            options = options with { PathLength = length.Length == 0 ? null : int.Parse(length, CultureInfo.InvariantCulture) };
        }
        if (configureUsages) options = ConfigureUsages(options, issuer);
        return options with
        {
            Cdp = NullIfEmpty(Ask("CRL distribution URI (optional)", options.Cdp,
                s => Uri.TryCreate(s, UriKind.Absolute, out _) && s.All(c => c <= 127)
                    ? ValidationResult.Success() : ValidationResult.Error("Enter an absolute ASCII URI."), optional: true)),
        };
    }

    internal CertificateOptions ConfigureUsages(CertificateOptions options, X509Certificate2? issuer = null)
    {
        const string custom = "Custom OIDs...";
        while (true)
        {
            string[] currentOids = CertificateUsage.EkuOids(options.Eku ??
                (options.Role == CertRole.Leaf ? "serverAuth,clientAuth" : ""));
            string[] knownOids = CertificateUsage.EkuChoices.SelectMany(choice => CertificateUsage.EkuOids(choice.Name)).ToArray();
            string[] customOids = currentOids.Except(knownOids, StringComparer.Ordinal).ToArray();
            string[] defaults = CertificateUsage.EkuChoices
                .Where(choice => currentOids.Contains(CertificateUsage.EkuOids(choice.Name)[0], StringComparer.Ordinal))
                .Select(choice => choice.Name).Concat(customOids.Length > 0 ? [custom] : Array.Empty<string>()).ToArray();
            _console.MarkupLine(options.Role switch
            {
                CertRole.Root => "[grey]Leave all EKUs unchecked for a general-purpose root. Selecting EKUs can restrict descendant certificates.[/]",
                CertRole.Subordinate => "[grey]Select all permitted descendant purposes. No checks = no EKU restriction of its own; a restricted issuer requires an explicit subset.[/]",
                _ => "[grey]No EKUs checked = no EKU extension. Preset purposes are already checked.[/]",
            });
            string[] selectedEkus = Checkboxes(options.Role switch
            {
                CertRole.Root => "Root CA EKU restrictions (optional)",
                CertRole.Subordinate => "Intermediate CA EKU restrictions - select permitted purposes",
                _ => "Extended key usage - what will this certificate do?",
            },
                CertificateUsage.EkuChoices.Select(choice => choice.Name).Concat([custom]).ToArray(),
                defaults, name =>
                {
                    var choice = CertificateUsage.EkuChoices.FirstOrDefault(choice => choice.Name == name);
                    return choice.Label is null ? name : $"{choice.Label} ({name})";
                });
            var ekus = selectedEkus.Where(name => name != custom).ToList();
            if (selectedEkus.Contains(custom))
            {
                string input = Ask("Custom EKU OIDs (comma-separated)", string.Join(",", customOids),
                    value => Validate(() =>
                    {
                        string[] oids = Utils.SplitList(value).ToArray();
                        if (oids.Length == 0) throw new CaToolException("Enter at least one OID.");
                        var writer = new AsnWriter(AsnEncodingRules.DER);
                        foreach (string oid in oids) writer.WriteObjectIdentifier(oid);
                    }));
                var selectedOids = new HashSet<string>(CertificateUsage.EkuOids(string.Join(",", ekus)), StringComparer.Ordinal);
                foreach (string oid in Utils.SplitList(input))
                    if (selectedOids.Add(oid)) ekus.Add(oid);
            }
            string eku = string.Join(",", ekus);
            X509KeyUsageFlags suggested = CertificateUsage.Suggest(options.Role, options.KeyType, eku);
            ShowKeyUsage(suggested, "Default key usage - leave the checked selections unchanged to use this");
            string[] selectedKus = Checkboxes("Key usage - suggested defaults are checked; adjust if needed",
                CertificateUsage.KuChoices.Select(choice => choice.Name).ToArray(),
                CertificateUsage.KuNames(suggested), name =>
                {
                    var choice = CertificateUsage.KuChoices.FirstOrDefault(choice => choice.Name == name);
                    return choice.Label is null ? name : $"{choice.Label} ({name})";
                });
            string ku = string.Join(",", selectedKus);
            var check = CertificateUsage.Check(options.Role, options.KeyType, eku, Program.ParseKeyUsage(ku));
            var errors = check.Errors.ToList();
            if (issuer is not null)
            {
                try
                {
                    CertificateUsage.ValidateIssuerEkus(issuer, eku);
                }
                catch (CaToolException ex)
                {
                    errors.Add(ex.Message);
                }
            }
            if (errors.Count > 0)
            {
                _console.Write(new Panel(new Text(string.Join(Environment.NewLine, errors), new Style(Color.Red)))
                    .Header("[red]KU / EKU conflicts[/]").Border(BoxBorder.Rounded));
                options = options with { Eku = eku };
                Choose("Resolve the conflicts before creating the certificate", ["Edit EKU and KU selections", Cancel]);
                continue;
            }
            if (check.Warnings.Count > 0)
            {
                bool caRestriction = options.Role != CertRole.Leaf &&
                    CertificateUsage.EkuOids(eku).Length > 0 && check.Warnings.Count == 1;
                _console.Write(new Panel(new Text(string.Join(Environment.NewLine, check.Warnings), new Style(Color.Yellow)))
                    .Header(caRestriction ? "[yellow]CA purpose restriction[/]" : "[yellow]KU / EKU warnings[/]").Border(BoxBorder.Rounded));
                if (!Confirm(caRestriction ? "Continue with this restriction?" : "Continue with these warnings?", defaultValue: false))
                {
                    options = options with { Eku = eku };
                    continue;
                }
            }
            _console.MarkupLine(check.Warnings.Count == 0
                ? "[green]KU / EKU sanity check passed.[/]"
                : "[yellow]KU / EKU selection accepted with warnings.[/]");
            return options with { Eku = eku, KeyUsage = ku };
        }
    }

    private string[] Checkboxes(string title, string[] choices, string[] defaults, Func<string, string> label)
    {
        var prompt = new MultiSelectionPrompt<string>().Title("[bold cyan]" + Markup.Escape(title) + "[/]")
            .NotRequired().PageSize(12).UseConverter(name => Markup.Escape(label(name))).AddChoices(choices)
            .AddChoices([Continue, Cancel])
            .InstructionsText("[grey]Up/down: move. Space: toggle. Enter: Continue. Check Cancel wizard to cancel.[/]");
        foreach (string choice in defaults) prompt.Select(choice);
        string[] selected = _console.Prompt(prompt).ToArray();
        if (selected.Contains(Cancel)) throw new OperationCanceledException();
        return selected.Where(choice => choice != Continue).ToArray();
    }

    private void ShowKeyUsage(X509KeyUsageFlags flags, string title) =>
        _console.Write(new Panel(new Text(CertificateUsage.DescribeKeyUsage(flags)))
            .Header("[cyan]" + Markup.Escape(title) + "[/]").Border(BoxBorder.Rounded));

    private void CreateChain()
    {
        Step("1. Plan a complete chain");
        _console.MarkupLine("[grey]One wizard, three certificates: root CA -> issuing CA -> leaf.[/]");
        string directory = Ask("Output directory", Program.OutputDirectory,
            s => Validate(() =>
            {
                if (!Program.CanUseOutputDirectory(s))
                    throw new CaToolException("Choose an existing directory, or a Certs folder in an existing directory.");
            }));
        string name = Ask("CA name", "MiniCA Test", s => Validate(() => new X500DistinguishedName("CN=" + s)));
        string hostname = Ask("Leaf DNS name", "localhost", ValidateDns);
        if (Utils.SplitList(hostname).Count() != 1)
            throw new CaToolException("Enter one DNS name for the chain's leaf certificate.");
        var root = ConfigureKey(new CertificateOptions
        {
            Role = CertRole.Root,
            Subject = "CN=" + name + " Root CA",
            Days = (int)Program.DefaultLifetime(CertRole.Root).TotalDays,
            OutputPath = Program.DefaultOut(CertRole.Root, "CN=" + name + " Root CA", directory),
        }, allowMlDsa: true);
        // One algorithm profile keeps all three signatures compatible, including ML-DSA.
        var subordinate = root with
        {
            Role = CertRole.Subordinate,
            Subject = "CN=" + name + " Issuing CA",
            Days = (int)Program.DefaultLifetime(CertRole.Subordinate).TotalDays,
            OutputPath = Program.DefaultOut(CertRole.Subordinate, "CN=" + name + " Issuing CA", directory),
            IssuerPath = root.OutputPath,
            PathLength = 0,
        };
        var leaf = root with
        {
            Role = CertRole.Leaf,
            Subject = "CN=" + hostname,
            DnsNames = hostname,
            Eku = "serverAuth",
            IpAddresses = hostname == "localhost" ? "127.0.0.1,::1" : null,
            Days = (int)Program.DefaultLifetime(CertRole.Leaf).TotalDays,
            OutputPath = Program.DefaultOut(CertRole.Leaf, "CN=" + hostname, directory),
            IssuerPath = subordinate.OutputPath,
        };
        CertificateOptions[] chain = [root, subordinate, leaf];
        ValidateDestinations(chain);
        Step("2. Review");
        foreach (CertificateOptions options in chain) Review(options);
        _console.MarkupLine("[grey]One passphrase will protect all three PFX files. Each also gets a public .cer file.[/]");
        if (!Confirm("Build this chain?", defaultValue: false)) return;
        ConfirmReplacement(chain);
        string password = Password(confirm: true);
        Step("3. Build");
        for (int i = 0; i < chain.Length; i++)
        {
            CertificateOptions options = chain[i] with { IssuerPassword = i == 0 ? null : password };
            CertificateFiles files = Generate(options, password, $"[{i + 1}/3] Creating {options.Role} certificate...");
            Success(files);
            if (OperatingSystem.IsWindows()) OfferStoreImport(files, options.Role, password);
        }
        var tree = new Tree("[bold green]Your test chain[/]");
        tree.AddNode(new Text(root.Subject)).AddNode(new Text(subordinate.Subject)).AddNode(new Text(leaf.Subject));
        _console.Write(tree);
        _console.MarkupLine("[grey]Files are saved. Any Windows certificate-store installation is reported above.[/]");
    }

    internal CertificateFiles Generate(CertificateOptions options, string password, string status)
    {
        return _console.Status().Spinner(Spinner.Known.Dots).Start(Markup.Escape(status), _ =>
        {
            using X509Certificate2 certificate = Program.CreateCertificate(options);
            return Program.ExportCertificate(certificate, options.OutputPath, password);
        });
    }

    private void Inspect()
    {
        string path = PickFile("Choose a certificate or PFX", "*.cer", "*.crt", "*.pem", "*.pfx", "*.p12");
        byte[] raw = File.ReadAllBytes(path);
        bool isPem = Encoding.UTF8.GetString(raw).Contains("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal);
        bool isPfx = Path.GetExtension(path).ToLowerInvariant() is ".pfx" or ".p12" ||
            (!isPem && X509Certificate2.GetCertContentType(raw) == X509ContentType.Pkcs12);
        string password = isPfx
            ? Password(confirm: false, label: "PFX passphrase (blank if none)", allowEmpty: true)
            : "";
        using X509Certificate2 cert = Program.LoadAny(path, ArgMap.Parse(["-Password", password]));
        ShowCertificate(cert, path);
    }

    internal void ShowCertificate(X509Certificate2 cert, string path)
    {
        DateTime now = DateTime.UtcNow;
        string state = cert.NotBefore.ToUniversalTime() > now ? "Not yet valid" :
            cert.NotAfter.ToUniversalTime() <= now ? "Expired" : "Within validity period";
        Color color = state == "Within validity period" ? Color.Green : Color.Yellow;
        var identity = Details();
        identity.Columns[0].NoWrap();
        Row(identity, "File", Path.GetFullPath(path));
        Row(identity, "Subject", cert.Subject);
        Row(identity, "Issuer", cert.Issuer);
        Row(identity, "Self-issued", string.Equals(cert.Subject, cert.Issuer, StringComparison.Ordinal) ? "Yes" : "No");
        Row(identity, "Serial", cert.SerialNumber);
        Row(identity, "Version", "v" + cert.Version);
        Row(identity, "Valid from (UTC)", cert.NotBefore.ToUniversalTime().ToString("u"));
        Row(identity, "Valid until (UTC)", cert.NotAfter.ToUniversalTime().ToString("u"));
        identity.AddEmptyRow();
        identity.AddRow(new Markup("[cyan]Keys & fingerprints[/]"), Text.Empty);
        Row(identity, "Public key", $"{Program.DescribePublicKey(cert)} ({cert.PublicKey.EncodedKeyValue.RawData.Length} bytes)");
        Row(identity, "Signature", Program.Describe(cert.SignatureAlgorithm));
        Row(identity, "Private key", cert.HasPrivateKey ? "Present" : "Not present");
        Row(identity, "SHA-256", cert.GetCertHashString(HashAlgorithmName.SHA256));
        Row(identity, "SHA-1", cert.Thumbprint);
        identity.AddEmptyRow();
        identity.AddRow(new Markup("[cyan]Extensions[/]"), Text.Empty);
        Row(identity, "Extension", "Details");
        foreach (X509Extension extension in cert.Extensions)
        {
            var description = new StringBuilder();
            Program.AppendExtension(description, extension, includeOid: false);
            Row(identity, extension.Oid?.Value ?? "?", description.ToString().Trim());
        }
        var content = new Rows(
            new Text($"{cert.Subject}\n{state}", new Style(color)),
            Text.Empty,
            identity,
            Text.Empty,
            new Text("Inspection does not verify trust, signatures, or revocation.", new Style(Color.Grey)));
        _console.Write(new Panel(content).Header("[cyan]Certificate inspector[/]").Border(BoxBorder.Rounded));
    }

    internal void Review(CertificateOptions options)
    {
        var table = Details();
        Row(table, "Role", options.Role.ToString());
        Row(table, "Subject", options.Subject);
        Row(table, "Key", options.KeyType switch
        {
            KeyType.Rsa => $"RSA {options.KeySize}-bit",
            KeyType.Ecc => $"ECDSA {options.Curve}",
            _ => $"ML-DSA-{options.MlDsaLevel} (post-quantum)",
        });
        Row(table, "Lifetime", $"{options.Days} days (backdated one hour)");
        Row(table, "Issuer", options.IssuerPath ?? "Self-signed");
        if (options.Role == CertRole.Leaf)
        {
            Row(table, "DNS SANs", string.IsNullOrEmpty(options.DnsNames) ? "Hostname-like CN, if present" : options.DnsNames);
            Row(table, "IP SANs", options.IpAddresses ?? "None");
        }
        Row(table, "Key usage", CertificateUsage.DescribeKeyUsage(CertificateUsage.EffectiveKeyUsage(options)));
        Row(table, "EKU", options.Eku is "" ? "None (no EKU extension)" :
            options.Eku ?? (options.Role == CertRole.Leaf ? "serverAuth,clientAuth" : "None"));
        if (options.Role != CertRole.Leaf) Row(table, "Path length", options.PathLength?.ToString() ?? "Unconstrained");
        if (options.Cdp is not null) Row(table, "CRL distribution", options.Cdp);
        Row(table, "Private key", Path.GetFullPath(options.OutputPath));
        Row(table, "Public certificate", Path.GetFullPath(Path.ChangeExtension(options.OutputPath, ".cer")));
        _console.Write(new Panel(table).Header("[cyan]Ready to create[/]").Border(BoxBorder.Rounded));
        _console.Write(new Panel(new Text(options.CommandLine))
            .Header("[grey]Equivalent PowerShell command (passwords prompted)[/]").Border(BoxBorder.Rounded));
    }

    private void Success(CertificateFiles files)
    {
        _console.Write(new Panel(new Text($"Private key: {files.PfxPath}\nPublic certificate: {files.CerPath}"))
            .Header("[bold green]Certificate created[/]").Border(BoxBorder.Rounded).BorderColor(Color.Green));
    }

    internal void OfferStoreImport(CertificateFiles files, CertRole role, string password)
    {
        if (!Confirm("Add this certificate to a Windows certificate store?", defaultValue: false)) return;
        const string skip = "Skip installation";
        string scope = Choose("Windows store scope", ["CurrentUser", "LocalMachine", skip], value => value switch
        {
            "CurrentUser" => "Current User (your account; recommended)",
            "LocalMachine" => "Local Machine (all users; administrator rights may be needed)",
            _ => value,
        });
        if (scope == skip) return;
        StoreLocation location = Enum.Parse<StoreLocation>(scope);
        (string Name, string Label)[] stores =
        [
            ("My", "Personal"),
            ("Root", "Trusted Root Certification Authorities"),
            ("CA", "Intermediate Certification Authorities"),
            ("TrustedPeople", "Trusted People"),
            ("TrustedPublisher", "Trusted Publishers"),
            ("WebHosting", "Web Hosting"),
        ];
        string recommended = role switch { CertRole.Root => "Root", CertRole.Subordinate => "CA", _ => "My" };
        string storeName = Choose("Windows certificate store",
            stores.OrderBy(store => store.Name == recommended ? 0 : 1).Select(store => store.Name).Append(skip),
            value => value == skip ? value :
                $"{stores.First(store => store.Name == value).Label} ({value}){(value == recommended ? " (recommended)" : "")}");
        if (storeName == skip) return;
        bool includePrivateKey = false;
        if (storeName is "My" or "WebHosting")
        {
            const string pfx = "Certificate and private key (PFX)";
            string material = Choose("What to install", [pfx, "Public certificate only (CER)", skip]);
            if (material == skip) return;
            includePrivateKey = material == pfx;
        }
        else
        {
            _console.MarkupLine("[grey]Only the public certificate will be installed; the private key stays in the PFX file.[/]");
        }
        try
        {
            _importToStore(files, password, location, storeName, includePrivateKey);
            _console.Write(new Panel(new Text($"Installed in {location}\\{storeName}\n" +
                (includePrivateKey ? "Certificate and private key." : "Public certificate only.")))
                .Header("[bold green]Certificate installed[/]").Border(BoxBorder.Rounded));
        }
        catch (Exception ex) when (ex is CaToolException or CryptographicException or UnauthorizedAccessException or IOException or NotSupportedException)
        {
            _console.Write(new Panel(new Text($"Could not install in {location}\\{storeName}: {ex.Message}\n" +
                "The CER and PFX files are still saved. Local Machine stores may require administrator rights."))
                .Header("[red]Certificate installation failed[/]").Border(BoxBorder.Rounded));
        }
    }

    internal static void ImportToStore(CertificateFiles files, string password, StoreLocation location,
        string storeName, bool includePrivateKey)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Certificate-store installation is only available on Windows.");
        if (includePrivateKey && storeName is "Root" or "CA" or "TrustedPeople" or "TrustedPublisher")
            throw new CaToolException("Install private keys in Personal or Web Hosting, not a trust store.");
        using var store = new X509Store(storeName, location);
        store.Open(OpenFlags.ReadWrite);
        X509KeyStorageFlags flags = X509KeyStorageFlags.PersistKeySet |
            (location == StoreLocation.LocalMachine ? X509KeyStorageFlags.MachineKeySet : X509KeyStorageFlags.UserKeySet);
        using X509Certificate2 certificate = includePrivateKey
            ? X509CertificateLoader.LoadPkcs12FromFile(files.PfxPath, password, flags, Program.PfxLoaderLimits)
            : X509CertificateLoader.LoadCertificateFromFile(files.CerPath);
        if (includePrivateKey && !certificate.HasPrivateKey)
            throw new CaToolException("The PFX does not contain a private key.");
        store.Add(certificate);
    }

    internal static void ValidateDestinations(IReadOnlyList<CertificateOptions> options)
    {
        var comparison = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var destinations = new HashSet<string>(comparison);
        foreach (CertificateOptions option in options)
        {
            string pfx = Path.GetFullPath(option.OutputPath);
            string cer = Path.ChangeExtension(pfx, ".cer");
            ValidationResult validation = ValidateOutput(pfx);
            if (!validation.Successful) throw new CaToolException(validation.Message ?? "Invalid output path.");
            if (!destinations.Add(pfx) || !destinations.Add(cer))
                throw new CaToolException("Output paths overlap. Choose different filenames.");
        }
        // Chain issuers are intentional dependencies; external issuers must never be overwritten.
        foreach (CertificateOptions option in options)
        {
            if (option.IssuerPath is not string issuer) continue;
            string fullIssuer = Path.GetFullPath(issuer);
            bool generatedIssuer = options.Any(other => !ReferenceEquals(other, option) &&
                comparison.Equals(Path.GetFullPath(other.OutputPath), fullIssuer));
            if (!generatedIssuer && destinations.Contains(fullIssuer))
                throw new CaToolException("Output would overwrite the issuer. Choose a different filename.");
        }
    }

    private void ConfirmReplacement(IReadOnlyList<CertificateOptions> options)
    {
        string[] existing = options.SelectMany(o => new[] { o.OutputPath, Path.ChangeExtension(o.OutputPath, ".cer") })
            .Where(File.Exists).Select(Path.GetFullPath).ToArray();
        if (existing.Length == 0) return;
        _console.Write(new Panel(new Text(string.Join(Environment.NewLine, existing)))
            .Header("[yellow]These files already exist[/]").Border(BoxBorder.Rounded));
        if (!Confirm("Replace all listed files?", defaultValue: false)) throw new OperationCanceledException();
    }

    internal string PickFile(string title, params string[] patterns)
    {
        string[] files = CertificateFileChoices(patterns);
        var labels = files.ToDictionary(path => path,
            path => $"{path} (file created {File.GetCreationTimeUtc(path):u})", StringComparer.Ordinal);
        var choices = files.Concat(["Enter a path...", Cancel]).ToArray();
        string chosen = Choose(title, choices, value => labels.TryGetValue(value, out string? label) ? label : value);
        return chosen == "Enter a path..."
            ? Ask("File path", validate: s => File.Exists(s) ? ValidationResult.Success() : ValidationResult.Error("File not found."))
            : chosen;
    }

    internal static string[] CertificateFileChoices(params string[] patterns)
    {
        string[] directories = Directory.Exists(Program.OutputDirectory) ? [".", Program.OutputDirectory] : ["."];
        return directories.SelectMany(directory => patterns.SelectMany(p => Directory.EnumerateFiles(directory, p)))
            .Distinct().OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToArray();
    }

    private string Choose(string title, IEnumerable<string> choices, Func<string, string>? label = null)
    {
        string choice = _console.Prompt(new SelectionPrompt<string>().Title("[bold cyan]" + Markup.Escape(title) + "[/]")
            .PageSize(10).UseConverter(value => Markup.Escape(label?.Invoke(value) ?? value)).AddChoices(choices)
            .HighlightStyle(new Style(Color.Cyan1)));
        if (choice == Cancel) throw new OperationCanceledException();
        return choice;
    }

    private bool Confirm(string title, bool defaultValue) =>
        _console.Prompt(new ConfirmationPrompt(Markup.Escape(title)) { DefaultValue = defaultValue });

    private string Ask(string title, string? defaultValue = null, Func<string, ValidationResult>? validate = null,
        bool optional = false, bool secret = false, bool editableDefault = false)
    {
        var prompt = new TextPrompt<string>("[cyan]" + Markup.Escape(title) + "[/]")
            .WithConverter(Markup.Escape);
        if (optional) prompt.AllowEmpty();
        if (!string.IsNullOrEmpty(defaultValue)) prompt.DefaultValue(defaultValue);
        if (editableDefault) prompt.EditableDefaultValue(true).HideDefaultValue();
        if (secret) prompt.Secret();
        prompt.Validate(value =>
        {
            string input = secret ? value : value.Trim();
            if (input == "/back" || (optional && input.Length == 0)) return ValidationResult.Success();
            if (input.Length == 0) return ValidationResult.Error("A value is required.");
            return validate?.Invoke(input) ?? ValidationResult.Success();
        });
        string answer = _console.Prompt(prompt);
        if (!secret) answer = answer.Trim();
        if (answer == "/back") throw new OperationCanceledException();
        return answer;
    }

    private string Password(bool confirm, string label = "Passphrase to protect the private key", bool allowEmpty = false)
    {
        while (true)
        {
            string password = Ask(label, secret: true, optional: allowEmpty);
            if (!confirm || string.Equals(password, Ask("Confirm passphrase", secret: true), StringComparison.Ordinal))
                return password;
            _console.MarkupLine("[red]Passphrases do not match. Try again.[/]");
        }
    }

    private int AskDays(int defaultDays, int maximum) =>
        int.Parse(Ask("Lifetime in days", defaultDays.ToString(CultureInfo.InvariantCulture),
            s => int.TryParse(s, out int days) && days > 0 && days <= maximum && days <= 2_900_000
                ? ValidationResult.Success()
                : ValidationResult.Error($"Enter 1 to {Math.Min(maximum, 2_900_000)} days; the certificate must not outlive its issuer.")),
            CultureInfo.InvariantCulture);

    private void Step(string title) =>
        _console.Write(new Rule("[bold cyan]" + Markup.Escape(title) + "[/]").LeftJustified());

    private static Table Details() => new Table().Border(TableBorder.None).HideHeaders().AddColumn("Field").AddColumn("Value");
    private static void Row(Table table, string field, string value) =>
        table.AddRow(new Text(field, new Style(Color.Grey)), new Text(value));
    private static string? NullIfEmpty(string value) => value.Length == 0 ? null : value;
    private static bool IsMlDsa(X509Certificate2 cert) => Program.MlDsaName(cert.PublicKey.Oid.Value ?? "") is not null;
    private static int IssuerLifetimeDays(X509Certificate2 cert) =>
        (int)Math.Floor((cert.NotAfter.ToUniversalTime() - DateTime.UtcNow.AddHours(-1)).TotalDays);

    private static ValidationResult ValidateSubject(string value, X500DistinguishedName? issuer = null) =>
        Validate(() =>
        {
            var subject = new X500DistinguishedName(value);
            if (string.IsNullOrWhiteSpace(Utils.ExtractCn(subject)))
                throw new CaToolException("Enter a common name after CN=.");
            if (issuer is not null)
                Utils.ValidateIntermediateCn(subject, issuer);
        });

    private static ValidationResult ValidateDns(string value) => Validate(() => Utils.ValidateDnsNames(value));

    private static ValidationResult ValidateIps(string value) => Utils.SplitList(value).Any() &&
        Utils.SplitList(value).All(s => IPAddress.TryParse(s, out _))
        ? ValidationResult.Success() : ValidationResult.Error("Enter valid IPv4 or IPv6 addresses, separated by commas.");

    internal static ValidationResult ValidateOutput(string value)
    {
        return Validate(() =>
        {
            if (Path.GetExtension(value).ToLowerInvariant() is not (".pfx" or ".p12"))
                throw new CaToolException("Use a .pfx or .p12 filename; a separate .cer file will also be written.");
            string path = Path.GetFullPath(value);
            if (Path.GetFileName(path).IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
                throw new CaToolException("The output filename contains invalid characters.");
            if (!Program.CanUseOutputDirectory(Path.GetDirectoryName(path)!))
                throw new CaToolException("The output directory does not exist.");
            if (Directory.Exists(path) || Directory.Exists(Path.ChangeExtension(path, ".cer")))
                throw new CaToolException("An output path names a directory. Choose a different filename.");
        });
    }

    private static ValidationResult Validate(Action action)
    {
        try
        {
            action();
            return ValidationResult.Success();
        }
        catch (Exception ex) when (ex is CaToolException or ArgumentException or CryptographicException or NotSupportedException)
        {
            return ValidationResult.Error(Markup.Escape(ex.Message));
        }
    }
}
