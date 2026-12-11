using System.Globalization;
using System.ComponentModel;
using System.Diagnostics.Eventing.Reader;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Spectre.Console;
using Spectre.Console.Rendering;

namespace MiniCa;

internal sealed class CertToolbox(IAnsiConsole console,
    Action<CertificateFiles, string, StoreLocation, string, bool>? importToStore = null,
    Action<X509Certificate2, string?>? openCertUi = null,
    Func<X509Certificate2, CertificateTrustResult>? evaluateTrust = null,
    Func<DateTimeOffset, SchannelEventResult>? readSchannelEvents = null)
{
    private const string Back = "Back";
    private const string Continue = "Continue";
    private const string EscapeSentinel = "\0__minica_escape__";

    private sealed class AbortOperationException : OperationCanceledException;
    private sealed class EscapePressedException : Exception;

    private sealed class EscapeConsole(IAnsiConsole inner) : IAnsiConsole
    {
        public Profile Profile => inner.Profile;
        public IAnsiConsoleCursor Cursor => inner.Cursor;
        public IAnsiConsoleInput Input { get; } = new EscapeInput(inner.Input);
        public IExclusivityMode ExclusivityMode => inner.ExclusivityMode;
        public RenderPipeline Pipeline => inner.Pipeline;
        public void Clear(bool home) => inner.Clear(home);
        public void Write(IRenderable renderable) => inner.Write(renderable);
        public void WriteAnsi(Action<AnsiWriter> action) => inner.WriteAnsi(action);
    }

    private sealed class EscapeInput(IAnsiConsoleInput inner) : IAnsiConsoleInput
    {
        public bool IsKeyAvailable() => inner.IsKeyAvailable();

        public ConsoleKeyInfo? ReadKey(bool intercept)
        {
            ConsoleKeyInfo? key = inner.ReadKey(intercept);
            if (key is { Key: ConsoleKey.Escape }) throw new EscapePressedException();
            return key;
        }

        public async Task<ConsoleKeyInfo?> ReadKeyAsync(bool intercept, CancellationToken cancellationToken)
        {
            ConsoleKeyInfo? key = await inner.ReadKeyAsync(intercept, cancellationToken).ConfigureAwait(false);
            if (key is { Key: ConsoleKey.Escape }) throw new EscapePressedException();
            return key;
        }
    }

    private static readonly (string Name, string Label)[] WindowsStores =
    [
        ("My", "Personal"),
        ("Root", "Trusted Root Certification Authorities"),
        ("CA", "Intermediate Certification Authorities"),
        ("TrustedPeople", "Trusted People"),
        ("TrustedPublisher", "Trusted Publishers"),
        ("WebHosting", "Web Hosting"),
    ];

    private static readonly (string Line, Color Color)[] BannerLines =
    [
        (@" __  __ _       _  ____    _", new Color(239, 108, 124)),
        (@"|  \/  (_)_ __ (_)/ ___|  / \", new Color(205, 113, 153)),
        (@"| |\/| | | '_ \| | |     / _ \", new Color(170, 118, 182)),
        (@"| |  | | | | | | | |___ / ___ \", new Color(136, 123, 212)),
        (@"|_|  |_|_|_| |_|_|\____/_/   \_\", new Color(102, 128, 241)),
    ];

    private const string AppVersion = "1.00";
    private const string AuthorLine = "by Michael Howard (Post Quantum Cryptography), Azure Security, Microsoft Corp.";

    internal static string BuildTimestamp =>
        typeof(CertToolbox).Assembly
            .GetCustomAttributes<AssemblyMetadataAttribute>()
            .FirstOrDefault(a => a.Key == "BuildTimestamp")?.Value
        ?? "unknown";

    private readonly IAnsiConsole _console = console;
    private readonly Action<CertificateFiles, string, StoreLocation, string, bool> _importToStore =
        importToStore ?? WindowsCertificateStore.ImportToStore;
    private readonly Action<X509Certificate2, string?> _openCertUi =
        openCertUi ?? WindowsCertificateStore.OpenCertificateUi;
    private readonly Func<X509Certificate2, CertificateTrustResult> _evaluateTrust =
        evaluateTrust ?? (static cert => CertificateEngine.EvaluateTrust(cert));
    private readonly Func<DateTimeOffset, SchannelEventResult> _readSchannelEvents =
        readSchannelEvents ?? SchannelEventLog.Read;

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
        foreach ((string line, Color color) in BannerLines)
        {
            _console.Write(new Text(line, new Style(color)));
            _console.WriteLine();
        }
        _console.MarkupLine($"[grey70]{Markup.Escape(AuthorLine)}[/]");
        _console.MarkupLine($"[white]Version {AppVersion}[/] [grey70](compiled {Markup.Escape(BuildTimestamp)})[/]");
        _console.Write(new Rule());
        _console.MarkupLine("[white]Certificate testing toolbox. For testing and educational purposes only. DO NOT use in production[/]");

        while (true)
        {
            _console.WriteLine();
            string? action = ChooseOrBack("What would you like to make?", [
                "Create a root CA", "Create an issuing CA", "Create a leaf certificate",
                "Build a complete test chain", "Inspect a certificate",
                "Visualize certificate relationships", "Start an HTTPS test server", "Clean up certificates and keys",
                "Sign a file with Authenticode", "Exit",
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
                    case "Visualize certificate relationships": VisualizeRelationships(); break;
                    case "Start an HTTPS test server": StartHttpsServerAsync().GetAwaiter().GetResult(); break;
                    case "Clean up certificates and keys": CleanupCertificates(); break;
                    case "Sign a file with Authenticode": SignFile(); break;
                    default:
                        _console.MarkupLine("[cyan]MiniCA closed.[/]");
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
        while (true)
        {
            string? issuerPath = null;
            string? issuerPassword = null;
            X509Certificate2? issuer = null;
            if (role != CertRole.Root)
            {
                while (true)
                {
                    issuerPath = PickFileOrBack("Choose an issuer PFX", "*.pfx", "*.p12");
                    if (issuerPath is null) throw new OperationCanceledException();
                    try
                    {
                        issuerPassword = Password(confirm: false, label: "Issuer passphrase");
                        issuer = OpenIssuer(issuerPath, issuerPassword, role);
                        break;
                    }
                    catch (OperationCanceledException ex) when (ex is not AbortOperationException)
                    {
                        // Esc or /back at passphrase returns to the issuer file picker.
                    }
                }
            }

            // The loaded key is used only to validate the issuer; signing reloads it through the shared engine.
            using (issuer)
            {
                while (true)
                {
                    var options = new CertificateOptions
                    {
                        Role = role,
                        Subject = "CN=",
                        Days = (int)Program.DefaultLifetime(role).TotalDays,
                        IssuerPath = issuerPath,
                        IssuerPassword = issuerPassword,
                    };

                    bool localhostPreset = false;
                    bool codeSigningPreset = false;
                    if (role == CertRole.Leaf)
                    {
                        string? preset = ChooseOrBack("Start with a preset", [
                            "Localhost HTTPS", "TLS server", "TLS client", "Code signing", "Custom leaf", Back,
                        ]);
                        if (preset is null) break;
                        localhostPreset = preset == "Localhost HTTPS";
                        codeSigningPreset = preset == "Code signing";
                        if (codeSigningPreset)
                            CertificateUsage.ValidateIssuerEkus(issuer!, "codeSigning");
                        options = options with
                        {
                            Eku = preset switch
                            {
                                "TLS server" or "Localhost HTTPS" => "serverAuth",
                                "TLS client" => "clientAuth",
                                "Code signing" => "codeSigning",
                                _ => null,
                            },
                            Days = codeSigningPreset ? 365 : options.Days,
                            DnsNames = preset == "Localhost HTTPS" ? "localhost" : null,
                            IpAddresses = preset == "Localhost HTTPS" ? "127.0.0.1,::1" : null,
                        };
                    }

                    try
                    {
                        options = options with
                        {
                            Subject = Ask(
                                codeSigningPreset ? "Publisher subject distinguished name (CN=...)" : "Subject distinguished name (CN=...)",
                                options.Subject,
                                value => ValidateSubject(value, role == CertRole.Subordinate ? issuer?.SubjectName : null),
                                editableDefault: true),
                        };
                        options = ConfigureKey(options, allowMlDsa: true);
                        options = options with
                        {
                            KeyUsage = string.Join(",", CertificateUsage.KuNames(CertificateUsage.Suggest(
                                role, options.KeyType, options.Eku ?? (role == CertRole.Leaf ? "serverAuth,clientAuth" : "")))),
                        };
                        int maximumDays = issuer is null ? int.MaxValue : CertificateUsage.IssuerLifetimeDays(issuer);
                        options = options with
                        {
                            Days = AskDays(Math.Min(options.Days ?? (int)Program.DefaultLifetime(role).TotalDays, maximumDays), maximumDays),
                        };
                        if (role == CertRole.Leaf && !codeSigningPreset)
                        {
                            options = options with
                            {
                                DnsNames = NullIfEmpty(Ask("DNS names (not IP addresses; blank uses a hostname-like CN)", options.DnsNames,
                                    value => Validate(() =>
                                    {
                                        Utils.ValidateDnsNames(value);
                                        if (localhostPreset && !Utils.SplitList(value).Contains("localhost", StringComparer.OrdinalIgnoreCase))
                                            throw new CaToolException("The Localhost HTTPS preset needs DNS: localhost. Keep localhost in DNS names; put 127.0.0.1 and ::1 in IP addresses.");
                                    }), optional: !localhostPreset)),
                                IpAddresses = NullIfEmpty(Ask("IP addresses (comma-separated; optional)", options.IpAddresses, ValidateIps, optional: true)),
                            };
                            X509Extension? san = Utils.BuildSubjectAlternativeNames(
                                Utils.ParseDistinguishedName(options.Subject), options.DnsNames, options.IpAddresses);
                            if (san is X509SubjectAlternativeNameExtension names)
                                options = options with { DnsNames = NullIfEmpty(string.Join(",", names.EnumerateDnsNames())) };
                        }

                        ShowKeyUsage(
                            CertificateUsage.EffectiveKeyUsage(options),
                            codeSigningPreset ? "Code signing key usage" : "Key usage if you make no changes");
                        bool configuredUsages = false;
                        if (codeSigningPreset)
                        {
                            _console.MarkupLine("[grey]Code signing EKU: Code signing (codeSigning / 1.3.6.1.5.5.7.3.3).[/]");
                            while (true)
                            {
                                if (!Confirm("Add a CRL distribution point (CDP) URI?", defaultValue: false)) break;
                                try
                                {
                                    options = options with { Cdp = AskCdp(options.Cdp) };
                                    break;
                                }
                                catch (OperationCanceledException ex) when (ex is not AbortOperationException) { }
                            }
                        }
                        else
                        {
                            if (role == CertRole.Root)
                            {
                                _console.MarkupLine("[grey]Root CAs have no EKU restriction by default.[/]");
                                while (true)
                                {
                                    if (!Confirm("Choose EKU restrictions and key usages for this root CA?", defaultValue: false)) break;
                                    try
                                    {
                                        options = ConfigureUsages(options);
                                        break;
                                    }
                                    catch (OperationCanceledException ex) when (ex is not AbortOperationException) { }
                                }
                            }
                            else if (role == CertRole.Subordinate)
                            {
                                options = ConfigureUsages(options, CertificateUsage.IssuerEkuOids(issuer));
                            }
                            else if (CertificateUsage.IssuerEkuOids(issuer) is { } issuerEkus &&
                                     CertificateUsage.CheckIssuerEkus(issuerEkus, options.Eku ?? "serverAuth,clientAuth") is not null)
                            {
                                _console.MarkupLine("[yellow]The selected issuer restricts allowed EKUs. Choose permitted purposes for this leaf.[/]");
                                options = ConfigureUsages(options with { Eku = string.Join(",", issuerEkus) }, issuerEkus);
                                configuredUsages = true;
                            }
                            while (true)
                            {
                                if (!Confirm("Configure advanced extensions?", defaultValue: false)) break;
                                try
                                {
                                    options = ConfigureExtensions(options, configureUsages: role == CertRole.Leaf && !configuredUsages, issuer: issuer);
                                    break;
                                }
                                catch (OperationCanceledException ex) when (ex is not AbortOperationException) { }
                            }
                        }
                        if (issuer is not null)
                            CertificateUsage.ValidateIssuerEkus(issuer, options.Eku ?? (role == CertRole.Leaf ? "serverAuth,clientAuth" : null));
                        options = options with
                        {
                            OutputPath = Ask("Output private-key file (.pfx or .p12)",
                                Program.DefaultOut(options), ValidateOutput),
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
                        return;
                    }
                    catch (OperationCanceledException ex) when (ex is not AbortOperationException)
                    {
                        if (role == CertRole.Leaf) continue;
                        if (role == CertRole.Subordinate) break;
                        throw;
                    }
                }
            }
        }
    }

    private X509Certificate2 OpenIssuer(string path, string password, CertRole role)
    {
        X509Certificate2 issuer = Program.LoadIssuer(path, password);
        try
        {
            CertificateUsage.ValidateIssuer(issuer, role);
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

    internal CertificateOptions ConfigureKey(CertificateOptions options, bool allowMlDsa = true, bool completeChain = false)
    {
        const string recommended = "ML-DSA (post-quantum, recommended)";
        List<string> choices = [];
        if (allowMlDsa && MLDsa.IsSupported) choices.Add(recommended);
        choices.AddRange(["ECDSA", "RSA", Back]);

        while (true)
        {
            string? key = ChooseOrBack("Subject key algorithm", choices);
            if (key is null) throw new OperationCanceledException();

            if (key == "RSA")
            {
                string? size = ChooseOrBack("RSA key size", ["3072", "2048", "4096", Back]);
                if (size is null) continue;
                return options with
                {
                    KeyType = KeyType.Rsa,
                    KeySize = int.Parse(size, CultureInfo.InvariantCulture),
                };
            }
            if (key == recommended)
            {
                const string byRole = "Use role defaults";
                string roleLevel = Program.DefaultMlDsaLevel(options.Role).ToString(CultureInfo.InvariantCulture);
                string defaultLabel = completeChain ? "Use role defaults (root 87, intermediate 65, leaf 44)" : $"{roleLevel} (default)";
                string[] levels = ["44", "65", "87"];
                IEnumerable<string> choicesByLevel = levels.Where(level => completeChain || level != roleLevel)
                    .Prepend(byRole).Append(Back);
                string? choice = ChooseOrBack(completeChain ? "ML-DSA levels for the chain" : "ML-DSA security level", choicesByLevel,
                    value => value == byRole ? defaultLabel :
                        completeChain && value != Back ? $"{value} for all three certificates" : value);
                if (choice is null) continue;
                return options with
                {
                    KeyType = KeyType.MlDsa,
                    MlDsaLevel = choice == byRole ? null : int.Parse(choice, CultureInfo.InvariantCulture),
                };
            }

            string? curve = ChooseOrBack("ECDSA curve", ["nistP384", "nistP256", "nistP521", Back],
                value => value == "nistP256" ? "nistP256 (deprecated)" : value);
            if (curve is null) continue;
            return options with
            {
                KeyType = KeyType.Ecc,
                Curve = curve,
            };
        }
    }

    private CertificateOptions ConfigureExtensions(CertificateOptions options, bool configureUsages, X509Certificate2? issuer = null)
    {
        if (options.Role != CertRole.Leaf)
        {
            string length = Ask("CA path length (blank = unconstrained; 0 = leaf signing only)",
                options.PathLength?.ToString(CultureInfo.InvariantCulture),
                s => int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out int n) && n >= 0
                    ? ValidationResult.Success()
                    : ValidationResult.Error("Enter a nonnegative integer."), optional: true);
            options = options with { PathLength = length.Length == 0 ? null : int.Parse(length, CultureInfo.InvariantCulture) };
        }
        if (configureUsages) options = ConfigureUsages(options, CertificateUsage.IssuerEkuOids(issuer));
        return options with { Cdp = AskCdp(options.Cdp) };
    }

    private string? AskCdp(string? current) =>
        NullIfEmpty(Ask("CRL distribution URI (optional)", current,
            s => Uri.TryCreate(s, UriKind.Absolute, out _) && Ascii.IsValid(s)
                ? ValidationResult.Success() : ValidationResult.Error("Enter an absolute ASCII URI."), optional: true));

    internal CertificateOptions ConfigureUsages(CertificateOptions options, string[]? issuerOids = null)
    {
        const string custom = "Custom OIDs...";
        string[] ekuNames = [.. CertificateUsage.EkuChoices.Select(choice => choice.Name), custom];
        string[] kuNames = [.. CertificateUsage.KuChoices.Select(choice => choice.Name)];

        while (true)
        {
            string[] currentOids = CertificateUsage.EkuOids(options.Eku ??
                (options.Role == CertRole.Leaf ? "serverAuth,clientAuth" : ""));
            string[] customOids = [.. currentOids.Where(oid => !CertificateUsage.KnownEkuOids.Contains(oid))];
            List<string> defaults = [.. CertificateUsage.EkuChoices
                .Where(choice => currentOids.Contains(choice.Oid, StringComparer.Ordinal))
                .Select(choice => choice.Name)];
            if (customOids.Length > 0) defaults.Add(custom);

            _console.MarkupLine(options.Role switch
            {
                CertRole.Root => "[grey]Leave all EKUs unchecked for a general-purpose root. Selecting EKUs can restrict descendant certificates.[/]",
                CertRole.Subordinate => "[grey]Select all permitted descendant purposes. No checks = no EKU restriction of its own; a restricted issuer requires an explicit subset.[/]",
                _ => "[grey]No EKUs checked = no EKU extension. Preset purposes are already checked.[/]",
            });
            string[]? selectedEkus = CheckboxesOrBack(options.Role switch
            {
                CertRole.Root => "Root CA EKU restrictions (optional)",
                CertRole.Subordinate => "Intermediate CA EKU restrictions - select permitted purposes",
                _ => "Extended key usage - what will this certificate do?",
            },
                ekuNames,
                [.. defaults],
                name => CertificateUsage.EkuChoiceByName.TryGetValue(name, out EkuChoice? choice)
                    ? $"{choice.Label} ({choice.Name})"
                    : name);
            if (selectedEkus is null) throw new OperationCanceledException();

            List<string> ekus = [.. selectedEkus.Where(name => name != custom)];
            if (selectedEkus.Contains(custom))
            {
                string input;
                try
                {
                    input = Ask("Custom EKU OIDs (comma-separated)", string.Join(",", customOids),
                        value => Validate(() =>
                        {
                            string[] oids = [.. Utils.SplitList(value)];
                            if (oids.Length == 0) throw new CaToolException("Enter at least one OID.");
                            foreach (string oid in oids) CertificateUsage.ValidateRawOid(oid);
                        }));
                }
                catch (OperationCanceledException ex) when (ex is not AbortOperationException)
                {
                    continue;
                }
                var selectedOids = new HashSet<string>(CertificateUsage.EkuOids(string.Join(",", ekus)), StringComparer.Ordinal);
                foreach (string oid in Utils.SplitList(input))
                    if (selectedOids.Add(oid)) ekus.Add(oid);
            }
            string eku = string.Join(",", ekus);
            X509KeyUsageFlags suggested = CertificateUsage.Suggest(options.Role, options.KeyType, eku);
            ShowKeyUsage(suggested, "Default key usage - leave the checked selections unchanged to use this");
            string[]? selectedKus = CheckboxesOrBack("Key usage - suggested defaults are checked; adjust if needed",
                kuNames,
                CertificateUsage.KuNames(suggested),
                name => CertificateUsage.KuChoiceByName.TryGetValue(name, out KeyUsageChoice? choice)
                    ? $"{choice.Label} ({choice.Name})"
                    : name);
            if (selectedKus is null)
            {
                options = options with { Eku = eku };
                continue;
            }
            string ku = string.Join(",", selectedKus);
            var check = CertificateUsage.Check(options.Role, options.KeyType, eku, CertificateUsage.ParseKeyUsage(ku));
            List<string> errors = [.. check.Errors];
            if (CertificateUsage.CheckIssuerEkus(issuerOids, eku) is string issuerError)
                errors.Add(issuerError);
            if (errors.Count > 0)
            {
                _console.Write(new Panel(new Text(string.Join(Environment.NewLine, errors), new Style(Color.Red)))
                    .Header("[red]KU / EKU conflicts[/]").Border(BoxBorder.Rounded));
                options = options with { Eku = eku };
                string? resolution = ChooseOrBack("Resolve the conflicts before creating the certificate", ["Edit EKU and KU selections", "Cancel"]);
                if (resolution == "Cancel") throw new AbortOperationException();
                continue;
            }
            if (check.Warnings.Count > 0)
            {
                bool caRestriction = options.Role != CertRole.Leaf &&
                    CertificateUsage.EkuOids(eku).Length > 0 && check.Warnings.Count == 1;
                _console.Write(new Panel(new Text(string.Join(Environment.NewLine, check.Warnings), new Style(Color.Yellow)))
                    .Header(caRestriction ? "[yellow]CA purpose restriction[/]" : "[yellow]KU / EKU warnings[/]").Border(BoxBorder.Rounded));
                bool proceed;
                try
                {
                    proceed = Confirm(caRestriction ? "Continue with this restriction?" : "Continue with these warnings?", defaultValue: false);
                }
                catch (OperationCanceledException ex) when (ex is not AbortOperationException)
                {
                    proceed = false;
                }
                if (!proceed)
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

    private string[]? CheckboxesOrBack(string title, string[] choices, string[] defaults, Func<string, string> label)
    {
        var prompt = new MultiSelectionPrompt<string>().Title("[bold cyan]" + Markup.Escape(title) + "[/]")
            .NotRequired().PageSize(12).UseConverter(name => Markup.Escape(label(name))).AddChoices(choices)
            .AddChoices([Continue, Back])
            .AddCancelResult([EscapeSentinel])
            .InstructionsText("[grey]Up/down: move. Space: toggle. Enter: Continue. Esc or check Back to go back.[/]");
        foreach (string choice in defaults) prompt.Select(choice);
        string[] selected = [.. _console.Prompt(prompt)];
        if (selected.Contains(EscapeSentinel) || selected.Contains(Back)) return null;
        return [.. selected.Where(choice => choice != Continue)];
    }

    private void ShowKeyUsage(X509KeyUsageFlags flags, string title) =>
        _console.Write(new Panel(new Text(CertificateUsage.DescribeKeyUsage(flags)))
            .Header("[cyan]" + Markup.Escape(title) + "[/]").Border(BoxBorder.Rounded));

    private void CreateChain()
    {
        Step("1. Plan a complete chain");
        _console.MarkupLine("[grey]Creates three certificates in one flow: root CA -> issuing CA -> leaf.[/]");
        string directory = Ask("Output directory", Program.OutputDirectory,
            s => Validate(() =>
            {
                if (!Program.CanUseOutputDirectory(s))
                    throw new CaToolException("Choose an existing directory, or a Certs folder in an existing directory.");
            }));
        string name = Ask("CA name", "MiniCA Test", s => Validate(() =>
        {
            X500DistinguishedName rootDn = Utils.BuildCommonName(s + " Root CA");
            _ = Program.DefaultOut(CertRole.Root, rootDn.Name, directory);
        }));
        string hostname = Ask("Leaf DNS name", "localhost", ValidateSingleDns);

        string rootSubject = Utils.BuildCommonName(name + " Root CA").Name;
        string subSubject = Utils.BuildCommonName(name + " Issuing CA").Name;
        string leafSubject = Utils.BuildCommonName(hostname).Name;

        var root = ConfigureKey(new CertificateOptions
        {
            Role = CertRole.Root,
            Subject = rootSubject,
            Days = (int)Program.DefaultLifetime(CertRole.Root).TotalDays,
        }, allowMlDsa: true, completeChain: true);
        root = root with { OutputPath = Program.DefaultOut(root, directory) };
        var subordinate = root with
        {
            Role = CertRole.Subordinate,
            Subject = subSubject,
            Days = (int)Program.DefaultLifetime(CertRole.Subordinate).TotalDays,
            IssuerPath = root.OutputPath,
            PathLength = 0,
        };
        subordinate = subordinate with { OutputPath = Program.DefaultOut(subordinate, directory) };
        var leaf = root with
        {
            Role = CertRole.Leaf,
            Subject = leafSubject,
            DnsNames = hostname,
            Eku = "serverAuth",
            IpAddresses = string.Equals(hostname, "localhost", StringComparison.OrdinalIgnoreCase) ? "127.0.0.1,::1" : null,
            Days = (int)Program.DefaultLifetime(CertRole.Leaf).TotalDays,
            IssuerPath = subordinate.OutputPath,
        };
        leaf = leaf with { OutputPath = Program.DefaultOut(leaf, directory) };
        _console.MarkupLine("[grey]Default chain usage: unrestricted signing CAs and a TLS server leaf.[/]");
        while (true)
        {
            if (!Confirm("Choose EKUs and key usages for the root, intermediate, and leaf?", defaultValue: false))
                break;
            if (TryConfigureChainUsages(ref root, ref subordinate, ref leaf))
                break;
        }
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

    private bool TryConfigureChainUsages(ref CertificateOptions root, ref CertificateOptions subordinate, ref CertificateOptions leaf)
    {
        CertificateOptions nextRoot = root;
        CertificateOptions nextSub = subordinate;
        CertificateOptions nextLeaf = leaf;
        int stage = 0;
        while (stage < 3)
        {
            try
            {
                switch (stage)
                {
                    case 0:
                        nextRoot = ConfigureUsages(nextRoot);
                        stage = 1;
                        break;
                    case 1:
                        nextSub = ConfigureChainChildUsages(subordinate, nextRoot);
                        stage = 2;
                        break;
                    default:
                        nextLeaf = ConfigureChainChildUsages(leaf, nextSub);
                        stage = 3;
                        break;
                }
            }
            catch (OperationCanceledException ex) when (ex is not AbortOperationException)
            {
                if (stage == 0) return false;
                stage--;
            }
        }
        root = nextRoot;
        subordinate = nextSub;
        leaf = nextLeaf;
        return true;
    }

    private CertificateOptions ConfigureChainChildUsages(CertificateOptions child, CertificateOptions issuer)
    {
        string[]? allowed = string.IsNullOrEmpty(issuer.Eku) ? null : CertificateUsage.EkuOids(issuer.Eku);
        if (CertificateUsage.CheckIssuerEkus(allowed, child.Eku) is not null)
            child = child with { Eku = child.Role == CertRole.Leaf ? Utils.SplitList(issuer.Eku).First() : issuer.Eku };
        return ConfigureUsages(child, allowed);
    }

    internal CertificateFiles Generate(CertificateOptions options, string password, string status)
    {
        return _console.Status().Spinner(Spinner.Known.Dots).Start(Markup.Escape(status), _ =>
        {
            using X509Certificate2 certificate = Program.CreateCertificate(options);
            return Program.ExportCertificate(certificate, options.OutputPath, password, options.IssuerPath);
        });
    }

    private void Inspect()
    {
        while (true)
        {
            string? path = PickFileOrBack("Choose a certificate or PFX", "*.cer", "*.crt", "*.pem", "*.pfx", "*.p12");
            if (path is null) throw new OperationCanceledException();
            CertificateEngine.CertificateFileProbe probe = CertificateEngine.ProbeCertificateFile(path);
            try
            {
                using X509Certificate2 cert = CertificateEngine.LoadProbedCertificate(probe, () =>
                    Password(confirm: false, label: "PFX passphrase (blank if none)", allowEmpty: true));
                ShowCertificate(cert, path);
                if (OperatingSystem.IsWindows())
                    OfferCertificateViewer(cert, Path.GetFileName(path));
                return;
            }
            catch (OperationCanceledException ex) when (ex is not AbortOperationException)
            {
                // Esc or /back at PFX passphrase returns to the file picker.
            }
        }
    }

    internal void SignFile()
    {
        if (!OperatingSystem.IsWindows())
            throw new CaToolException("Authenticode signing requires Windows.");
        _console.MarkupLine("[white]Sign a supported file, including .ps1, .exe, .dll, or .msi, with a code-signing PFX (RSA or ML-DSA).[/]");
        while (true)
        {
            string? certificatePath = PickFileOrBack("Choose a code-signing PFX (RSA or ML-DSA)", "*.pfx", "*.p12");
            if (certificatePath is null) throw new OperationCanceledException();
            try
            {
                string password = Password(confirm: false, label: "Signing PFX passphrase (blank if none)", allowEmpty: true);
                string path = PickSigningFile();
                string timestampInput = Ask("Timestamp server URL (default or 'none' to disable)",
                    AuthenticodeSigner.DefaultTimestampUrl, ValidateTimestampServer);
                string? timestampUrl = AuthenticodeSigner.ResolveTimestampUrl(timestampInput, defaultToDigiCert: true);
                var details = Details();
                Row(details, "File", Path.GetFullPath(path));
                Row(details, "Signing PFX", Path.GetFullPath(certificatePath));
                Row(details, "Signature", "SHA-256 digest; existing signatures are replaced.");
                Row(details, "Timestamp", timestampUrl ?? "Disabled");
                _console.Write(new Panel(details).Header("[bold cyan]Review Authenticode signing[/]").Border(BoxBorder.Rounded));
                if (!Confirm("Sign this file in place?", defaultValue: false)) return;
                AuthenticodeSigningResult result = AuthenticodeSigner.Sign(path, certificatePath, password, timestampUrl);
                _console.Write(new Panel(new Text($"File: {result.Path}\nSigner: {result.Subject}\nCertificate SHA-256: {result.CertificateSha256}"))
                    .Header("[bold green]Authenticode signed[/]").Border(BoxBorder.Rounded));
                return;
            }
            catch (OperationCanceledException ex) when (ex is not AbortOperationException)
            {
                // Esc or /back returns to signing certificate selection.
            }
        }
    }

    internal async Task StartHttpsServerAsync()
    {
        _console.MarkupLine("[white]Select a leaf PFX with Server Authentication usage (RSA, ECDSA, or ML-DSA).[/]");
        while (true)
        {
            string? path = PickFileOrBack("Choose a leaf server authentication PFX", "*.pfx", "*.p12");
            if (path is null) throw new OperationCanceledException();
            try
            {
                CertificateEngine.CertificateFileProbe probe = CertificateEngine.ProbeCertificateFile(path);
                if (!probe.IsPfx)
                    throw new CaToolException("Choose a PFX or P12 file containing the server certificate and private key.");
                // Schannel needs a temporary key container; ephemeral Windows keys cannot serve TLS.
                using X509Certificate2 pfxCertificate = CertificateEngine.LoadProbedCertificate(probe, () =>
                    Password(confirm: false, label: "Server PFX passphrase (blank if none)", allowEmpty: true),
                    X509KeyStorageFlags.DefaultKeySet);
                HttpsTestServer.ValidateCertificate(pfxCertificate);
                using X509Certificate2? storeCertificate = ChooseHttpsStoreCertificate(pfxCertificate, out string certificateSource);
                if (storeCertificate is null)
                    certificateSource += $": {Path.GetFullPath(path)}";
                X509Certificate2 certificate = storeCertificate ?? pfxCertificate;
                HttpsTestServer.ValidateCertificate(certificate);
                bool mlDsa = CertificateUsage.MlDsaName(certificate.PublicKey.Oid.Value ?? "") is not null;
                if (mlDsa)
                    _console.MarkupLine("[yellow]ML-DSA requires TLS 1.3 and an ML-DSA-capable TLS provider and client. MLDsa.IsSupported alone does not establish TLS support.[/]");
                int port = int.Parse(Ask("HTTPS port (0 selects an available port)", "8443", value =>
                    int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out int number) && number is >= 0 and <= 65535
                        ? ValidationResult.Success()
                        : ValidationResult.Error("Enter a port from 0 to 65535.")), CultureInfo.InvariantCulture);

                HttpsTestServer server = await HttpsTestServer.StartAsync(certificate, port);
                try
                {
                    await using (server)
                    {
                        var details = Details();
                        Row(details, "URL", server.Address.AbsoluteUri);
                        Row(details, "Localhost URL", $"https://localhost:{server.Address.Port}/");
                        Row(details, "Certificate", certificate.Subject);
                        Row(details, "Certificate source", certificateSource);
                        CertificateTrustResult trust = _evaluateTrust(certificate);
                        details.AddRow(new Text("Root-store trust", new Style(Color.White)),
                            new Markup(CertificateGraphRenderer.DescribeDetailedTrust(
                                certificate, trust.IsTrusted, trust.Reason, _console.Profile.Capabilities.Unicode)));
                        X509KeyUsageExtension? ku = certificate.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
                        Row(details, "Key usage", ku is null ? "Not present (no key-usage restriction)" :
                            CertificateUsage.DescribeKeyUsage(ku.KeyUsages));
                        X509EnhancedKeyUsageExtension? eku = certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();
                        Row(details, "EKU", eku is null ? "Not present" :
                            string.Join(Environment.NewLine, eku.EnhancedKeyUsages.Cast<Oid>().Select(CertificateFormatter.Describe)));
                        Row(details, "Trust check", "OS chain to a trusted root; revocation not checked.");
                        Row(details, "SHA-256", certificate.GetCertHashString(HashAlgorithmName.SHA256));
                        Row(details, "SHA-1 thumbprint", certificate.Thumbprint);
                        foreach ((string label, string value) in HttpsTestServer.DescribePrivateKey(certificate))
                            Row(details, label, value);
                        Row(details, "OpenSSL test",
                            $"openssl s_client -connect 127.0.0.1:{server.Address.Port} -servername localhost -showcerts{(mlDsa ? " -tls1_3" : "")}");
                        Row(details, "curl test", $"curl.exe --ssl-no-revoke https://localhost:{server.Address.Port}/");
                        if (mlDsa)
                            Row(details, "ML-DSA client", "Requires an ML-DSA-capable OpenSSL build (3.5+).");
                        Tree outline = CertificateGraphRenderer.CreateChainOutline(certificate,
                            item => item.RawData.AsSpan().SequenceEqual(certificate.RawData) ? trust : _evaluateTrust(item),
                            _console.Profile.Capabilities.Unicode);
                        _console.Write(new Panel(new Rows(details, Text.Empty, outline))
                            .Header("[bold green]HTTPS test server running[/]").Border(BoxBorder.Rounded));
                        _console.MarkupLine("[white]Loopback only. Clients must trust the certificate chain and the URL must match a DNS/IP SAN.[/]");
                        _console.MarkupLine("[grey]TLS algorithm support depends on the platform. No trust-store changes are made.[/]");
                        await WaitForHttpsServerStopAsync(server);
                    }
                }
                finally
                {
                    ShowHttpsConnections(server);
                }
                return;
            }
            catch (OperationCanceledException ex) when (ex is not AbortOperationException)
            {
                // Esc or /back stops a running server and returns to certificate selection.
            }
        }
    }

    private X509Certificate2? ChooseHttpsStoreCertificate(X509Certificate2 expected, out string source)
    {
        source = "PFX file (DefaultKeySet)";
        if (!OperatingSystem.IsWindows()) return null;
        string choice = ChooseOrBack("HTTPS certificate source",
            ["Selected PFX", "Matching Windows store certificate", Back]) ?? throw new OperationCanceledException();
        if (choice == "Selected PFX") return null;

        _console.WriteLine($"Exact certificate thumbprint (SHA-1): {expected.Thumbprint}");
        string location = ChooseOrBack("Windows store location", ["CurrentUser", "LocalMachine", Back])
            ?? throw new OperationCanceledException();
        string storeName = ChooseOrBack("Windows certificate store", ["My", "WebHosting", "Enter a store name...", Back],
            value => value == "My" ? "My (Personal)" : value) ?? throw new OperationCanceledException();
        if (storeName == "Enter a store name...")
            storeName = Ask("Store name");
        source = $@"Cert:\{location}\{storeName}";
        return WindowsCertificateStore.LoadMatchingCertificate(expected, Enum.Parse<StoreLocation>(location), storeName);
    }

    internal async Task WaitForHttpsServerStopAsync(HttpsTestServer server)
    {
        _console.MarkupLine("[cyan]Press Enter to stop the HTTPS server (Esc also stops). Connections appear below as they occur.[/]");
        HttpsTestServer.ConnectionEvent? latestFailure = null;
        bool schannelHintShown = false;
        while (true)
        {
            latestFailure = ShowHttpsConnections(server) ?? latestFailure;
            if (latestFailure is not null && OperatingSystem.IsWindows() && !schannelHintShown)
            {
                _console.MarkupLine("[cyan]Press S to display Windows System / Schannel events for the latest TLS failure (server stays running).[/]");
                schannelHintShown = true;
            }
            if (_console.Input.IsKeyAvailable())
            {
                ConsoleKeyInfo? key = await _console.Input.ReadKeyAsync(intercept: true, CancellationToken.None);
                if (key?.Key == ConsoleKey.Enter) return;
                if (key?.Key == ConsoleKey.Escape) throw new OperationCanceledException();
                if (key?.Key == ConsoleKey.S && OperatingSystem.IsWindows())
                {
                    if (latestFailure is null)
                        _console.MarkupLine("[grey]No TLS failure has been captured yet.[/]");
                    else
                        ShowSchannelEvents(latestFailure.Timestamp);
                }
            }
            await Task.Delay(50);
        }
    }

    private HttpsTestServer.ConnectionEvent? ShowHttpsConnections(HttpsTestServer server)
    {
        HttpsTestServer.ConnectionEvent? latestFailure = null;
        while (server.ReadConnectionEvent() is HttpsTestServer.ConnectionEvent entry)
        {
            if (!entry.Succeeded) latestFailure = entry;
            string message = string.Join(' ', entry.Message.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
            string time = entry.Timestamp.ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture);
            _console.Write(new Text($"[{time}] HTTPS connection {(entry.Succeeded ? "success" : "failed")}: {message}",
                new Style(entry.Succeeded ? Color.Green : Color.Red)) { Overflow = Overflow.Ellipsis });
            _console.WriteLine();
        }
        return latestFailure;
    }

    internal void ShowSchannelEvents(DateTimeOffset failureTime)
    {
        string FormatTime(DateTimeOffset time) => time.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss.fffffff zzz", CultureInfo.InvariantCulture);
        _console.WriteLine($"Windows System / Source=Schannel; TLS failure: {FormatTime(failureTime)}");
        _console.WriteLine($"Window: {FormatTime(failureTime - SchannelEventLog.CorrelationWindow)} to {FormatTime(failureTime + SchannelEventLog.CorrelationWindow)} (+/-2 seconds). Server PID: {Environment.ProcessId}.");
        _console.MarkupLine("[grey]Time correlation only; events can belong to other connections/processes. Schannel logging may be disabled or delayed; S retries the same failure time.[/]");
        try
        {
            SchannelEventResult result = _readSchannelEvents(failureTime);
            if (result.Events.Count == 0)
                _console.MarkupLine("[yellow]No Schannel System events found in this time window.[/]");
            foreach (SchannelSystemEvent entry in result.Events.OrderBy(entry => entry.Timestamp))
            {
                string delta = (entry.Timestamp - failureTime).TotalMilliseconds.ToString("+0.000;-0.000;0.000", CultureInfo.InvariantCulture);
                _console.Write(new Text(
                    $"{FormatTime(entry.Timestamp)} ({delta} ms) | Event ID {entry.Id} | Record {entry.RecordId} | PID {entry.ProcessId} | {entry.Level}\n{entry.Message}",
                    new Style(Color.Yellow)));
                _console.WriteLine();
            }
            if (result.Truncated)
                _console.MarkupLine("[yellow]Only the latest 50 matching events are shown.[/]");
        }
        catch (Exception ex) when (ex is EventLogException or UnauthorizedAccessException or
            System.Security.SecurityException or Win32Exception or PlatformNotSupportedException or CaToolException)
        {
            _console.Write(new Text($"Could not read Windows System / Schannel events: {ex.Message}", new Style(Color.Red)));
            _console.WriteLine();
        }
    }

    internal void CleanupCertificates()
    {
        string folder = Ask("Certificate cleanup folder", Directory.Exists(Program.OutputDirectory) ? Program.OutputDirectory : ".",
            value => Directory.Exists(value) ? ValidationResult.Success() : ValidationResult.Error("Directory not found."));
        _console.MarkupLine("[grey]Top-level files only. Subfolders, links, and unrelated Windows certificates/keys are not deleted.[/]");
        List<string> passwords = [];
        CertificateCleanup plan = CertificateCleanup.Scan(folder, passwords);
        while (plan.LockedPfxCount > 0)
        {
            if (passwords.Count > 0 && !Confirm("Some PFX files could not be inspected. Try another passphrase?", defaultValue: false))
                break;
            string password = Password(confirm: false, label: "PFX passphrase (blank skips inspection of locked PFX files)", allowEmpty: true);
            if (password.Length == 0) break;
            passwords.Add(password);
            plan = CertificateCleanup.Scan(folder, passwords);
        }

        Dictionary<string, string> labels = [];
        Dictionary<string, CleanupFile> files = [];
        Dictionary<string, WindowsStoreEntry> entries = [];
        Dictionary<string, WindowsKeyReference> keys = [];
        foreach (CleanupFile file in plan.Files)
        {
            string id = "F" + files.Count.ToString(CultureInfo.InvariantCulture);
            files.Add(id, file);
            labels.Add(id, $"FILE: {file.Path} — {file.Description}");
        }
        foreach (WindowsStoreEntry entry in plan.StoreEntries)
        {
            string id = "S" + entries.Count.ToString(CultureInfo.InvariantCulture);
            entries.Add(id, entry);
            labels.Add(id, $"STORE: {entry.Id}");
        }
        foreach (WindowsKeyReference key in plan.Keys)
        {
            string id = "K" + keys.Count.ToString(CultureInfo.InvariantCulture);
            keys.Add(id, key);
            bool shared = plan.Inventory.Entries.Any(entry => entry.Key?.Id == key.Id &&
                !plan.Certificates.Any(certificate => certificate.Fingerprint == entry.Fingerprint));
            labels.Add(id, $"KEY{(shared ? " (shared; retained)" : "")}: {key.Description}");
        }

        var groups = new List<(string Title, string[] Choices)>();
        var preview = new Tree("[bold cyan]Cleanup preview: " + Markup.Escape(plan.Folder) + "[/]");
        foreach (CleanupCertificate certificate in plan.Certificates)
        {
            string title = $"{certificate.Subject} | {certificate.PublicKey} | SHA-256: {certificate.Fingerprint}";
            string[] choices = [
                .. files.Where(pair => pair.Value.Certificates.Contains(certificate.Fingerprint)).Select(pair => pair.Key),
                .. entries.Where(pair => pair.Value.Fingerprint == certificate.Fingerprint).Select(pair => pair.Key),
                .. keys.Where(pair => plan.StoreEntries.Any(entry =>
                    entry.Fingerprint == certificate.Fingerprint && entry.Key?.Id == pair.Value.Id)).Select(pair => pair.Key),
            ];
            groups.Add((title, choices));
            TreeNode node = preview.AddNode(new Text(title));
            foreach (string id in choices) node.AddNode(new Text(labels[id]));
        }
        string[] unpaired = [.. files.Where(pair => pair.Value.Certificates.Count == 0).Select(pair => pair.Key)];
        if (unpaired.Length > 0)
        {
            groups.Add(("Unmatched files (file deletion only)", unpaired));
            TreeNode node = preview.AddNode(new Text("Unmatched files (file deletion only)"));
            foreach (string id in unpaired) node.AddNode(new Text(labels[id]));
        }
        _console.Write(preview);
        foreach (string warning in plan.Warnings)
        {
            _console.Write(new Text(warning, new Style(Color.Yellow)));
            _console.WriteLine();
        }
        if (labels.Count == 0)
        {
            _console.MarkupLine("[grey]No cleanup targets found. No changes made.[/]");
            return;
        }

        string? mode = ChooseOrBack("Cleanup mode", ["Review each certificate/file", "Delete all listed matches", Back]);
        if (mode is null) return;
        HashSet<string> selected = [];
        if (mode == "Delete all listed matches")
            selected.UnionWith(labels.Keys);
        else
        {
            HashSet<string> reviewed = [];
            foreach ((string title, string[] choices) in groups)
            {
                string[] remaining = [.. choices.Where(id => !reviewed.Contains(id))];
                if (remaining.Length == 0) continue;
                string[]? chosen = CheckboxesOrBack(title, remaining, remaining,
                    id => labels.TryGetValue(id, out string? label) ? label : id);
                if (chosen is null) return;
                selected.UnionWith(chosen);
                reviewed.UnionWith(remaining);
            }
        }
        if (selected.Count == 0 || !Confirm($"Delete {selected.Count} selected file/store/key target(s)?", defaultValue: false))
        {
            _console.MarkupLine("[grey]No changes made.[/]");
            return;
        }
        CleanupResult result = plan.Delete(new CleanupSelection(
            selected.Where(files.ContainsKey).Select(id => files[id].Path).ToHashSet(StringComparer.OrdinalIgnoreCase),
            selected.Where(entries.ContainsKey).Select(id => entries[id].Id).ToHashSet(StringComparer.OrdinalIgnoreCase),
            selected.Where(keys.ContainsKey).Select(id => keys[id].Id).ToHashSet(StringComparer.Ordinal)));
        foreach (string message in result.Deleted)
        {
            _console.Write(new Text("Deleted: " + message, new Style(Color.Green)));
            _console.WriteLine();
        }
        foreach (string message in result.Retained)
        {
            _console.Write(new Text("Retained: " + message, new Style(Color.Yellow)));
            _console.WriteLine();
        }
        foreach (string message in result.Errors)
        {
            _console.Write(new Text("Cleanup error: " + message, new Style(Color.Red)));
            _console.WriteLine();
        }
        _console.MarkupLine($"[{(result.Errors.Count == 0 ? "green" : "red")}]Cleanup finished: {result.Deleted.Count} deleted, {result.Retained.Count} retained, {result.Errors.Count} error(s).[/]");
    }

    private void VisualizeRelationships()
    {
        string defaultDir = Directory.Exists(Program.OutputDirectory) ? Program.OutputDirectory : ".";
        string folder = Ask("Certificate folder", defaultDir,
            s => Directory.Exists(s)
                ? ValidationResult.Success()
                : ValidationResult.Error("Directory not found."));
        bool recursive = Confirm("Include subdirectories?", defaultValue: false);
        bool detailed = Confirm("Show detailed multi-line certificate info?", defaultValue: true);

        List<string> passwords = [];
        CertificateGraph graph = CertificateGraph.LoadFolder(folder, recursive);
        try
        {
            while (graph.SkippedFiles.Count(s => s.IsEncryptedPfx && !s.IsPairedEncryptedPfx) is int lockedCount && lockedCount > 0)
            {
                if (passwords.Count > 0)
                {
                    _console.MarkupLine(
                        $"[yellow]{lockedCount} encrypted PFX file{(lockedCount == 1 ? "" : "s")} could not be opened with the entered passphrase{(passwords.Count == 1 ? "" : "s")}.[/]");
                    if (!Confirm("Enter another PFX passphrase?", defaultValue: false))
                        break;
                }

                string password = Password(
                    confirm: false,
                    label: passwords.Count == 0
                        ? "PFX passphrase (leave blank to skip encrypted PFX files)"
                        : "Additional PFX passphrase (leave blank to continue)",
                    allowEmpty: true);

                if (password.Length == 0)
                    break;

                passwords.Add(password);
                graph.Dispose();
                graph = CertificateGraph.LoadFolder(folder, recursive, passwords);
            }

            CertificateGraphRenderer.Render(_console, graph, detailed);
            if (OperatingSystem.IsWindows() && graph.AllNodes.Count > 0)
                OfferGraphCertificateViewer(graph);
        }
        finally
        {
            graph.Dispose();
        }
    }

    private void OfferCertificateViewer(X509Certificate2 cert, string? title)
    {
        try
        {
            if (!Confirm("Open in Windows Certificate Viewer?", defaultValue: false))
                return;
        }
        catch (OperationCanceledException)
        {
            return;
        }
        LaunchCertificateViewer(cert, title);
    }

    private void OfferGraphCertificateViewer(CertificateGraph graph)
    {
        List<CertificateNode> ordered = CollectDisplayOrder(graph);
        if (ordered.Count == 0) return;

        if (ordered.Count == 1)
        {
            CertificateNode single = ordered[0];
            OfferCertificateViewer(single.Certificate, single.Files.FirstOrDefault() ?? single.Certificate.Subject);
            return;
        }

        try
        {
            if (!Confirm("Open a certificate in Windows Certificate Viewer?", defaultValue: false))
                return;
        }
        catch (OperationCanceledException)
        {
            return;
        }

        const string done = "Done";
        string[] choices = [.. Enumerable.Range(0, ordered.Count).Select(i => i.ToString(CultureInfo.InvariantCulture)), done];
        while (true)
        {
            string? picked = ChooseOrBack("Choose a certificate to open", choices, value =>
            {
                if (value == done) return done;
                CertificateNode node = ordered[int.Parse(value, CultureInfo.InvariantCulture)];
                string role = node.InferredRole switch
                {
                    CertRole.Root => "ROOT CA",
                    CertRole.Subordinate => "INTERMEDIATE CA",
                    _ when node.IsSelfIssued => "SELF-SIGNED",
                    _ => "LEAF",
                };
                string files = node.Files.Count > 0 ? $" ({string.Join(", ", node.Files)})" : "";
                return $"{role}: {node.Certificate.Subject}{files}";
            });
            if (picked is null || picked == done) return;
            CertificateNode selected = ordered[int.Parse(picked, CultureInfo.InvariantCulture)];
            LaunchCertificateViewer(selected.Certificate, selected.Files.FirstOrDefault() ?? selected.Certificate.Subject);
        }
    }

    private void LaunchCertificateViewer(X509Certificate2 cert, string? title)
    {
        try
        {
            _openCertUi(cert, title);
        }
        catch (Exception ex) when (ex is CaToolException or PlatformNotSupportedException)
        {
            _console.Write(new Panel(new Text(ex.Message, new Style(Color.Red)))
                .Header("[red]Could not open certificate viewer[/]").Border(BoxBorder.Rounded));
        }
    }

    private static List<CertificateNode> CollectDisplayOrder(CertificateGraph graph)
    {
        List<CertificateNode> ordered = [];
        foreach (CertificateNode root in graph.TopLevelNodes)
            AddDisplaySubtree(root, ordered);
        foreach (OrphanGroup group in graph.OrphanGroups)
            foreach (CertificateNode orphan in group.Nodes)
                AddDisplaySubtree(orphan, ordered);
        return ordered;
    }

    private static void AddDisplaySubtree(CertificateNode node, List<CertificateNode> ordered)
    {
        ordered.Add(node);
        foreach (CertificateNode child in node.Children)
            AddDisplaySubtree(child, ordered);
    }

    internal void ShowCertificate(X509Certificate2 cert, string path)
    {
        DateTime now = DateTime.UtcNow;
        bool unicode = _console.Profile.Capabilities.Unicode;
        CertificateTrustResult trust = _evaluateTrust(cert);
        string state = cert.NotBefore.ToUniversalTime() > now ? "Not yet valid" :
            cert.NotAfter.ToUniversalTime() <= now ? "Expired" : "Within validity period";
        string stateColor = state == "Within validity period" ? "green" : state == "Expired" ? "red" : "yellow";
        Table identity = Details();
        identity.Columns[0].NoWrap();
        string fullPath = Path.GetFullPath(path);
        if (WindowsCertificateStore.TryCreateCertificateFileUri(fullPath) is string fileUri)
            identity.AddRow(new Text("File", new Style(Color.White)),
                new Markup($"[grey70][link={fileUri}]{Markup.Escape(fullPath)}[/][/]"));
        else
            Row(identity, "File", fullPath);
        Row(identity, "Subject", cert.Subject);
        Row(identity, "Issuer", cert.Issuer);
        Row(identity, "Self-issued", string.Equals(cert.Subject, cert.Issuer, StringComparison.Ordinal) ? "Yes" : "No");
        Row(identity, "Serial", cert.SerialNumber);
        Row(identity, "Version", "v" + cert.Version);
        Row(identity, "Valid from (UTC)", cert.NotBefore.ToUniversalTime().ToString("u", CultureInfo.InvariantCulture));
        Row(identity, "Valid until (UTC)", cert.NotAfter.ToUniversalTime().ToString("u", CultureInfo.InvariantCulture));
        identity.AddRow(new Text("Trust", new Style(Color.White)),
            new Markup(CertificateGraphRenderer.DescribeDetailedTrust(cert, trust.IsTrusted, trust.Reason, unicode)));
        identity.AddEmptyRow();
        identity.AddRow(new Markup("[cyan]Keys & fingerprints[/]"), Text.Empty);
        Row(identity, "Public key", $"{Program.DescribePublicKey(cert)} ({cert.PublicKey.EncodedKeyValue.RawData.Length} bytes)");
        string sigDescription = CertificateFormatter.GetSignatureByteLength(cert) is int sigBytes
            ? $"{Program.Describe(cert.SignatureAlgorithm)} — {sigBytes} bytes"
            : Program.Describe(cert.SignatureAlgorithm);
        Row(identity, "Signature", sigDescription);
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
        string headerMarkup =
            $"{CertificateGraphRenderer.FormatTrustMark(trust.IsTrusted, unicode)} [bold white]{Markup.Escape(cert.Subject)}[/]\n" +
            $"[{stateColor}]{state}[/]";
        var content = new Rows(
            new Markup(headerMarkup),
            Text.Empty,
            identity,
            Text.Empty,
            new Text("Trust is checked against the OS trust store; revocation is not checked.", new Style(Color.Grey)));
        _console.Write(new Panel(content).Header("[cyan]Certificate inspector[/]").Border(BoxBorder.Rounded));
    }

    internal void Review(CertificateOptions options)
    {
        Table table = Details();
        Row(table, "Role", options.Role.ToString());
        Row(table, "Subject", options.Subject);
        Row(table, "Key", options.KeyType switch
        {
            KeyType.Rsa => $"RSA {options.KeySize}-bit",
            KeyType.Ecc => $"ECDSA {options.Curve}",
            _ => $"ML-DSA-{options.MlDsaLevel ?? Program.DefaultMlDsaLevel(options.Role)} (post-quantum)",
        });
        int days = options.Days ?? (int)Program.DefaultLifetime(options.Role).TotalDays;
        Row(table, "Lifetime", $"{days} days (backdated one hour)");
        Row(table, "Issuer", options.IssuerPath ?? "Self-signed");
        if (options.Role == CertRole.Leaf &&
            (!CertificateUsage.IsCodeSigningOnly(options.Eku) || !string.IsNullOrEmpty(options.DnsNames) || !string.IsNullOrEmpty(options.IpAddresses)))
        {
            Row(table, "DNS SANs", string.IsNullOrEmpty(options.DnsNames) ? "Hostname-like CN, if present" : options.DnsNames);
            Row(table, "IP SANs", string.IsNullOrEmpty(options.IpAddresses) ? "None" : options.IpAddresses);
        }
        Row(table, "Key usage", CertificateUsage.DescribeKeyUsage(CertificateUsage.EffectiveKeyUsage(options)));
        Row(table, "EKU", options.Eku is "" ? "None (no EKU extension)" :
            options.Eku ?? (options.Role == CertRole.Leaf ? "serverAuth,clientAuth" : "None"));
        if (options.Role != CertRole.Leaf) Row(table, "Path length", options.PathLength?.ToString(CultureInfo.InvariantCulture) ?? "Unconstrained");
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
        try
        {
            if (!Confirm("Add this certificate to a Windows certificate store?", defaultValue: false)) return;
        }
        catch (OperationCanceledException ex) when (ex is not AbortOperationException)
        {
            return;
        }

        const string skip = "Skip installation";
        StoreLocation location;
        string storeName = "";
        bool includePrivateKey = false;

        while (true)
        {
            string? scope = ChooseOrBack("Windows store scope", ["CurrentUser", "LocalMachine", skip], value => value switch
            {
                "CurrentUser" => "Current User (your account; recommended)",
                "LocalMachine" => "Local Machine (all users; administrator rights may be needed)",
                _ => value,
            });
            if (scope is null || scope == skip) return;
            location = Enum.Parse<StoreLocation>(scope);

            string recommended = role switch { CertRole.Root => "Root", CertRole.Subordinate => "CA", _ => "My" };
            bool backToScope = false;
            while (true)
            {
                string? chosenStore = ChooseOrBack("Windows certificate store",
                    WindowsStores.OrderBy(store => store.Name == recommended ? 0 : 1).Select(store => store.Name).Append(skip),
                    value => value == skip ? value :
                        $"{WindowsStores.First(store => store.Name == value).Label} ({value}){(value == recommended ? " (recommended)" : "")}");
                if (chosenStore == skip) return;
                if (chosenStore is null)
                {
                    backToScope = true;
                    break;
                }
                storeName = chosenStore;

                if (storeName is "My" or "WebHosting")
                {
                    const string pfx = "Certificate and private key (PFX)";
                    string? material = ChooseOrBack("What to install", [pfx, "Public certificate only (CER)", skip]);
                    if (material == skip) return;
                    if (material is null) continue;
                    includePrivateKey = material == pfx;
                }
                else
                {
                    includePrivateKey = false;
                    _console.MarkupLine("[grey]Only the public certificate will be installed; the private key stays in the PFX file.[/]");
                }
                break;
            }
            if (!backToScope) break;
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
        string storeName, bool includePrivateKey) =>
        WindowsCertificateStore.ImportToStore(files, password, location, storeName, includePrivateKey);

    internal static void ValidateDestinations(IReadOnlyList<CertificateOptions> options)
    {
        StringComparer comparison = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var destinations = new HashSet<string>(comparison);
        foreach (CertificateOptions option in options)
        {
            CertificateFiles files = Program.ResolveOutputFiles(option.OutputPath);
            if (!destinations.Add(files.PfxPath) || !destinations.Add(files.CerPath))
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
        string[] existing = [.. options.SelectMany(o => new[] { o.OutputPath, Path.ChangeExtension(o.OutputPath, ".cer") })
            .Where(File.Exists).Select(Path.GetFullPath)];
        if (existing.Length == 0) return;
        _console.Write(new Panel(new Text(string.Join(Environment.NewLine, existing)))
            .Header("[yellow]These files already exist[/]").Border(BoxBorder.Rounded));
        if (!Confirm("Replace all listed files?", defaultValue: false)) throw new AbortOperationException();
    }

    internal string PickFile(string title, params string[] patterns) =>
        PickFileOrBack(title, patterns) ?? throw new OperationCanceledException();

    internal string PickSigningFile(string? initialFolder = null)
    {
        string folder = Path.GetFullPath(initialFolder ?? Environment.CurrentDirectory);
        while (true)
        {
            string[] files = SigningFileChoices(folder);
            string[] directories = [.. Directory.EnumerateDirectories(folder)
                .OrderBy(path => path, StringComparer.OrdinalIgnoreCase)];
            string? parent = Directory.GetParent(folder)?.FullName;
            string[] choices = [.. files, .. directories, .. (parent is null ? Array.Empty<string>() : ["Up one folder"]),
                "Enter a path...", Back];
            var labels = files.ToDictionary(path => path, path => FileChoiceLabel(path), StringComparer.Ordinal);
            foreach (string directory in directories)
                labels.Add(directory, $"[Folder] {Path.GetFileName(directory)}");
            _console.MarkupLine($"[grey]Folder: {Markup.Escape(folder)}[/]");
            if (files.Length == 0)
                _console.MarkupLine("[grey]No supported signing files in this folder. Choose a folder or enter a file/folder path.[/]");
            string? chosen = ChooseOrBack("Choose a file to sign", choices,
                value => labels.TryGetValue(value, out string? label) ? label : value);
            if (chosen is null) throw new OperationCanceledException();
            if (chosen == "Up one folder" && parent is not null)
            {
                folder = parent;
                continue;
            }
            if (directories.Contains(chosen, StringComparer.Ordinal))
            {
                folder = chosen;
                continue;
            }
            if (chosen != "Enter a path...") return chosen;
            try
            {
                string path = Ask("File or folder path", validate: value =>
                    File.Exists(value) || Directory.Exists(value)
                        ? ValidationResult.Success()
                        : ValidationResult.Error("File or folder not found."));
                if (Directory.Exists(path))
                    folder = Path.GetFullPath(path);
                else
                    return Path.GetFullPath(path);
            }
            catch (OperationCanceledException ex) when (ex is not AbortOperationException)
            {
                // Esc or /back at manual entry returns to the current folder's list.
            }
        }
    }

    internal static string[] SigningFileChoices(string folder)
    {
        string[] extensions = [".ps1", ".psm1", ".psd1", ".exe", ".dll", ".msi", ".msix", ".cat"];
        return [.. Directory.EnumerateFiles(folder)
            .Where(path => extensions.Contains(Path.GetExtension(path), StringComparer.OrdinalIgnoreCase))
            .OrderBy(path => path, StringComparer.OrdinalIgnoreCase)];
    }

    private string? PickFileOrBack(string title, params string[] patterns)
    {
        string[] files = CertificateFileChoices(patterns);
        var labels = files.ToDictionary(path => path, path => FileChoiceLabel(path, markup: true), StringComparer.Ordinal);
        string[] choices = [.. files, "Enter a path...", Back];
        while (true)
        {
            string? chosen = ChooseOrBack(title, choices,
                value => labels.TryGetValue(value, out string? label) ? label : Markup.Escape(value), labelsAreMarkup: true);
            if (chosen is null) return null;
            if (chosen != "Enter a path...") return chosen;
            try
            {
                return Ask("File path", validate: s => File.Exists(s) ? ValidationResult.Success() : ValidationResult.Error("File not found."));
            }
            catch (OperationCanceledException ex) when (ex is not AbortOperationException)
            {
                // Esc or /back at manual file path returns to the file picker menu.
            }
        }
    }

    internal static string[] CertificateFileChoices(params string[] patterns)
    {
        string[] directories = Directory.Exists(Program.OutputDirectory) ? [".", Program.OutputDirectory] : ["."];
        return [.. directories.SelectMany(directory => patterns.SelectMany(p => Directory.EnumerateFiles(directory, p)))
            .Distinct().OrderBy(p => p, StringComparer.OrdinalIgnoreCase)];
    }

    internal static string FileChoiceLabel(string path, bool markup = false)
    {
        string label = $"{path} (file created {File.GetCreationTimeUtc(path):u})";
        if (markup) label = Markup.Escape(label);
        string extension = Path.GetExtension(path).ToLowerInvariant();
        if (extension is not (".pfx" or ".p12" or ".cer" or ".crt" or ".pem" or ".der"))
            return label;

        string eku;
        try
        {
            using X509Certificate2 certificate = CertificateEngine.LoadProbedCertificate(
                CertificateEngine.ProbeCertificateFile(path), static () => "");
            eku = FileChoiceEku(certificate, markup);
        }
        catch (Exception ex) when (ex is CaToolException or CryptographicException or
            IOException or UnauthorizedAccessException or ArgumentException)
        {
            string sibling = Path.ChangeExtension(path, ".cer");
            if (extension is ".pfx" or ".p12" && File.Exists(sibling))
            {
                try
                {
                    using X509Certificate2 certificate = CertificateEngine.LoadProbedCertificate(
                        CertificateEngine.ProbeCertificateFile(sibling), static () => "");
                    eku = $"{FileChoiceEku(certificate, markup)}; from sibling .cer";
                }
                catch (Exception siblingError) when (siblingError is CaToolException or CryptographicException or
                    IOException or UnauthorizedAccessException or ArgumentException)
                {
                    eku = $"unavailable ({ex.Message}; sibling .cer: {siblingError.Message})";
                    if (markup) eku = Markup.Escape(eku);
                }
            }
            else
            {
                eku = $"unavailable ({ex.Message})";
                if (markup) eku = Markup.Escape(eku);
            }
        }
        return $"{label} (EKU: {eku})";
    }

    private static string FileChoiceEku(X509Certificate2 certificate, bool markup)
    {
        string[] names = [.. certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>()
            .SelectMany(extension => extension.EnhancedKeyUsages.Cast<Oid>())
            .Select(oid =>
            {
                string name = CertificateUsage.EkuChoices.FirstOrDefault(choice => choice.Oid == oid.Value)?.Name
                    ?? oid.Value ?? oid.FriendlyName ?? "unknown";
                return !markup ? name : oid.Value == CertificateUsage.CodeSigningOid
                    ? $"[green]{Markup.Escape(name)}[/]" : Markup.Escape(name);
            })];
        return names.Length == 0 ? "not present" : string.Join(", ", names);
    }

    private string? ChooseOrBack(string title, IEnumerable<string> choices, Func<string, string>? label = null,
        bool labelsAreMarkup = false)
    {
        string choice = _console.Prompt(new SelectionPrompt<string>().Title("[bold cyan]" + Markup.Escape(title) + "[/]")
            .PageSize(10).UseConverter(value => labelsAreMarkup
                ? label?.Invoke(value) ?? Markup.Escape(value)
                : Markup.Escape(label?.Invoke(value) ?? value)).AddChoices(choices)
            .AddCancelResult(EscapeSentinel)
            .HighlightStyle(new Style(Color.Cyan1)));
        return choice is EscapeSentinel or Back ? null : choice;
    }

    private bool Confirm(string title, bool defaultValue)
    {
        try
        {
            return new EscapeConsole(_console).Prompt(new ConfirmationPrompt(Markup.Escape(title)) { DefaultValue = defaultValue });
        }
        catch (EscapePressedException)
        {
            _console.WriteLine();
            throw new OperationCanceledException();
        }
    }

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
        string answer;
        try
        {
            answer = new EscapeConsole(_console).Prompt(prompt);
        }
        catch (EscapePressedException)
        {
            _console.WriteLine();
            throw new OperationCanceledException();
        }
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
            s => int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out int days) &&
                 days > 0 && days <= maximum && days <= CertificateEngine.MaxLifetimeDays
                ? ValidationResult.Success()
                : ValidationResult.Error($"Enter 1 to {Math.Min(maximum, CertificateEngine.MaxLifetimeDays)} days; the certificate must not outlive its issuer.")),
            CultureInfo.InvariantCulture);

    private void Step(string title) =>
        _console.Write(new Rule("[bold cyan]" + Markup.Escape(title) + "[/]").LeftJustified());

    private static Table Details() => new Table().Border(TableBorder.None).HideHeaders().AddColumn("Field").AddColumn("Value");
    private static void Row(Table table, string field, string value) =>
        table.AddRow(new Text(field, new Style(Color.White)), new Text(value, new Style(Color.Grey70)));
    private static string? NullIfEmpty(string value) => value.Length == 0 ? null : value;

    private static ValidationResult ValidateSubject(string value, X500DistinguishedName? issuer = null) =>
        Validate(() =>
        {
            X500DistinguishedName subject = Utils.ParseDistinguishedName(value);
            if (string.IsNullOrWhiteSpace(Utils.ExtractCn(subject)))
                throw new CaToolException("Enter a common name after CN=.");
            if (issuer is not null)
                Utils.ValidateIntermediateCn(subject, issuer);
        });

    private static ValidationResult ValidateSingleDns(string value) => Validate(() =>
    {
        Utils.ValidateDnsNames(value);
        if (Utils.SplitList(value).Count() != 1)
            throw new CaToolException("Enter one DNS name for the chain's leaf certificate.");
    });

    private static ValidationResult ValidateIps(string value)
    {
        string[] addresses = [.. Utils.SplitList(value)];
        return addresses.Length > 0 && addresses.All(s => IPAddress.TryParse(s, out _))
            ? ValidationResult.Success()
            : ValidationResult.Error("Enter valid IPv4 or IPv6 addresses, separated by commas.");
    }

    internal static ValidationResult ValidateOutput(string value) => Validate(() => Program.ResolveOutputFiles(value));

    private static ValidationResult ValidateTimestampServer(string value) => Validate(() =>
        _ = AuthenticodeSigner.ResolveTimestampUrl(value, defaultToDigiCert: false));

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
