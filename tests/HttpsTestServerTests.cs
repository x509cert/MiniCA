using System.ComponentModel;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Spectre.Console.Testing;
using Xunit.Abstractions;

namespace MiniCa.Tests;

public sealed class HttpsTestServerTests(ITestOutputHelper output)
{
    [Theory]
    [InlineData("ECDSA")]
    [InlineData("RSA")]
    [InlineData("ML-DSA")]
    public async Task UsesTheSelectedPfxAndReleasesItsPort(string algorithm)
    {
        if (algorithm == "ML-DSA" && !MLDsa.IsSupported) return;
        string directory = Path.Combine(Path.GetTempPath(), "minica-https-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            using X509Certificate2 original = CreateCertificate(algorithm: algorithm);
            string path = Path.Combine(directory, "localhost.leaf.pfx");
            Program.ExportCertificate(original, path, "test-server-passphrase");
            using X509Certificate2 selected = CertificateEngine.LoadProbedCertificate(
                CertificateEngine.ProbeCertificateFile(path), () => "test-server-passphrase",
                X509KeyStorageFlags.DefaultKeySet);
            foreach ((string label, string value) in HttpsTestServer.DescribePrivateKey(selected))
                output.WriteLine($"{algorithm} {label}: {value}");

            Uri address;
            bool sawSelectedCertificate = false;
            await using (HttpsTestServer server = await HttpsTestServer.StartAsync(selected, port: 0))
            {
                address = server.Address;
                Assert.Equal("https", address.Scheme);
                Assert.Equal(IPAddress.Loopback.ToString(), address.Host);
                using var handler = new HttpClientHandler
                {
                    UseProxy = false,
                    SslProtocols = algorithm == "ML-DSA" ? SslProtocols.Tls13 : SslProtocols.None,
                    ServerCertificateCustomValidationCallback = (_, certificate, _, errors) =>
                    {
                        sawSelectedCertificate = certificate is not null &&
                            certificate.RawData.AsSpan().SequenceEqual(selected.RawData);
                        return sawSelectedCertificate &&
                            (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None;
                    },
                };
                using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
                DateTimeOffset requestStarted = DateTimeOffset.Now;
                try
                {
                    using HttpResponseMessage response = await client.GetAsync(address);
                    Assert.Equal(HttpStatusCode.OK, response.StatusCode);
                    Assert.Equal("text/html", response.Content.Headers.ContentType?.MediaType);
                    Assert.Contains("Your HTTPS connection is working.", await response.Content.ReadAsStringAsync());
                    Assert.True(sawSelectedCertificate);
                    HttpsTestServer.ConnectionEvent entry = Assert.Single(server.ConnectionEvents, entry => entry.Succeeded);
                    Assert.InRange(entry.Timestamp, requestStarted, DateTimeOffset.Now);
                    output.WriteLine($"{algorithm}: HTTPS round trip succeeded.");
                }
                catch (HttpRequestException ex) when (algorithm == "ML-DSA" && OperatingSystem.IsWindows() &&
                    ex.GetBaseException() is Win32Exception { NativeErrorCode: unchecked((int)0x80090302) })
                {
                    Assert.DoesNotContain(server.ConnectionEvents, entry => entry.Succeeded);
                    output.WriteLine($"ML-DSA reached Kestrel, but this machine's Schannel rejected TLS authentication: {ex.GetBaseException().Message}");
                }
            }

            using var listener = new TcpListener(IPAddress.Loopback, address.Port);
            listener.Start();
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Theory]
    [InlineData("ca", "leaf server certificate")]
    [InlineData("public-only", "private key")]
    [InlineData("expired", "not currently valid")]
    [InlineData("future", "not currently valid")]
    [InlineData("client-only", "Server Authentication")]
    [InlineData("no-eku", "Server Authentication")]
    [InlineData("wrong-ku", "digital signatures")]
    public async Task RejectsUnsuitableCertificatesBeforeListening(string kind, string message)
    {
        using X509Certificate2 certificate = CreateCertificate(kind);
        CaToolException error = await Assert.ThrowsAsync<CaToolException>(
            () => HttpsTestServer.StartAsync(certificate, port: 0));
        Assert.Contains(message, error.Message);
    }

    [Theory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    public void AllowsMlDsaCertificatesWithServerAuthentication(string algorithm)
    {
        if (!MLDsa.IsSupported) return;
        using X509Certificate2 certificate = CreateCertificate(algorithm: algorithm);

        HttpsTestServer.ValidateCertificate(certificate);
    }

    [Fact]
    public async Task MlDsaListenerRejectsTls12AndRecordsTheHandshakeFailure()
    {
        if (!MLDsa.IsSupported) return;
        using X509Certificate2 certificate = CreateCertificate(algorithm: "ML-DSA");
        HttpsTestServer server = await HttpsTestServer.StartAsync(certificate, port: 0);
        await using (server)
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, server.Address.Port, timeout.Token);
            using var stream = new SslStream(client.GetStream());
            Exception? error = await Record.ExceptionAsync(() => stream.AuthenticateAsClientAsync(
                new SslClientAuthenticationOptions
                {
                    TargetHost = "localhost",
                    EnabledSslProtocols = SslProtocols.Tls12,
                }, timeout.Token));
            Assert.True(error is AuthenticationException or IOException,
                error?.ToString() ?? "TLS 1.2 unexpectedly authenticated with an ML-DSA certificate.");
        }
        Assert.NotEmpty(server.ConnectionEvents);
        foreach (HttpsTestServer.ConnectionEvent entry in server.ConnectionEvents)
        {
            Assert.False(entry.Succeeded);
            output.WriteLine(entry.Message);
        }
    }

    [Theory]
    [InlineData(80)]
    [InlineData(200)]
    public async Task DisplaysConnectionErrorsBeforeTheServerStops(int width)
    {
        using X509Certificate2 certificate = CreateCertificate();
        await using HttpsTestServer server = await HttpsTestServer.StartAsync(certificate, port: 0);
        using var console = new TestConsole();
        console.Profile.Width = width;
        console.Profile.Capabilities.Interactive = true;
        Task waiting = new CertToolbox(console).WaitForHttpsServerStopAsync(server);
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            for (int attempt = 1; attempt <= 2; attempt++)
            {
                using (var client = new TcpClient())
                {
                    await client.ConnectAsync(IPAddress.Loopback, server.Address.Port, timeout.Token);
                    await client.GetStream().WriteAsync(new byte[] { 0xFF, 0xFF, 0xFF, 0, 1, 0xFF }, timeout.Token);
                }
                while (console.Output.Split("HTTPS connection failed", StringSplitOptions.None).Length - 1 < attempt)
                    await Task.Delay(20, timeout.Token);

                Assert.False(waiting.IsCompleted);
                Assert.Empty(server.ConnectionEvents);
            }
        }
        finally
        {
            console.Input.PushKey(ConsoleKey.Enter);
            await waiting.WaitAsync(TimeSpan.FromSeconds(5));
        }
        Assert.Equal(2, console.Output.Split("HTTPS connection failed", StringSplitOptions.None).Length - 1);
        string[] failures = console.Output.Split('\n')
            .Where(line => line.Contains("HTTPS connection failed:", StringComparison.Ordinal)).ToArray();
        Assert.Equal(2, failures.Length);
        Assert.All(failures, line =>
        {
            Assert.Matches(@"^\[\d{2}:\d{2}:\d{2}\.\d{3}\] HTTPS connection failed:", line);
            Assert.True(line.TrimEnd('\r').Length <= width);
        });
        Assert.DoesNotContain("╭", console.Output);
        Assert.DoesNotContain("│", console.Output);
        Assert.DoesNotContain("stop and show connection errors", console.Output);
    }

    [Theory]
    [InlineData(80)]
    [InlineData(200)]
    public async Task DisplaysSuccessfulTlsConnectionsWithoutAnHttpRequest(int width)
    {
        using X509Certificate2 original = CreateCertificate();
        using X509Certificate2 certificate = X509CertificateLoader.LoadPkcs12(
            original.Export(X509ContentType.Pkcs12), null, X509KeyStorageFlags.DefaultKeySet);
        await using HttpsTestServer server = await HttpsTestServer.StartAsync(certificate, port: 0);
        using var console = new TestConsole();
        console.Profile.Width = width;
        console.Profile.Capabilities.Interactive = true;
        Task waiting = new CertToolbox(console).WaitForHttpsServerStopAsync(server);
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            using var client = new TcpClient(AddressFamily.InterNetwork);
            await client.ConnectAsync(IPAddress.Loopback, server.Address.Port, timeout.Token);
            using var stream = new SslStream(client.GetStream(), false, (_, _, _, _) => true);
            await stream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "localhost",
            }, timeout.Token);
            while (!console.Output.Contains("HTTPS connection success:", StringComparison.Ordinal))
                await Task.Delay(20, timeout.Token);

            Assert.False(waiting.IsCompleted);
            string line = Assert.Single(console.Output.Split('\n'),
                line => line.Contains("HTTPS connection success:", StringComparison.Ordinal));
            Assert.Matches(@"^\[\d{2}:\d{2}:\d{2}\.\d{3}\] HTTPS connection success:", line);
            Assert.True(line.TrimEnd('\r').Length <= width);
            Assert.Contains($"Client {client.Client.LocalEndPoint}", line);
            if (width == 200)
            {
                Assert.Contains($"TLS {stream.SslProtocol}", line);
                Assert.Contains($"cipher {stream.NegotiatedCipherSuite}", line);
            }
            Assert.Empty(server.ConnectionEvents);
            Assert.DoesNotContain("HTTPS connection failed", console.Output);
        }
        finally
        {
            console.Input.PushKey(ConsoleKey.Enter);
            await waiting.WaitAsync(TimeSpan.FromSeconds(5));
        }
    }

    [Fact]
    public async Task EscapeStopsTheLiveErrorDisplayWithoutConsumingTheNextMenuKey()
    {
        using X509Certificate2 certificate = CreateCertificate();
        await using HttpsTestServer server = await HttpsTestServer.StartAsync(certificate, port: 0);
        using var console = new TestConsole();
        console.Profile.Capabilities.Interactive = true;
        console.Input.PushKey(ConsoleKey.Escape);
        console.Input.PushKey(ConsoleKey.DownArrow);
        await Assert.ThrowsAsync<OperationCanceledException>(
            () => new CertToolbox(console).WaitForHttpsServerStopAsync(server));
        Assert.Equal(ConsoleKey.DownArrow, console.Input.ReadKey(intercept: true)?.Key);
    }

    [Fact]
    public void SchannelFilterUsesTheFailureTimeInUtcAndReadsTheSystemLog()
    {
        var failure = new DateTimeOffset(2026, 12, 9, 23, 59, 59, 999, TimeSpan.FromHours(-6));
        string filter = SchannelEventLog.CreateFilter(failure);
        Assert.Contains("Provider[@Name='Schannel']", filter);
        Assert.Contains("@SystemTime >= '2026-12-10T05:59:57.9990000Z'", filter);
        Assert.Contains("@SystemTime <= '2026-12-10T06:00:01.9990000Z'", filter);
        if (!OperatingSystem.IsWindows()) return;

        SchannelEventResult result = SchannelEventLog.Read(failure);
        Assert.All(result.Events, entry => Assert.InRange(entry.Timestamp,
            failure - SchannelEventLog.CorrelationWindow, failure + SchannelEventLog.CorrelationWindow));
    }

    [Theory]
    [InlineData("events")]
    [InlineData("empty")]
    [InlineData("denied")]
    public void DisplaysSchannelDetailsOrAnExplicitLookupFailure(string outcome)
    {
        var failure = new DateTimeOffset(2026, 12, 9, 16, 7, 2, 751, TimeSpan.FromHours(-6));
        using var console = new TestConsole();
        console.Profile.Width = 240;
        var toolbox = new CertToolbox(console, readSchannelEvents: requested =>
        {
            Assert.Equal(failure, requested);
            return outcome switch
            {
                "events" => new SchannelEventResult([
                    new SchannelSystemEvent(failure.AddMilliseconds(120), 36888, 123, 456,
                        "Error", "Fatal alert [literal client data]"),
                ]),
                "empty" => new SchannelEventResult([]),
                _ => throw new UnauthorizedAccessException("System log access denied."),
            };
        });

        toolbox.ShowSchannelEvents(failure);

        Assert.Contains(failure.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss.fffffff zzz", CultureInfo.InvariantCulture), console.Output);
        Assert.Contains("Source=Schannel", console.Output);
        Assert.Contains("+/-2 seconds", console.Output);
        if (outcome == "events")
        {
            Assert.Contains("+120.000 ms", console.Output);
            Assert.Contains("Event ID 36888 | Record 123 | PID 456 | Error", console.Output);
            Assert.Contains("Fatal alert [literal client data]", console.Output);
        }
        else
            Assert.Contains(outcome == "empty" ? "No Schannel System events found" : "Could not read Windows System / Schannel events: System log access denied.",
                console.Output);
    }

    [Fact]
    public async Task SchannelShortcutReusesTheExactFailureTimestampWithoutStoppingTheServer()
    {
        if (!OperatingSystem.IsWindows()) return;
        using X509Certificate2 certificate = CreateCertificate();
        await using HttpsTestServer server = await HttpsTestServer.StartAsync(certificate, port: 0);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using (var client = new TcpClient())
        {
            await client.ConnectAsync(IPAddress.Loopback, server.Address.Port, timeout.Token);
            await client.GetStream().WriteAsync(new byte[] { 0xFF, 0xFF, 0xFF, 0, 1, 0xFF }, timeout.Token);
        }
        while (!server.ConnectionEvents.Any(entry => !entry.Succeeded))
            await Task.Delay(20, timeout.Token);
        DateTimeOffset failure = server.ConnectionEvents.Last(entry => !entry.Succeeded).Timestamp;
        using var console = new TestConsole();
        console.Profile.Width = 240;
        console.Profile.Capabilities.Interactive = true;
        List<DateTimeOffset> queries = [];
        Task waiting = new CertToolbox(console, readSchannelEvents: requested =>
        {
            queries.Add(requested);
            return new SchannelEventResult([]);
        }).WaitForHttpsServerStopAsync(server);
        try
        {
            for (int attempt = 1; attempt <= 2; attempt++)
            {
                await Task.Delay(100, timeout.Token);
                console.Input.PushKey(ConsoleKey.S);
                while (console.Output.Split("No Schannel System events found", StringSplitOptions.None).Length - 1 < attempt)
                    await Task.Delay(20, timeout.Token);
                Assert.False(waiting.IsCompleted);
            }
            Assert.Equal([failure, failure], queries);
            Assert.Contains("Press S", console.Output);
        }
        finally
        {
            console.Input.PushKey(ConsoleKey.Enter);
            await waiting.WaitAsync(TimeSpan.FromSeconds(5));
        }
    }

    [Fact]
    public async Task ReportsAnOccupiedPortWithoutStoppingTheExistingListener()
    {
        using X509Certificate2 certificate = CreateCertificate();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        await Assert.ThrowsAnyAsync<IOException>(() => HttpsTestServer.StartAsync(certificate, port));
        Assert.Equal(port, ((IPEndPoint)listener.LocalEndpoint).Port);
    }

    private static X509Certificate2 CreateCertificate(string kind = "server", string algorithm = "ECDSA")
    {
        using AsymmetricAlgorithm key = algorithm == "RSA" ? RSA.Create(2048) : ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using MLDsa? mlDsa = algorithm.StartsWith("ML-DSA", StringComparison.Ordinal)
            ? MLDsa.GenerateKey(algorithm switch
            {
                "ML-DSA-65" => MLDsaAlgorithm.MLDsa65,
                "ML-DSA-87" => MLDsaAlgorithm.MLDsa87,
                _ => MLDsaAlgorithm.MLDsa44,
            })
            : null;
        var request = mlDsa is not null ? new CertificateRequest("CN=localhost", mlDsa) : key is RSA rsaKey
            ? new CertificateRequest("CN=localhost", rsaKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest("CN=localhost", (ECDsa)key, HashAlgorithmName.SHA384);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(kind == "ca", false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            kind == "wrong-ku" ? X509KeyUsageFlags.KeyEncipherment : X509KeyUsageFlags.DigitalSignature, true));
        if (kind != "no-eku")
        {
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                new OidCollection { new(kind == "client-only" ? "1.3.6.1.5.5.7.3.2" : "1.3.6.1.5.5.7.3.1") }, false));
        }
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        san.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(san.Build());
        DateTimeOffset now = DateTimeOffset.UtcNow;
        X509Certificate2 certificate = request.CreateSelfSigned(
            kind == "future" ? now.AddDays(1) : now.AddDays(-2),
            kind == "expired" ? now.AddDays(-1) : now.AddDays(2));
        if (kind != "public-only") return certificate;
        using (certificate)
            return X509CertificateLoader.LoadCertificate(certificate.RawData);
    }
}
