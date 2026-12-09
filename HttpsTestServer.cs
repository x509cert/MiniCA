using System.Collections.Concurrent;
using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace MiniCa;

internal sealed class HttpsTestServer : IAsyncDisposable
{
    private readonly IHost _host;
    private readonly ConcurrentQueue<ConnectionEvent> _connectionEvents;
    internal Uri Address { get; }
    internal sealed record ConnectionEvent(bool Succeeded, string Message)
    {
        internal DateTimeOffset Timestamp { get; } = DateTimeOffset.Now;
    }
    internal ConnectionEvent[] ConnectionEvents => _connectionEvents.ToArray();
    internal ConnectionEvent? ReadConnectionEvent() =>
        _connectionEvents.TryDequeue(out ConnectionEvent? entry) ? entry : null;

    private HttpsTestServer(IHost host, Uri address, ConcurrentQueue<ConnectionEvent> connectionEvents)
    {
        _host = host;
        Address = address;
        _connectionEvents = connectionEvents;
    }

    private sealed class ConnectionErrorLoggerProvider(ConcurrentQueue<ConnectionEvent> events) : ILoggerProvider
    {
        public ILogger CreateLogger(string categoryName) => new ConnectionErrorLogger(categoryName, events);
        public void Dispose() { }
    }

    private sealed class ConnectionErrorLogger(string category, ConcurrentQueue<ConnectionEvent> events) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) =>
            logLevel >= LogLevel.Debug && category.StartsWith("Microsoft.AspNetCore.Server.Kestrel", StringComparison.Ordinal);

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            if (IsEnabled(logLevel) && exception is not null)
                events.Enqueue(new ConnectionEvent(false,
                    $"{formatter(state, exception)} {exception.GetBaseException().Message}"));
        }
    }

    internal static void ValidateCertificate(X509Certificate2 certificate)
    {
        if (certificate.Extensions.OfType<X509BasicConstraintsExtension>().Any(extension => extension.CertificateAuthority))
            throw new CaToolException("Choose a leaf server certificate, not a CA certificate.");
        if (!certificate.HasPrivateKey)
            throw new CaToolException("The HTTPS server needs a PFX containing the certificate and its private key.");
        DateTime now = DateTime.UtcNow;
        if (now < certificate.NotBefore.ToUniversalTime() || now > certificate.NotAfter.ToUniversalTime())
            throw new CaToolException("The HTTPS server certificate is not currently valid.");
        if (!certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>()
            .Any(extension => extension.EnhancedKeyUsages.Cast<System.Security.Cryptography.Oid>()
                .Any(oid => oid.Value == "1.3.6.1.5.5.7.3.1")))
            throw new CaToolException("Choose a leaf certificate with the Server Authentication EKU (serverAuth).");
        if (certificate.Extensions.OfType<X509KeyUsageExtension>()
            .Any(extension => (extension.KeyUsages & X509KeyUsageFlags.DigitalSignature) == 0))
            throw new CaToolException("The HTTPS server certificate's key usage must allow digital signatures.");
    }

    internal static IReadOnlyList<(string Label, string Value)> DescribePrivateKey(X509Certificate2 certificate)
    {
        if (!OperatingSystem.IsWindows())
            return [("Key diagnostics", "CNG private-key details are only available on Windows.")];
        try
        {
            using RSA? rsa = certificate.GetRSAPrivateKey();
            using ECDsa? ecdsa = certificate.GetECDsaPrivateKey();
            using MLDsa? mlDsa = CertificateUsage.MlDsaName(certificate.PublicKey.Oid.Value ?? "") is not null
                ? certificate.GetMLDsaPrivateKey() : null;
            using CngKey? key = mlDsa is MLDsaCng mlDsaCng ? mlDsaCng.GetKey()
                : rsa is RSACng rsaCng ? rsaCng.Key
                : ecdsa is ECDsaCng ecdsaCng ? ecdsaCng.Key : null;
            string implementation = mlDsa?.GetType().Name ?? rsa?.GetType().Name ?? ecdsa?.GetType().Name ?? "No supported private key";
            if (key is null)
                return [("Key implementation", implementation), ("CNG key", "Not available for this private-key implementation.")];
            return
            [
                ("Key implementation", implementation),
                ("CNG provider", key.Provider?.Provider ?? "(not reported by CNG)"),
                ("CNG key name", key.KeyName ?? "(unnamed)"),
                ("CNG IsEphemeral", key.IsEphemeral ? "Yes" : "No"),
                ("CNG key scope", key.IsMachineKey ? "LocalMachine" : "CurrentUser"),
            ];
        }
        catch (Exception ex) when (ex is CryptographicException or NotSupportedException)
        {
            return [("Key diagnostics", $"Could not inspect the selected private key: {ex.Message}")];
        }
    }

    internal static async Task<HttpsTestServer> StartAsync(X509Certificate2 certificate, int port = 8443)
    {
        ValidateCertificate(certificate);
        if (port is < 0 or > 65535)
            throw new CaToolException("The HTTPS port must be between 0 and 65535 (0 selects an available port).");

        var connectionEvents = new ConcurrentQueue<ConnectionEvent>();
        IHost host = new HostBuilder()
            .ConfigureLogging(logging => logging
                .AddFilter<ConnectionErrorLoggerProvider>(null, LogLevel.Debug)
                .AddProvider(new ConnectionErrorLoggerProvider(connectionEvents)))
            .ConfigureWebHost(builder => builder
                .UseKestrel(options => options.Listen(IPAddress.Loopback, port, endpoint =>
                {
                    endpoint.UseHttps(https =>
                    {
                        https.ServerCertificate = certificate;
                        if (CertificateUsage.MlDsaName(certificate.PublicKey.Oid.Value ?? "") is not null)
                            https.SslProtocols = SslProtocols.Tls13;
                    });
                    endpoint.Use(next => async connection =>
                    {
                        ITlsHandshakeFeature tls = connection.Features.Get<ITlsHandshakeFeature>()
                            ?? throw new InvalidOperationException("TLS handshake details are unavailable after HTTPS authentication.");
                        connectionEvents.Enqueue(new ConnectionEvent(true,
                            $"Client {connection.RemoteEndPoint}; TLS {tls.Protocol}; cipher {tls.NegotiatedCipherSuite}"));
                        await next(connection);
                    });
                }))
                .Configure(app => app.Run(async context =>
                {
                    context.Response.ContentType = "text/html; charset=utf-8";
                    context.Response.Headers.CacheControl = "no-store";
                    await context.Response.WriteAsync("""
                        <!doctype html>
                        <html lang="en">
                        <head><meta charset="utf-8"><title>MiniCA HTTPS test server</title></head>
                        <body><h1>MiniCA HTTPS test server</h1>
                        <p>Your HTTPS connection is working.</p>
                        <p>For testing and educational purposes only. DO NOT use in production.</p></body>
                        </html>
                        """, context.RequestAborted);
                })))
            .Build();
        try
        {
            await host.StartAsync();
            string address = host.Services.GetRequiredService<IServer>().Features
                .Get<IServerAddressesFeature>()?.Addresses.Single()
                ?? throw new CaToolException("The HTTPS server did not report a listening address.");
            return new HttpsTestServer(host, new Uri(address), connectionEvents);
        }
        catch (Exception ex)
        {
            host.Dispose();
            if (ex is AuthenticationException or NotSupportedException)
                throw new CaToolException($"Could not start HTTPS with this certificate: {ex.GetBaseException().Message}");
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await _host.StopAsync(timeout.Token);
        }
        finally
        {
            _host.Dispose();
        }
    }
}
