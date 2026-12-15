using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using PortWerks.Core.Models;
using PortWerks.Core.Scripting;
using Xunit;

namespace PortWerks.Core.Tests;

public class ScriptTests
{
    private static TestServer FakeSmtp(string vrfyReply, string expnReply) => new(async (s, ct) =>
    {
        var reader = new StreamReader(s);
        await TestServer.Write(s, "220 mail ESMTP\r\n", ct);
        while (await reader.ReadLineAsync(ct) is { } line)
        {
            if (line.StartsWith("EHLO")) await TestServer.Write(s, "250-mail\r\n250 HELP\r\n", ct);
            else if (line.StartsWith("VRFY")) await TestServer.Write(s, vrfyReply + "\r\n", ct);
            else if (line.StartsWith("EXPN")) await TestServer.Write(s, expnReply + "\r\n", ct);
            else if (line.StartsWith("QUIT")) { await TestServer.Write(s, "221 bye\r\n", ct); break; }
        }
    });

    [Fact]
    public async Task SmtpReadsReplyCodes()
    {
        using var smtp = FakeSmtp("502 5.5.1 VRFY disabled", "250 root <root@mail>");
        var result = await new ScriptEngine().ExecuteScriptAsync("smtp-commands", "127.0.0.1", smtp.Port);

        Assert.True(result.Success, result.Error);
        var finding = Assert.Single(result.Findings);
        Assert.StartsWith("EXPN is enabled", finding);
    }

    [Fact]
    public async Task Smtp252IsNotAFinding()
    {
        using var smtp = FakeSmtp("252 Cannot VRFY user", "502 disabled");
        var result = await new ScriptEngine().ExecuteScriptAsync("smtp-commands", "127.0.0.1", smtp.Port);
        Assert.Empty(result.Findings);
    }

    [Fact]
    public async Task HttpHeadersAreCaseInsensitiveAndSkipHsts()
    {
        using var http = new TestServer(async (s, ct) =>
        {
            await s.ReadAsync(new byte[1024], ct);
            await TestServer.Write(s, "HTTP/1.1 200 OK\r\nserver: nginx/1.25\r\nx-frame-options: DENY\r\n\r\n", ct);
        });
        var result = await new ScriptEngine().ExecuteScriptAsync("http-headers", "127.0.0.1", http.Port);

        Assert.True(result.Success, result.Error);
        Assert.Contains(result.Findings, f => f.Contains("nginx/1.25"));
        Assert.DoesNotContain(result.Findings, f => f.Contains("X-Frame-Options"));
        Assert.DoesNotContain(result.Findings, f => f.Contains("HSTS"));
    }

    [Fact]
    public async Task SilentServiceTimesOut()
    {
        using var silent = new TestServer((s, ct) => Task.Delay(10000, ct));
        var result = await new ScriptEngine().ExecuteScriptAsync("http-headers", "127.0.0.1", silent.Port, TimeSpan.FromSeconds(1));
        Assert.False(result.Success);
        Assert.Contains("timed out", result.Error);
    }

    [Fact]
    public async Task SslInfoReportsCertificateProblems()
    {
        // 2048 bits: OpenSSL on modern Linux refuses to handshake with smaller keys at all.
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=wrong.example", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var generated = request.CreateSelfSigned(DateTimeOffset.Now.AddDays(-30), DateTimeOffset.Now.AddDays(-1));
        // Re-import so the private key is usable by SslStream on every platform.
        using var cert = new X509Certificate2(generated.Export(X509ContentType.Pfx));

        using var tls = new TestServer(async (s, ct) =>
        {
            using var ssl = new SslStream(s);
            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = cert }, ct);
            await Task.Delay(1000, ct);
        });

        var result = await new ScriptEngine().ExecuteScriptAsync("ssl-info", "localhost", tls.Port);

        Assert.True(result.Success, result.Error);
        Assert.Equal("CN=wrong.example", result.Data["Subject"]);
        Assert.Contains(result.Findings, f => f.StartsWith("Certificate expired"));
        Assert.Contains(result.Findings, f => f.StartsWith("Certificate name does not match"));
        Assert.Contains(result.Findings, f => f == "Self-signed certificate");
        Assert.Equal("RSA 2048", result.Data["KeySize"]);
    }

    [Fact]
    public void PicksScriptsForPorts()
    {
        PortResult Open(int port, string? service = null, string? banner = null) =>
            new() { Port = port, State = PortState.Open, Protocol = Protocol.TCP, ServiceName = service, Banner = banner };

        Assert.Equal(new[] { "http-headers" }, ScriptEngine.ScriptsFor(Open(8080, "http-proxy")));
        Assert.Equal(new[] { "ssl-info" }, ScriptEngine.ScriptsFor(Open(443, "https")));
        Assert.Equal(new[] { "smtp-commands" }, ScriptEngine.ScriptsFor(Open(2500, "unknown", "220 mx ESMTP Postfix")));
        Assert.Equal(new[] { "http-headers" }, ScriptEngine.ScriptsFor(Open(9999, "http", "HTTP/1.1 404")));
        Assert.Empty(ScriptEngine.ScriptsFor(Open(22, "ssh")));
        Assert.Empty(ScriptEngine.ScriptsFor(new PortResult { Port = 80, State = PortState.Closed }));
    }

    [Fact]
    public async Task RunApplicableScriptsStoresFindings()
    {
        using var http = new TestServer(async (s, ct) =>
        {
            await s.ReadAsync(new byte[1024], ct);
            await TestServer.Write(s, "HTTP/1.1 200 OK\r\nServer: demo/9\r\n\r\n", ct);
        });
        var scan = new ScanResult
        {
            TargetHost = "127.0.0.1",
            PortResults = { new PortResult { Port = http.Port, State = PortState.Open, Protocol = Protocol.TCP, ServiceName = "http" } }
        };

        var ran = await new ScriptEngine().RunApplicableScriptsAsync(scan);

        Assert.Equal(1, ran);
        Assert.Contains(scan.PortResults[0].ScriptFindings, f => f.StartsWith("http-headers: Server version disclosure"));
    }
}
