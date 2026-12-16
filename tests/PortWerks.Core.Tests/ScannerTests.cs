using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using PortWerks.Core.Interfaces;
using PortWerks.Core.Models;
using PortWerks.Core.Scanners;
using Xunit;

namespace PortWerks.Core.Tests;

public class ScannerTests
{
    [Fact]
    public async Task TcpScanDetectsServicesAndStates()
    {
        using var ssh = new TestServer(async (s, ct) =>
        {
            await Task.Delay(150, ct); // speaks first, but not instantly
            await TestServer.Write(s, "SSH-2.0-OpenSSH_9.6\r\n", ct);
            await Task.Delay(3000, ct);
        });
        using var http = new TestServer(async (s, ct) =>
        {
            await s.ReadAsync(new byte[1024], ct);
            await TestServer.Write(s, "HTTP/1.0 200 OK\r\nServer: test/1.2.3\r\n\r\n", ct);
        });
        var closed = TestServer.ClosedTcpPort();

        var config = new ScanConfiguration { TargetHost = "localhost", Ports = { ssh.Port, http.Port, closed }, TimeoutMs = 1000 };
        var result = await new TcpConnectScanner().ScanAsync(config);

        var sshResult = result.PortResults.Single(p => p.Port == ssh.Port);
        Assert.Equal(PortState.Open, sshResult.State);
        Assert.Equal("SSH-2.0-OpenSSH_9.6", sshResult.Banner);
        Assert.Equal("ssh", sshResult.ServiceName);

        var httpResult = result.PortResults.Single(p => p.Port == http.Port);
        Assert.Equal("http", httpResult.ServiceName);
        Assert.Equal("1.2.3", httpResult.ServiceVersion);

        Assert.Equal(PortState.Closed, result.PortResults.Single(p => p.Port == closed).State);
        Assert.Equal(2, result.Statistics.OpenPorts);
        Assert.Equal(1, result.Statistics.ClosedPorts);
        Assert.False(result.WasCancelled);
    }

    [Fact]
    public async Task VersionDetectionCanBeTurnedOff()
    {
        using var http = new TestServer(async (s, ct) =>
        {
            await s.ReadAsync(new byte[1024], ct);
            await TestServer.Write(s, "HTTP/1.0 200 OK\r\nServer: test/1.2.3\r\n\r\n", ct);
        });
        var config = new ScanConfiguration { TargetHost = "127.0.0.1", Ports = { http.Port }, EnableVersionDetection = false };
        var result = await new TcpConnectScanner().ScanAsync(config);
        Assert.Null(result.PortResults[0].ServiceVersion);
        Assert.NotNull(result.PortResults[0].Banner);
    }

    [Fact]
    public async Task CancelKeepsPartialResultsWithoutFakeFiltered()
    {
        using var silent = new TestServer((s, ct) => Task.Delay(10000, ct));
        var config = new ScanConfiguration
        {
            TargetHost = "127.0.0.1",
            Ports = new[] { silent.Port }.Concat(Enumerable.Range(20000, 3000)).ToList(),
            MaxConcurrentScans = 5,
            RateLimitPerSecond = 2000 // at least 1.5 s for the whole list, so there is time to cancel
        };

        // Cancel once some ports have finished, rather than after a fixed delay,
        // so the test does not depend on how fast this machine refuses connections.
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var finished = 0;
        var progress = new SyncProgress(p =>
        {
            if (Interlocked.Add(ref finished, p.NewResults.Count) >= 20) cts.Cancel();
        });

        var result = await new TcpConnectScanner().ScanAsync(config, progress, cts.Token);

        Assert.True(result.WasCancelled);
        Assert.InRange(result.PortResults.Count, 20, config.Ports.Count - 1);
        Assert.DoesNotContain(result.PortResults, p => p.State == PortState.Filtered);
    }

    [Fact]
    public async Task ClosedPortsAreRefusedQuickly()
    {
        // Guards against Windows retrying the SYN after a RST (about 2 s per closed port).
        var config = new ScanConfiguration
        {
            TargetHost = "127.0.0.1",
            Ports = Enumerable.Range(23000, 50).ToList(),
            MaxConcurrentScans = 50,
            TimeoutMs = 1000,
            EnableServiceDetection = false
        };
        var sw = Stopwatch.StartNew();
        var result = await new TcpConnectScanner().ScanAsync(config);

        Assert.All(result.PortResults, p => Assert.Equal(PortState.Closed, p.State));
        Assert.True(sw.Elapsed.TotalSeconds < 1, $"took {sw.Elapsed.TotalSeconds:F1}s");
    }

    [Fact]
    public async Task RateLimitIsRespected()
    {
        var config = new ScanConfiguration
        {
            TargetHost = "127.0.0.1",
            Ports = Enumerable.Range(21000, 20).ToList(),
            RateLimitPerSecond = 10,
            EnableServiceDetection = false
        };
        var sw = Stopwatch.StartNew();
        await new TcpConnectScanner().ScanAsync(config);
        Assert.InRange(sw.Elapsed.TotalSeconds, 1.7, 4);
    }

    [Fact]
    public async Task ProgressDeliversEveryResultOnce()
    {
        var config = new ScanConfiguration { TargetHost = "127.0.0.1", Ports = Enumerable.Range(22000, 300).ToList(), EnableServiceDetection = false };
        var seen = new List<PortResult>();
        var progress = new SyncProgress(p => { lock (seen) seen.AddRange(p.NewResults); });

        var result = await new TcpConnectScanner().ScanAsync(config, progress);

        Assert.Equal(300, seen.Count);
        Assert.Equal(result.PortResults.Select(p => p.Port), seen.Select(p => p.Port).OrderBy(p => p));
    }

    [Fact]
    public async Task UnknownHostGivesClearError()
    {
        var config = new ScanConfiguration { TargetHost = "no-such-host.invalid", Ports = { 80 } };
        var ex = await Assert.ThrowsAsync<ArgumentException>(() => new TcpConnectScanner().ScanAsync(config));
        Assert.Contains("Could not resolve host", ex.Message);
    }

    [Fact]
    public async Task UdpScanFindsOpenAndClosedPorts()
    {
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var openPort = ((IPEndPoint)server.Client.LocalEndPoint!).Port;
        _ = Task.Run(async () =>
        {
            var msg = await server.ReceiveAsync();
            await server.SendAsync(new byte[] { 0x01, 0x41, 0x42 }, 3, msg.RemoteEndPoint);
        });

        int closedPort;
        using (var temp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
            closedPort = ((IPEndPoint)temp.Client.LocalEndPoint!).Port;

        var config = new ScanConfiguration { TargetHost = "localhost", Ports = { openPort, closedPort }, TimeoutMs = 800 };
        var result = await new UdpScanner().ScanAsync(config);

        var open = result.PortResults.Single(p => p.Port == openPort);
        Assert.Equal(PortState.Open, open.State);
        Assert.Equal(".AB", open.Banner);
        Assert.Equal(PortState.Closed, result.PortResults.Single(p => p.Port == closedPort).State);
    }

    [Theory]
    [InlineData(64, "Linux")]
    [InlineData(57, "Linux")]
    [InlineData(128, "Windows")]
    [InlineData(113, "Windows")]
    [InlineData(250, "Network device")]
    public void OsGuessFromTtl(int ttl, string expected)
    {
        Assert.Contains(expected, OsFingerprinter.GuessFromTtl(ttl));
    }

    /// <summary>IProgress that runs inline, so the test sees every report before ScanAsync returns.</summary>
    private sealed class SyncProgress(Action<ScanProgress> handler) : IProgress<ScanProgress>
    {
        public void Report(ScanProgress value) => handler(value);
    }
}

public class VersionExtractionTests
{
    [Theory]
    [InlineData("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13", "9.6")]
    [InlineData("SSH-2.0-dropbear_2022.83", "2022.83")]
    [InlineData("SSH-2.0-Cisco", null)]
    [InlineData("HTTP/1.1 200 OK\r\nDate: x\r\nServer: nginx/1.25\r\n", "1.25")]
    [InlineData("HTTP/1.0 200 OK\r\nserver: Apache/2.4.58 (Ubuntu)\r\n", "2.4.58")]
    [InlineData("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n", null)]
    [InlineData("220 ProFTPD 1.3.8 Server ready", "1.3.8")]
    public void FindsSoftwareVersionNotProtocolVersion(string banner, string? expected)
    {
        Assert.Equal(expected, PortWerks.Core.Scanners.ServiceDetector.ExtractVersion(banner));
    }
}
