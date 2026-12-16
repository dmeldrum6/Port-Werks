using System;
using System.Collections.Generic;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace PortWerks.Core.Scanners
{
    public class ServiceDetector
    {
        /// <summary>How long to wait for a service that speaks first (SSH, FTP, SMTP...).</summary>
        private const int BannerWaitMs = 1000;

        /// <summary>How long to wait for an answer to our HTTP probe.</summary>
        private const int ProbeWaitMs = 1500;

        private static readonly Dictionary<int, string> CommonServices = new()
        {
            { 20, "ftp-data" }, { 21, "ftp" }, { 22, "ssh" }, { 23, "telnet" },
            { 25, "smtp" }, { 53, "dns" }, { 80, "http" }, { 110, "pop3" },
            { 143, "imap" }, { 443, "https" }, { 445, "smb" }, { 465, "smtps" },
            { 587, "submission" }, { 636, "ldaps" }, { 993, "imaps" }, { 995, "pop3s" },
            { 3306, "mysql" }, { 3389, "rdp" }, { 5432, "postgresql" }, { 5900, "vnc" },
            { 6379, "redis" }, { 8080, "http-proxy" }, { 8443, "https-alt" }, { 27017, "mongodb" }
        };

        /// <summary>
        /// Ports that normally expect a TLS handshake first. Sending plaintext
        /// HTTP to them only produces an alert or garbage.
        /// </summary>
        private static readonly HashSet<int> TlsPorts = new() { 443, 465, 636, 853, 989, 990, 992, 993, 995, 3389, 8443 };

        private static readonly Dictionary<string, List<string>> VulnerabilityDatabase = new()
        {
            { "ftp", new List<string> { "Check for anonymous login", "Verify FTP version for known CVEs" } },
            { "ssh", new List<string> { "Check for weak key exchange algorithms", "Test for username enumeration" } },
            { "telnet", new List<string> { "CRITICAL: Unencrypted protocol", "Consider replacing with SSH" } },
            { "smtp", new List<string> { "Test for open relay", "Check for user enumeration via VRFY/EXPN" } },
            { "http", new List<string> { "Check for default credentials", "Test for common vulnerabilities (SQLi, XSS)" } },
            { "https", new List<string> { "Check SSL/TLS configuration", "Verify certificate validity" } },
            { "smb", new List<string> { "Check for EternalBlue (MS17-010)", "Test for null session authentication" } },
            { "mysql", new List<string> { "Test for default credentials", "Check for information disclosure" } },
            { "rdp", new List<string> { "Check for BlueKeep (CVE-2019-0708)", "Test for weak credentials" } },
            { "vnc", new List<string> { "Test for weak/no authentication", "Check VNC version" } },
            { "redis", new List<string> { "Test for unauthenticated access", "Check for command injection" } }
        };

        private static readonly Regex[] VersionPatterns =
        {
            new(@"(\d+\.\d+\.\d+)", RegexOptions.Compiled),
            new(@"(\d+\.\d+)", RegexOptions.Compiled)
        };

        public async Task<ServiceInfo> DetectServiceAsync(
            TcpClient client, int port, bool detectVersion, CancellationToken cancellationToken)
        {
            var serviceInfo = new ServiceInfo
            {
                ServiceName = CommonServices.TryGetValue(port, out var serviceName) ? serviceName : "unknown"
            };

            if (client.Connected)
            {
                try
                {
                    var banner = await TryGetBannerAsync(client.GetStream(), port, cancellationToken);
                    if (!string.IsNullOrWhiteSpace(banner))
                    {
                        serviceInfo.Banner = banner;
                        serviceInfo.ServiceName = IdentifyFromBanner(banner) ?? serviceInfo.ServiceName;
                        if (detectVersion)
                        {
                            serviceInfo.Version = ExtractVersion(banner);
                        }
                    }
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception)
                {
                    // Best effort: the port is still open even if the service
                    // closed the connection or answered with something odd.
                }
            }

            if (VulnerabilityDatabase.TryGetValue(serviceInfo.ServiceName, out var hints))
            {
                serviceInfo.VulnerabilityHints = new List<string>(hints);
            }

            return serviceInfo;
        }

        private static async Task<string?> TryGetBannerAsync(NetworkStream stream, int port, CancellationToken cancellationToken)
        {
            var buffer = new byte[4096];

            // 1. Many services (SSH, FTP, SMTP, POP3, IMAP, MySQL...) speak first,
            //    but not instantly: give them a moment before probing.
            var bytesRead = await ReadWithTimeoutAsync(stream, buffer, BannerWaitMs, cancellationToken);
            if (bytesRead > 0)
            {
                return BannerText.FromBytes(buffer, bytesRead);
            }

            // 2. Silent service. Only try HTTP where plaintext makes sense.
            if (TlsPorts.Contains(port))
            {
                return null;
            }

            var request = Encoding.ASCII.GetBytes("HEAD / HTTP/1.0\r\n\r\n");
            await stream.WriteAsync(request, cancellationToken);

            bytesRead = await ReadWithTimeoutAsync(stream, buffer, ProbeWaitMs, cancellationToken);
            return bytesRead > 0 ? BannerText.FromBytes(buffer, bytesRead) : null;
        }

        /// <summary>Returns 0 when nothing arrives in time; rethrows a user cancel.</summary>
        private static async Task<int> ReadWithTimeoutAsync(
            NetworkStream stream, byte[] buffer, int timeoutMs, CancellationToken cancellationToken)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(timeoutMs);
            try
            {
                return await stream.ReadAsync(buffer, timeout.Token);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                return 0;
            }
        }

        private static string? IdentifyFromBanner(string banner)
        {
            if (banner.StartsWith("SSH-", StringComparison.Ordinal)) return "ssh";
            if (banner.StartsWith("HTTP/", StringComparison.Ordinal)) return "http";
            return null;
        }

        /// <summary>
        /// Finds the software version in a banner. SSH and HTTP banners start
        /// with a protocol version ("SSH-2.0-", "HTTP/1.1"), so for those only
        /// the part naming the software is searched: the text after "SSH-x.y-",
        /// or the Server header. An HTTP reply without a Server header has no
        /// version.
        /// </summary>
        internal static string? ExtractVersion(string banner)
        {
            var text = SoftwarePart(banner);
            if (text == null) return null;

            foreach (var pattern in VersionPatterns)
            {
                var match = pattern.Match(text);
                if (match.Success)
                {
                    return match.Groups[1].Value;
                }
            }

            return null;
        }

        private static string? SoftwarePart(string banner)
        {
            if (banner.StartsWith("SSH-", StringComparison.Ordinal))
            {
                // SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13 -> OpenSSH_9.6p1 Ubuntu-3ubuntu13
                var softwareStart = banner.IndexOf('-', 4);
                return softwareStart >= 0 ? banner[(softwareStart + 1)..] : null;
            }

            if (banner.StartsWith("HTTP/", StringComparison.Ordinal))
            {
                foreach (var line in banner.Split('\n'))
                {
                    if (line.StartsWith("Server:", StringComparison.OrdinalIgnoreCase))
                    {
                        return line["Server:".Length..].Trim();
                    }
                }

                return null;
            }

            return banner;
        }
    }

    public class ServiceInfo
    {
        public string ServiceName { get; set; } = "unknown";
        public string? Version { get; set; }
        public string? Banner { get; set; }
        public List<string> VulnerabilityHints { get; set; } = new();
    }
}
