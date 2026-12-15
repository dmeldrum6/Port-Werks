using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using PortWerks.Core.Models;

namespace PortWerks.Core.Scripting
{
    /// <summary>
    /// Script engine for running custom port checks
    /// Scripts can perform custom probes and analysis
    /// </summary>
    public class ScriptEngine
    {
        public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(10);

        private readonly Dictionary<string, IPortScript> _scripts = new();

        public ScriptEngine()
        {
            // Register built-in scripts
            RegisterScript("http-headers", new HttpHeadersScript());
            RegisterScript("ssl-info", new SslInfoScript());
            RegisterScript("smtp-commands", new SmtpCommandsScript());
        }

        public void RegisterScript(string name, IPortScript script)
        {
            _scripts[name] = script;
        }

        /// <summary>
        /// Runs a script, giving up after <paramref name="timeout"/>
        /// (default <see cref="DefaultTimeout"/>) so a silent service cannot hang it.
        /// </summary>
        public async Task<ScriptResult> ExecuteScriptAsync(
            string scriptName, string host, int port,
            TimeSpan? timeout = null, CancellationToken cancellationToken = default)
        {
            if (!_scripts.TryGetValue(scriptName, out var script))
            {
                return new ScriptResult
                {
                    Success = false,
                    Error = $"Script '{scriptName}' not found"
                };
            }

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(timeout ?? DefaultTimeout);

            try
            {
                return await script.ExecuteAsync(host, port, cts.Token);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                return new ScriptResult
                {
                    Success = false,
                    Error = $"Script '{scriptName}' timed out"
                };
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                return new ScriptResult
                {
                    Success = false,
                    Error = ex.Message
                };
            }
        }

        public IEnumerable<string> GetAvailableScripts() => _scripts.Keys;

        private static readonly HashSet<int> HttpPorts = new() { 80, 81, 591, 3000, 5000, 8000, 8008, 8080, 8081, 8888 };
        private static readonly HashSet<int> TlsPorts = new() { 443, 465, 636, 853, 993, 995, 8443 };
        private static readonly HashSet<int> SmtpPorts = new() { 25, 587, 2525 };

        /// <summary>
        /// Picks the built-in scripts that suit an open TCP port, from its
        /// banner, detected service name or port number.
        /// </summary>
        public static IReadOnlyList<string> ScriptsFor(PortResult port)
        {
            var scripts = new List<string>();
            if (port.State != PortState.Open || port.Protocol != Protocol.TCP) return scripts;

            var banner = port.Banner ?? string.Empty;
            var service = port.ServiceName ?? string.Empty;

            if (banner.StartsWith("HTTP/", StringComparison.Ordinal) || (service.StartsWith("http", StringComparison.Ordinal) && service is not ("https" or "https-alt")) || HttpPorts.Contains(port.Port))
                scripts.Add("http-headers");
            if (TlsPorts.Contains(port.Port) || service is "https" or "https-alt")
                scripts.Add("ssl-info");
            if (SmtpPorts.Contains(port.Port) || service == "smtp" || (banner.StartsWith("220", StringComparison.Ordinal) && banner.Contains("SMTP", StringComparison.OrdinalIgnoreCase)))
                scripts.Add("smtp-commands");

            return scripts;
        }

        /// <summary>
        /// Runs the matching scripts against every open port of
        /// <paramref name="scan"/> and stores their findings (or errors) in
        /// <see cref="PortResult.ScriptFindings"/>. Returns how many scripts ran.
        /// </summary>
        public async Task<int> RunApplicableScriptsAsync(
            ScanResult scan, int maxConcurrency = 8, CancellationToken cancellationToken = default)
        {
            var work = scan.PortResults
                .SelectMany(p => ScriptsFor(p).Select(name => (Port: p, Name: name)))
                .ToList();

            var options = new ParallelOptions
            {
                MaxDegreeOfParallelism = Math.Max(1, maxConcurrency),
                CancellationToken = cancellationToken
            };

            await Parallel.ForEachAsync(work, options, async (item, token) =>
            {
                var outcome = await ExecuteScriptAsync(item.Name, scan.TargetHost, item.Port.Port, cancellationToken: token);
                var lines = outcome.Success
                    ? outcome.Findings.Select(f => $"{item.Name}: {f}")
                    : new[] { $"{item.Name}: error: {outcome.Error}" };

                lock (item.Port.ScriptFindings)
                {
                    item.Port.ScriptFindings.AddRange(lines);
                }
            });

            return work.Count;
        }
    }

    public interface IPortScript
    {
        Task<ScriptResult> ExecuteAsync(string host, int port, CancellationToken cancellationToken);
    }

    public class ScriptResult
    {
        public bool Success { get; set; }
        public string? Error { get; set; }
        public Dictionary<string, string> Data { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public List<string> Findings { get; set; } = new();
    }

    // Built-in Scripts

    public class HttpHeadersScript : IPortScript
    {
        public async Task<ScriptResult> ExecuteAsync(string host, int port, CancellationToken cancellationToken)
        {
            var result = new ScriptResult { Success = true };

            using var client = new TcpClient();
            await client.ConnectAsync(host, port, cancellationToken);

            using var stream = client.GetStream();
            var request = Encoding.ASCII.GetBytes($"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
            await stream.WriteAsync(request, cancellationToken);

            // Read until the end of the header block, not just the first packet.
            var response = new StringBuilder();
            var buffer = new byte[4096];
            while (response.Length < 64 * 1024)
            {
                var bytesRead = await stream.ReadAsync(buffer, cancellationToken);
                if (bytesRead == 0) break;
                response.Append(Encoding.ASCII.GetString(buffer, 0, bytesRead));
                if (response.ToString().Contains("\r\n\r\n")) break;
            }

            var text = response.ToString();
            var headerEnd = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            var headerBlock = headerEnd >= 0 ? text[..headerEnd] : text;
            var lines = headerBlock.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries);

            if (lines.Length == 0 || !lines[0].StartsWith("HTTP/", StringComparison.Ordinal))
            {
                result.Success = false;
                result.Error = "Response is not HTTP";
                return result;
            }

            result.Data["Status"] = lines[0];

            // Skip the status line; header names are case-insensitive (Data uses OrdinalIgnoreCase).
            for (var i = 1; i < lines.Length; i++)
            {
                var colon = lines[i].IndexOf(':');
                if (colon > 0)
                {
                    result.Data[lines[i][..colon].Trim()] = lines[i][(colon + 1)..].Trim();
                }
            }

            // Security checks
            if (!result.Data.ContainsKey("X-Frame-Options") &&
                !(result.Data.TryGetValue("Content-Security-Policy", out var csp) && csp.Contains("frame-ancestors", StringComparison.OrdinalIgnoreCase)))
                result.Findings.Add("Missing X-Frame-Options header (clickjacking risk)");

            if (!result.Data.ContainsKey("X-Content-Type-Options"))
                result.Findings.Add("Missing X-Content-Type-Options header");

            // HSTS is only meaningful (and only honoured by browsers) over HTTPS,
            // and this script speaks plain HTTP, so its absence here is not a finding.

            if (result.Data.TryGetValue("Server", out var server))
                result.Findings.Add($"Server version disclosure: {server}");

            return result;
        }
    }

    /// <summary>
    /// Completes a TLS handshake and reports the negotiated protocol and
    /// cipher plus certificate problems (expiry, name mismatch, untrusted or
    /// self-signed chain, weak key or signature). Only the protocol this
    /// machine and the server agree on is seen; testing every protocol
    /// version and cipher still needs a dedicated tool such as testssl.sh.
    /// </summary>
    public class SslInfoScript : IPortScript
    {
        private static readonly TimeSpan ExpiryWarning = TimeSpan.FromDays(30);

        public async Task<ScriptResult> ExecuteAsync(string host, int port, CancellationToken cancellationToken)
        {
            var result = new ScriptResult { Success = true };

            using var client = new TcpClient();
            await client.ConnectAsync(host, port, cancellationToken);

            var policyErrors = SslPolicyErrors.None;
            X509ChainStatusFlags chainFlags = X509ChainStatusFlags.NoError;

            using var ssl = new SslStream(client.GetStream(), leaveInnerStreamOpen: false,
                (_, _, chain, errors) =>
                {
                    // Accept anything: the goal is to report problems, not to refuse them.
                    policyErrors = errors;
                    if (chain != null)
                    {
                        foreach (var status in chain.ChainStatus) chainFlags |= status.Status;
                    }
                    return true;
                });

            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = host,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            }, cancellationToken);

            result.Data["Protocol"] = ssl.SslProtocol.ToString();
            try
            {
                result.Data["Cipher"] = ssl.NegotiatedCipherSuite.ToString();
            }
            catch (NotSupportedException)
            {
                // Not reported on every platform.
            }

            // SslProtocols values grow with the version: anything below TLS 1.2 is outdated.
            if (ssl.SslProtocol != SslProtocols.None && ssl.SslProtocol < SslProtocols.Tls12)
            {
                result.Findings.Add($"Negotiated outdated protocol {ssl.SslProtocol} (TLS 1.2+ expected)");
            }

            if (ssl.RemoteCertificate == null)
            {
                result.Findings.Add("Server sent no certificate");
                return result;
            }

            using var cert = new X509Certificate2(ssl.RemoteCertificate);
            result.Data["Subject"] = cert.Subject;
            result.Data["Issuer"] = cert.Issuer;
            result.Data["NotBefore"] = cert.NotBefore.ToString("yyyy-MM-dd");
            result.Data["NotAfter"] = cert.NotAfter.ToString("yyyy-MM-dd");
            result.Data["SignatureAlgorithm"] = cert.SignatureAlgorithm.FriendlyName ?? cert.SignatureAlgorithm.Value ?? "unknown";

            var now = DateTime.Now;
            if (cert.NotAfter < now)
                result.Findings.Add($"Certificate expired on {cert.NotAfter:yyyy-MM-dd}");
            else if (cert.NotAfter - now < ExpiryWarning)
                result.Findings.Add($"Certificate expires soon ({cert.NotAfter:yyyy-MM-dd})");
            if (cert.NotBefore > now)
                result.Findings.Add($"Certificate not valid until {cert.NotBefore:yyyy-MM-dd}");

            if (policyErrors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch))
                result.Findings.Add($"Certificate name does not match '{host}'");

            if (cert.SubjectName.RawData.AsSpan().SequenceEqual(cert.IssuerName.RawData))
                result.Findings.Add("Self-signed certificate");
            else if (policyErrors.HasFlag(SslPolicyErrors.RemoteCertificateChainErrors))
                result.Findings.Add($"Certificate chain is not trusted ({chainFlags})");

            var signature = result.Data["SignatureAlgorithm"].ToLowerInvariant();
            if (signature.Contains("md5") || signature.Contains("sha1"))
                result.Findings.Add($"Weak certificate signature ({result.Data["SignatureAlgorithm"]})");

            using var rsa = cert.GetRSAPublicKey();
            if (rsa != null)
            {
                result.Data["KeySize"] = $"RSA {rsa.KeySize}";
                if (rsa.KeySize < 2048)
                    result.Findings.Add($"Weak RSA key ({rsa.KeySize} bits)");
            }

            return result;
        }
    }

    public class SmtpCommandsScript : IPortScript
    {
        public async Task<ScriptResult> ExecuteAsync(string host, int port, CancellationToken cancellationToken)
        {
            var result = new ScriptResult { Success = true };

            using var client = new TcpClient();
            await client.ConnectAsync(host, port, cancellationToken);

            using var stream = client.GetStream();
            using var reader = new StreamReader(stream, Encoding.ASCII);

            var banner = await ReadReplyAsync(reader, cancellationToken);
            result.Data["Banner"] = banner;
            if (!banner.StartsWith("220", StringComparison.Ordinal))
            {
                result.Success = false;
                result.Error = "Service did not greet as SMTP (expected 220)";
                return result;
            }

            // Many servers refuse VRFY/EXPN before a greeting.
            await SendAsync(stream, "EHLO portwerks.local", cancellationToken);
            await ReadReplyAsync(reader, cancellationToken);

            var vrfy = await CommandAsync(stream, reader, "VRFY root", cancellationToken);
            result.Data["VRFY"] = vrfy;
            var vrfyFinding = Classify(vrfy, "VRFY");
            if (vrfyFinding != null) result.Findings.Add(vrfyFinding);

            var expn = await CommandAsync(stream, reader, "EXPN root", cancellationToken);
            result.Data["EXPN"] = expn;
            var expnFinding = Classify(expn, "EXPN");
            if (expnFinding != null) result.Findings.Add(expnFinding);

            await SendAsync(stream, "QUIT", cancellationToken);

            return result;
        }

        /// <summary>
        /// RFC 5321 reply codes: 250/251 mean the command worked; 550/551/553
        /// mean it ran and said the user does not exist (still an oracle);
        /// 252 is the usual "cannot verify" answer of a server with VRFY off;
        /// 500/502/504 mean not implemented or disabled.
        /// </summary>
        private static string? Classify(string reply, string command)
        {
            var code = reply.Length >= 3 ? reply[..3] : string.Empty;
            return code switch
            {
                "250" or "251" => $"{command} is enabled (user enumeration risk)",
                "550" or "551" or "553" => $"{command} answers for unknown users (user enumeration may be possible)",
                _ => null
            };
        }

        private static async Task<string> CommandAsync(NetworkStream stream, StreamReader reader, string command, CancellationToken cancellationToken)
        {
            await SendAsync(stream, command, cancellationToken);
            return await ReadReplyAsync(reader, cancellationToken);
        }

        private static async Task SendAsync(NetworkStream stream, string command, CancellationToken cancellationToken)
        {
            var bytes = Encoding.ASCII.GetBytes(command + "\r\n");
            await stream.WriteAsync(bytes, cancellationToken);
        }

        /// <summary>Reads one SMTP reply, including multi-line "250-" continuations.</summary>
        private static async Task<string> ReadReplyAsync(StreamReader reader, CancellationToken cancellationToken)
        {
            var reply = new StringBuilder();
            while (true)
            {
                var line = await reader.ReadLineAsync(cancellationToken);
                if (line == null) break;
                reply.AppendLine(line);
                if (line.Length < 4 || line[3] != '-') break;
            }

            return reply.ToString().Trim();
        }
    }
}
