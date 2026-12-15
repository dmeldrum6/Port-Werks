using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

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

    public class SslInfoScript : IPortScript
    {
        public Task<ScriptResult> ExecuteAsync(string host, int port, CancellationToken cancellationToken)
        {
            var result = new ScriptResult { Success = true };

            // Note: Full SSL/TLS analysis would require additional libraries
            // This is a simplified version
            result.Data["Note"] = "SSL/TLS analysis requires extended implementation";
            result.Findings.Add("Recommend using tools like SSLScan or TestSSL for comprehensive SSL analysis");

            return Task.FromResult(result);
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
