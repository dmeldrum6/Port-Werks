using System;
using System.Net.NetworkInformation;
using System.Threading;
using System.Threading.Tasks;

namespace PortWerks.Core.Scanners
{
    /// <summary>
    /// Rough OS guess from the TTL of a ping reply. Operating systems start
    /// packets at different TTLs (64 for Linux/macOS/most Unix, 128 for
    /// Windows, 255 for many network devices); each router hop subtracts one.
    /// This is a hint, not fingerprinting: TTLs can be changed, and hosts that
    /// block ping give no answer.
    /// </summary>
    public class OsFingerprinter
    {
        public async Task<string> DetectOperatingSystemAsync(
            string host, int timeoutMs = 2000, CancellationToken cancellationToken = default)
        {
            PingReply reply;
            try
            {
                using var ping = new Ping();
                reply = await ping.SendPingAsync(host, TimeSpan.FromMilliseconds(timeoutMs), cancellationToken: cancellationToken);
            }
            catch (PingException)
            {
                return "Unknown (ping failed)";
            }

            if (reply.Status != IPStatus.Success)
            {
                return $"Unknown (no ping reply: {reply.Status})";
            }

            var ttl = reply.Options?.Ttl;
            return ttl is int value ? GuessFromTtl(value) : "Unknown (TTL not available on this platform)";
        }

        public static string GuessFromTtl(int ttl)
        {
            var (initial, family) = ttl switch
            {
                <= 0 => (0, "Unknown"),
                <= 64 => (64, "Linux/Unix/macOS"),
                <= 128 => (128, "Windows"),
                _ => (255, "Network device / Solaris")
            };

            return initial == 0
                ? $"Unknown (TTL {ttl})"
                : $"Likely {family} (TTL {ttl}, initial {initial}, ~{initial - ttl} hops)";
        }
    }
}
