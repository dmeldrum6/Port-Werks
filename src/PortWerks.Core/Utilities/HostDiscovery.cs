using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace PortWerks.Core.Utilities
{
    /// <summary>
    /// Host discovery using ping sweeps. Hosts that block ICMP echo will not
    /// show up, so an empty result does not mean nothing is there.
    /// </summary>
    public class HostDiscovery
    {
        /// <summary>Largest sweep accepted: a /16.</summary>
        public const int MaxHosts = 65536;

        /// <summary>
        /// Pings every address in <paramref name="targets"/> and returns those
        /// that answered, in address order.
        /// </summary>
        /// <param name="targets">See <see cref="ExpandTargets"/>.</param>
        public async Task<List<IPAddress>> PingSweepAsync(
            string targets,
            int timeoutMs = 1000,
            int maxConcurrency = 64,
            IProgress<int>? progress = null,
            CancellationToken cancellationToken = default)
        {
            var addresses = ExpandTargets(targets);
            var alive = new ConcurrentBag<IPAddress>();
            var done = 0;

            var options = new ParallelOptions
            {
                MaxDegreeOfParallelism = Math.Max(1, maxConcurrency),
                CancellationToken = cancellationToken
            };

            await Parallel.ForEachAsync(addresses, options, async (address, token) =>
            {
                if (await IsAliveAsync(address, timeoutMs, token))
                {
                    alive.Add(address);
                }

                progress?.Report(Interlocked.Increment(ref done));
            });

            return alive.OrderBy(ToUInt32).ToList();
        }

        private static async Task<bool> IsAliveAsync(IPAddress address, int timeoutMs, CancellationToken cancellationToken)
        {
            try
            {
                using var ping = new Ping();
                var reply = await ping.SendPingAsync(address, TimeSpan.FromMilliseconds(timeoutMs), cancellationToken: cancellationToken);
                return reply.Status == IPStatus.Success;
            }
            catch (PingException)
            {
                return false;
            }
        }

        /// <summary>
        /// Expands a target specification into IPv4 addresses:
        /// a single address ("10.0.0.5"), CIDR ("192.168.1.0/24", /16 to /32;
        /// network and broadcast addresses are skipped for /30 and larger),
        /// a short range ("192.168.1.10-50") or a full range
        /// ("192.168.1.10-192.168.2.20").
        /// </summary>
        public static List<IPAddress> ExpandTargets(string spec)
        {
            spec = (spec ?? string.Empty).Trim();
            if (spec.Length == 0)
                throw new ArgumentException("Enter an address, CIDR block or range.");

            uint first, last;

            var slash = spec.IndexOf('/');
            var dash = spec.IndexOf('-');
            if (slash >= 0)
            {
                var network = ParseIPv4(spec[..slash]);
                if (!int.TryParse(spec[(slash + 1)..], out var prefix) || prefix is < 0 or > 32)
                    throw new ArgumentException($"'{spec}' has an invalid prefix length.");
                if (prefix < 16)
                    throw new ArgumentException($"'{spec}' is larger than a /16; sweep smaller blocks.");

                var mask = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
                first = network & mask;
                last = first | ~mask;
                if (prefix <= 30)
                {
                    first++;
                    last--;
                }
            }
            else if (dash >= 0)
            {
                var startText = spec[..dash].Trim();
                var endText = spec[(dash + 1)..].Trim();
                first = ParseIPv4(startText);

                if (byte.TryParse(endText, out var lastOctet))
                {
                    // Short form: 192.168.1.10-50
                    last = (first & 0xFFFFFF00u) | lastOctet;
                }
                else
                {
                    last = ParseIPv4(endText);
                }

                if (last < first)
                    throw new ArgumentException($"'{spec}' ends before it starts.");
            }
            else
            {
                first = last = ParseIPv4(spec);
            }

            if ((ulong)last - first + 1 > MaxHosts)
                throw new ArgumentException($"'{spec}' covers more than {MaxHosts} addresses.");

            var result = new List<IPAddress>((int)(last - first + 1));
            for (ulong value = first; value <= last; value++)
            {
                result.Add(FromUInt32((uint)value));
            }

            return result;
        }

        private static uint ParseIPv4(string text)
        {
            if (!IPAddress.TryParse(text.Trim(), out var address) || address.AddressFamily != AddressFamily.InterNetwork)
                throw new ArgumentException($"'{text}' is not an IPv4 address.");
            return ToUInt32(address);
        }

        private static uint ToUInt32(IPAddress address)
        {
            var b = address.GetAddressBytes();
            return (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
        }

        private static IPAddress FromUInt32(uint value) =>
            new(new[] { (byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value });
    }
}
