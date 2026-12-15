using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using PortWerks.Core.Interfaces;
using PortWerks.Core.Models;

namespace PortWerks.Core.Scanners
{
    /// <summary>
    /// Shared scan loop: resolves the target once, runs ports with bounded
    /// concurrency and an optional rate limit, reports throttled progress and
    /// keeps the results of ports that finished when the scan is cancelled.
    /// </summary>
    public abstract class ScannerBase : IScanner
    {
        private const int ProgressIntervalMs = 100;

        protected virtual string ProgressSuffix => string.Empty;

        /// <summary>
        /// Scans one port. Must let OperationCanceledException propagate when
        /// <paramref name="cancellationToken"/> is cancelled, and report a
        /// timeout as a port state instead.
        /// </summary>
        protected abstract Task<PortResult> ScanPortAsync(
            IPAddress address, int port, ScanConfiguration config, CancellationToken cancellationToken);

        public async Task<ScanResult> ScanAsync(
            ScanConfiguration config,
            IProgress<ScanProgress>? progress = null,
            CancellationToken cancellationToken = default)
        {
            var address = await ResolveTargetAsync(config.TargetHost, cancellationToken);

            var result = new ScanResult
            {
                TargetHost = config.TargetHost,
                ScanStartTime = DateTime.Now
            };

            var portResults = new ConcurrentBag<PortResult>();
            var unreported = new ConcurrentQueue<PortResult>();
            var totalPorts = config.Ports.Count;
            var scannedCount = 0;
            var openCount = 0;
            var elapsed = Stopwatch.StartNew();
            long lastReportMs = -ProgressIntervalMs;
            var rateLimiter = config.RateLimitPerSecond > 0 ? new RateLimiter(config.RateLimitPerSecond) : null;

            var options = new ParallelOptions
            {
                MaxDegreeOfParallelism = Math.Max(1, config.MaxConcurrentScans),
                CancellationToken = cancellationToken
            };

            try
            {
                await Parallel.ForEachAsync(config.Ports, options, async (port, token) =>
                {
                    if (rateLimiter != null)
                    {
                        await rateLimiter.WaitAsync(token);
                    }

                    var portResult = await ScanPortAsync(address, port, config, token);
                    portResults.Add(portResult);
                    if (progress != null)
                    {
                        // Enqueued before the count goes up, so the final report drains everything.
                        unreported.Enqueue(portResult);
                    }

                    var scanned = Interlocked.Increment(ref scannedCount);
                    var open = portResult.State == PortState.Open
                        ? Interlocked.Increment(ref openCount)
                        : Volatile.Read(ref openCount);

                    if (progress == null) return;

                    // Throttle progress updates so the UI thread is not flooded.
                    var nowMs = elapsed.ElapsedMilliseconds;
                    var last = Interlocked.Read(ref lastReportMs);
                    var isLast = scanned == totalPorts;
                    if (!isLast && (nowMs - last < ProgressIntervalMs ||
                                    Interlocked.CompareExchange(ref lastReportMs, nowMs, last) != last))
                    {
                        return;
                    }

                    var newResults = new List<PortResult>();
                    while (unreported.TryDequeue(out var pending))
                    {
                        newResults.Add(pending);
                    }

                    progress.Report(new ScanProgress
                    {
                        NewResults = newResults,
                        PortsScanned = scanned,
                        TotalPorts = totalPorts,
                        OpenPortsFound = open,
                        CurrentPort = $"{config.TargetHost}:{port}{ProgressSuffix}",
                        PortsPerSecond = PerSecond(scanned, elapsed.Elapsed)
                    });
                });
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                // Keep what finished; the caller sees WasCancelled.
                result.WasCancelled = true;
            }

            elapsed.Stop();
            result.ScanEndTime = DateTime.Now;
            result.PortResults = portResults.OrderBy(p => p.Port).ToList();
            result.Statistics = new ScanStatistics
            {
                TotalPorts = totalPorts,
                OpenPorts = result.PortResults.Count(p => p.State == PortState.Open),
                ClosedPorts = result.PortResults.Count(p => p.State == PortState.Closed),
                FilteredPorts = result.PortResults.Count(p => p.State is PortState.Filtered or PortState.OpenFiltered),
                PortsPerSecond = PerSecond(result.PortResults.Count, elapsed.Elapsed)
            };

            return result;
        }

        private static double PerSecond(int count, TimeSpan elapsed) =>
            elapsed.TotalSeconds > 0 ? count / elapsed.TotalSeconds : 0;

        /// <summary>
        /// Resolves the target once, instead of a DNS lookup per port.
        /// Prefers IPv4 when the name has both kinds of address.
        /// </summary>
        private static async Task<IPAddress> ResolveTargetAsync(string host, CancellationToken cancellationToken)
        {
            var trimmed = host.Trim().Trim('[', ']');
            if (IPAddress.TryParse(trimmed, out var literal))
            {
                return literal;
            }

            IPAddress[] addresses;
            try
            {
                addresses = await Dns.GetHostAddressesAsync(trimmed, cancellationToken);
            }
            catch (SocketException ex)
            {
                throw new ArgumentException($"Could not resolve host '{host}': {ex.Message}", ex);
            }

            return addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
                   ?? addresses.FirstOrDefault()
                   ?? throw new ArgumentException($"Host '{host}' has no addresses.");
        }

        /// <summary>Spaces port starts evenly so at most N begin per second.</summary>
        private sealed class RateLimiter
        {
            private readonly long _intervalTicks;
            private readonly Stopwatch _clock = Stopwatch.StartNew();
            private long _nextSlotTicks;

            public RateLimiter(int perSecond)
            {
                _intervalTicks = Stopwatch.Frequency / perSecond;
            }

            public Task WaitAsync(CancellationToken cancellationToken)
            {
                var now = _clock.ElapsedTicks;
                long slot;
                long current;
                do
                {
                    current = Interlocked.Read(ref _nextSlotTicks);
                    slot = Math.Max(current, now);
                } while (Interlocked.CompareExchange(ref _nextSlotTicks, slot + _intervalTicks, current) != current);

                var waitTicks = slot - now;
                return waitTicks <= 0
                    ? Task.CompletedTask
                    : Task.Delay(TimeSpan.FromSeconds((double)waitTicks / Stopwatch.Frequency), cancellationToken);
            }
        }
    }
}
