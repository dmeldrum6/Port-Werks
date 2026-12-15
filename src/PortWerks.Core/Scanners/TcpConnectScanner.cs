using System;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using PortWerks.Core.Models;

namespace PortWerks.Core.Scanners
{
    public class TcpConnectScanner : ScannerBase
    {
        private readonly ServiceDetector _serviceDetector = new();

        protected override async Task<PortResult> ScanPortAsync(
            IPAddress address, int port, ScanConfiguration config, CancellationToken cancellationToken)
        {
            var result = new PortResult
            {
                Port = port,
                Protocol = Protocol.TCP
            };

            var stopwatch = Stopwatch.StartNew();

            using var client = new TcpClient(address.AddressFamily);
            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeout.CancelAfter(config.TimeoutMs);

                await client.ConnectAsync(address, port, timeout.Token);

                result.State = PortState.Open;
                result.ResponseTime = stopwatch.Elapsed;
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                // Our own timeout fired, not the user's cancel: no answer at all.
                result.State = PortState.Filtered;
                return result;
            }
            catch (SocketException ex)
            {
                result.State = ex.SocketErrorCode switch
                {
                    SocketError.ConnectionRefused => PortState.Closed,
                    SocketError.TimedOut => PortState.Filtered,
                    SocketError.HostUnreachable => PortState.Filtered,
                    SocketError.NetworkUnreachable => PortState.Filtered,
                    _ => PortState.Unknown
                };
                return result;
            }

            if (config.EnableServiceDetection)
            {
                var serviceInfo = await _serviceDetector.DetectServiceAsync(
                    client, port, config.EnableVersionDetection, cancellationToken);
                result.ServiceName = serviceInfo.ServiceName;
                result.ServiceVersion = serviceInfo.Version;
                result.Banner = serviceInfo.Banner;
                result.VulnerabilityHints = serviceInfo.VulnerabilityHints;
            }

            return result;
        }
    }
}
