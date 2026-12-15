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
            DisableSynRetransmissions(client.Client);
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

        // SIO_TCP_INITIAL_RTO = _WSAIOW(IOC_VENDOR, 17)
        private const int SioTcpInitialRto = unchecked((int)0x98000011);

        // TCP_INITIAL_RTO_PARAMETERS { USHORT Rtt; UCHAR MaxSynRetransmissions; }:
        // Rtt = TCP_INITIAL_RTO_UNSPECIFIED_RTT (0xFFFF, keep the system default),
        // MaxSynRetransmissions = TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS (0xFE).
        private static readonly byte[] NoSynRetransmissions = { 0xFF, 0xFF, 0xFE, 0x00 };

        /// <summary>
        /// Windows answers a refused connect (RST) by resending the SYN twice
        /// before giving up, so every closed port takes about 2 seconds and
        /// shows as Filtered whenever the timeout is shorter than that. Turning
        /// SYN retransmission off makes a refusal fail at once. The cost: a SYN
        /// lost on the network is not retried, so on lossy links a port can
        /// show as Filtered; raise the timeout or rescan to confirm.
        /// Other systems report a refusal at once already.
        /// </summary>
        private static void DisableSynRetransmissions(Socket socket)
        {
            if (!OperatingSystem.IsWindows()) return;

            try
            {
                socket.IOControl(SioTcpInitialRto, NoSynRetransmissions, null);
            }
            catch (SocketException)
            {
                // Not supported before Windows 10 1703: keep the default behaviour.
            }
        }
    }
}
