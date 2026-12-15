using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using PortWerks.Core.Models;

namespace PortWerks.Core.Scanners
{
    public class UdpScanner : ScannerBase
    {
        private static readonly Dictionary<int, byte[]> UdpProbes = new()
        {
            // DNS: standard query (RD set) for the root NS records.
            {
                53, new byte[]
                {
                    0x50, 0x57, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // header, 1 question
                    0x00,                                                                   // QNAME: root
                    0x00, 0x02, 0x00, 0x01                                                  // QTYPE NS, QCLASS IN
                }
            },
            // NTP: a full 48-byte client request (LI 0, version 3, mode 3).
            { 123, NtpRequest() },
            // SNMP v1 GetRequest, community "public", for sysDescr.0 (1.3.6.1.2.1.1.1.0).
            {
                161, new byte[]
                {
                    0x30, 0x29,                                           // SEQUENCE, 41 bytes
                    0x02, 0x01, 0x00,                                     // version: 1
                    0x04, 0x06, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63,       // community: "public"
                    0xa0, 0x1c,                                           // GetRequest PDU, 28 bytes
                    0x02, 0x04, 0x50, 0x57, 0x45, 0x52,                   // request-id
                    0x02, 0x01, 0x00,                                     // error-status
                    0x02, 0x01, 0x00,                                     // error-index
                    0x30, 0x0e, 0x30, 0x0c,                               // varbind list / varbind
                    0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, // OID
                    0x05, 0x00                                            // NULL
                }
            }
        };

        private static readonly byte[] DefaultProbe = Encoding.ASCII.GetBytes("PortWerks");

        protected override string ProgressSuffix => " (UDP)";

        private static byte[] NtpRequest()
        {
            var packet = new byte[48];
            packet[0] = 0x1B;
            return packet;
        }

        protected override async Task<PortResult> ScanPortAsync(
            IPAddress address, int port, ScanConfiguration config, CancellationToken cancellationToken)
        {
            var result = new PortResult
            {
                Port = port,
                Protocol = Protocol.UDP
            };

            var stopwatch = Stopwatch.StartNew();

            try
            {
                using var client = new UdpClient(address.AddressFamily);
                client.Connect(new IPEndPoint(address, port));

                var probe = UdpProbes.TryGetValue(port, out var customProbe) ? customProbe : DefaultProbe;
                await client.SendAsync(probe, cancellationToken);

                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeout.CancelAfter(config.TimeoutMs);

                var response = await client.ReceiveAsync(timeout.Token);
                result.State = PortState.Open;
                result.ResponseTime = stopwatch.Elapsed;

                if (response.Buffer.Length > 0)
                {
                    result.Banner = BannerText.FromBytes(response.Buffer, response.Buffer.Length);
                }
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                // No reply within the timeout: open, or a firewall dropped it.
                result.State = PortState.OpenFiltered;
            }
            catch (SocketException ex)
            {
                // ICMP port unreachable surfaces as ConnectionReset on Windows
                // and ConnectionRefused on Linux.
                result.State = ex.SocketErrorCode is SocketError.ConnectionReset or SocketError.ConnectionRefused
                    ? PortState.Closed
                    : PortState.OpenFiltered;
            }

            return result;
        }
    }
}
