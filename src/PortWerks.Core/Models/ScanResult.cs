using System;
using System.Collections.Generic;

namespace PortWerks.Core.Models
{
    public class ScanResult
    {
        public string TargetHost { get; set; } = string.Empty;
        public DateTime ScanStartTime { get; set; }
        public DateTime ScanEndTime { get; set; }
        public TimeSpan Duration => ScanEndTime - ScanStartTime;
        public List<PortResult> PortResults { get; set; } = new();
        public string? OperatingSystem { get; set; }
        public ScanStatistics Statistics { get; set; } = new();

        /// <summary>
        /// True when the scan was stopped before every port was scanned;
        /// PortResults then holds only the ports that finished.
        /// </summary>
        public bool WasCancelled { get; set; }
    }

    public class PortResult
    {
        public int Port { get; set; }
        public PortState State { get; set; }
        public Protocol Protocol { get; set; }
        public string? ServiceName { get; set; }
        public string? ServiceVersion { get; set; }
        public string? Banner { get; set; }
        public TimeSpan ResponseTime { get; set; }
        public double ResponseTimeMs => ResponseTime.TotalMilliseconds;
        /// <summary>
        /// Generic checks worth doing for this kind of service, chosen from the
        /// service name alone. Suggestions, not verified findings.
        /// </summary>
        public List<string> VulnerabilityHints { get; set; } = new();

        /// <summary>Findings from scripts that actually probed this port, as "script: finding".</summary>
        public List<string> ScriptFindings { get; set; } = new();
    }

    public enum PortState
    {
        Open,
        Closed,
        Filtered,
        OpenFiltered,
        Unknown
    }

    public enum Protocol
    {
        TCP,
        UDP
    }

    public class ScanStatistics
    {
        public int TotalPorts { get; set; }
        public int OpenPorts { get; set; }
        public int ClosedPorts { get; set; }
        /// <summary>Filtered plus open|filtered ports.</summary>
        public int FilteredPorts { get; set; }
        public double PortsPerSecond { get; set; }
    }
}
