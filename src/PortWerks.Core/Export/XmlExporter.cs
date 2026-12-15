using System.Globalization;
using System.Linq;
using System.Threading.Tasks;
using System.Xml.Linq;
using PortWerks.Core.Models;

namespace PortWerks.Core.Export
{
    /// <summary>
    /// Writes the result with LINQ to XML. XmlSerializer was not used because
    /// it writes TimeSpan values as empty elements and skips read-only
    /// properties, which lost every response time and the scan duration.
    /// </summary>
    public class XmlExporter : IExporter
    {
        public string FileExtension => ".xml";

        public Task<string> ExportAsync(ScanResult result)
        {
            var stats = result.Statistics;

            var document = new XDocument(
                new XDeclaration("1.0", "utf-8", null),
                new XElement("ScanResult",
                    new XElement("TargetHost", result.TargetHost),
                    new XElement("ScanStartTime", result.ScanStartTime.ToString("o", CultureInfo.InvariantCulture)),
                    new XElement("ScanEndTime", result.ScanEndTime.ToString("o", CultureInfo.InvariantCulture)),
                    new XElement("DurationSeconds", Number(result.Duration.TotalSeconds)),
                    new XElement("WasCancelled", result.WasCancelled),
                    result.OperatingSystem == null ? null : new XElement("OperatingSystem", result.OperatingSystem),
                    new XElement("Statistics",
                        new XElement("TotalPorts", stats.TotalPorts),
                        new XElement("OpenPorts", stats.OpenPorts),
                        new XElement("ClosedPorts", stats.ClosedPorts),
                        new XElement("FilteredPorts", stats.FilteredPorts),
                        new XElement("PortsPerSecond", Number(stats.PortsPerSecond))),
                    new XElement("PortResults",
                        result.PortResults.Select(p => new XElement("PortResult",
                            new XElement("Port", p.Port),
                            new XElement("State", p.State),
                            new XElement("Protocol", p.Protocol),
                            Optional("ServiceName", p.ServiceName),
                            Optional("ServiceVersion", p.ServiceVersion),
                            Optional("Banner", p.Banner),
                            new XElement("ResponseTimeMs", Number(p.ResponseTime.TotalMilliseconds)),
                            new XElement("ScriptFindings",
                                p.ScriptFindings.Select(f => new XElement("Finding", StripInvalidXmlChars(f)))),
                            new XElement("VulnerabilityHints",
                                p.VulnerabilityHints.Select(h => new XElement("Hint", h))))))));

            return Task.FromResult(document.Declaration + "\n" + document);
        }

        private static string Number(double value) => value.ToString("F2", CultureInfo.InvariantCulture);

        private static XElement? Optional(string name, string? value) =>
            value == null ? null : new XElement(name, StripInvalidXmlChars(value));

        // Banners come from the network; XML 1.0 cannot hold most control characters.
        private static string StripInvalidXmlChars(string value) =>
            new(value.Where(XmlConvertIsValid).ToArray());

        private static bool XmlConvertIsValid(char c) => System.Xml.XmlConvert.IsXmlChar(c);
    }
}
