using System.Text.Json;
using System.Xml.Linq;
using PortWerks.Core.Export;
using PortWerks.Core.Models;
using Xunit;

namespace PortWerks.Core.Tests;

public class ExporterTests
{
    private static ScanResult Sample() => new()
    {
        TargetHost = "<b>x</b>",
        OperatingSystem = "<script>",
        ScanStartTime = new DateTime(2026, 1, 1, 10, 0, 0),
        ScanEndTime = new DateTime(2026, 1, 1, 10, 0, 2),
        PortResults =
        {
            new PortResult
            {
                Port = 80, State = PortState.OpenFiltered, Protocol = Protocol.TCP, ServiceName = "<svc>",
                Banner = "=HYPERLINK(\"x\")\u0001", ResponseTime = TimeSpan.FromMilliseconds(12.5),
                ScriptFindings = { "http-headers: <found>" }, VulnerabilityHints = { "hint" }
            }
        }
    };

    [Fact]
    public async Task CsvNeutralisesFormulas()
    {
        var csv = await new CsvExporter().ExportAsync(Sample());
        Assert.Contains("\"'=HYPERLINK(\"\"x\"\")", csv);
        Assert.Contains("Script Findings,Suggested Checks", csv);
    }

    [Fact]
    public async Task HtmlEscapesEverything()
    {
        var html = await new HtmlExporter().ExportAsync(Sample());
        Assert.DoesNotContain("<b>x</b>", html);
        Assert.DoesNotContain("<script>", html);
        Assert.DoesNotContain("<svc>", html);
        Assert.DoesNotContain("<found>", html);
        Assert.Contains("class='filtered'", html);
    }

    [Fact]
    public async Task XmlKeepsTimingsAndParses()
    {
        var xml = await new XmlExporter().ExportAsync(Sample());
        var doc = XDocument.Parse(xml);
        Assert.Equal("12.50", doc.Root!.Element("PortResults")!.Element("PortResult")!.Element("ResponseTimeMs")!.Value);
        Assert.Equal("2.00", doc.Root.Element("DurationSeconds")!.Value);
        Assert.Equal("http-headers: <found>", doc.Descendants("Finding").Single().Value);
    }

    [Fact]
    public async Task JsonUsesEnumNames()
    {
        var json = await new JsonExporter().ExportAsync(Sample());
        using var doc = JsonDocument.Parse(json);
        var port = doc.RootElement.GetProperty("PortResults")[0];
        Assert.Equal("OpenFiltered", port.GetProperty("State").GetString());
        Assert.Equal(12.5, port.GetProperty("ResponseTimeMs").GetDouble());
    }
}
