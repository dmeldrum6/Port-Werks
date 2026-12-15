using PortWerks.Core.Utilities;
using Xunit;

namespace PortWerks.Core.Tests;

public class PortParserTests
{
    [Fact]
    public void ParsesListsAndRanges()
    {
        var r = PortParser.Parse("443, 22,80-82; 22");
        Assert.Empty(r.Errors);
        Assert.Equal(new[] { 22, 80, 81, 82, 443 }, r.Ports);
    }

    [Fact]
    public void AcceptsReversedRange()
    {
        Assert.Equal(new[] { 5, 6, 7 }, PortParser.Parse("7-5").Ports);
    }

    [Theory]
    [InlineData("0")]
    [InlineData("70000")]
    [InlineData("abc")]
    [InlineData("10-x")]
    [InlineData("65000-65536")]
    public void ReportsBadInput(string input)
    {
        var r = PortParser.Parse(input);
        Assert.Empty(r.Ports);
        Assert.Single(r.Errors);
    }

    [Fact]
    public void FullRange()
    {
        Assert.Equal(65535, PortParser.Parse("1-65535").Ports.Count);
    }
}
