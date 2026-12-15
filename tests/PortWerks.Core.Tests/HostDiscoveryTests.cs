using PortWerks.Core.Utilities;
using Xunit;

namespace PortWerks.Core.Tests;

public class HostDiscoveryTests
{
    [Fact]
    public void Cidr24SkipsNetworkAndBroadcast()
    {
        var hosts = HostDiscovery.ExpandTargets("192.168.1.77/24");
        Assert.Equal(254, hosts.Count);
        Assert.Equal("192.168.1.1", hosts[0].ToString());
        Assert.Equal("192.168.1.254", hosts[^1].ToString());
    }

    [Fact]
    public void Cidr32And31KeepAllAddresses()
    {
        Assert.Single(HostDiscovery.ExpandTargets("10.0.0.5/32"));
        Assert.Equal(2, HostDiscovery.ExpandTargets("10.0.0.4/31").Count);
    }

    [Fact]
    public void Cidr16()
    {
        Assert.Equal(65534, HostDiscovery.ExpandTargets("10.1.0.0/16").Count);
    }

    [Fact]
    public void ShortRangeEndingAt255Terminates()
    {
        var hosts = HostDiscovery.ExpandTargets("192.168.1.250-255");
        Assert.Equal(6, hosts.Count);
        Assert.Equal("192.168.1.255", hosts[^1].ToString());
    }

    [Fact]
    public void FullRangeAcrossOctets()
    {
        var hosts = HostDiscovery.ExpandTargets("10.0.0.254-10.0.1.1");
        Assert.Equal(new[] { "10.0.0.254", "10.0.0.255", "10.0.1.0", "10.0.1.1" }, hosts.Select(h => h.ToString()));
    }

    [Theory]
    [InlineData("10.0.0.0/8")]
    [InlineData("10.0.0.0/33")]
    [InlineData("10.0.0.9-10.0.0.1")]
    [InlineData("not-an-ip")]
    [InlineData("::1")]
    [InlineData("")]
    public void RejectsBadSpecs(string spec)
    {
        Assert.Throws<ArgumentException>(() => HostDiscovery.ExpandTargets(spec));
    }
}
