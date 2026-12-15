using System;
using System.Collections.Generic;
using System.Linq;

namespace PortWerks.Core.Utilities
{
    public sealed class PortParseResult
    {
        public List<int> Ports { get; } = new();
        public List<string> Errors { get; } = new();
    }

    /// <summary>
    /// Parses port lists such as "22,80,443", "1-1024" or "8000-8100, 9000".
    /// Reversed ranges ("100-1") are accepted; anything unusable is reported
    /// in Errors instead of being dropped silently.
    /// </summary>
    public static class PortParser
    {
        public const int MinPort = 1;
        public const int MaxPort = 65535;

        public static PortParseResult Parse(string? input)
        {
            var result = new PortParseResult();
            var ports = new HashSet<int>();

            foreach (var raw in (input ?? string.Empty).Split(new[] { ',', ';', ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                var part = raw.Trim();
                var dash = part.IndexOf('-');

                if (dash < 0)
                {
                    if (int.TryParse(part, out var port) && IsValid(port))
                        ports.Add(port);
                    else
                        result.Errors.Add($"'{part}' is not a port number between {MinPort} and {MaxPort}");
                    continue;
                }

                if (!int.TryParse(part[..dash], out var start) || !int.TryParse(part[(dash + 1)..], out var end))
                {
                    result.Errors.Add($"'{part}' is not a valid range (expected e.g. 1-1024)");
                    continue;
                }

                if (start > end)
                {
                    (start, end) = (end, start);
                }

                if (!IsValid(start) || !IsValid(end))
                {
                    result.Errors.Add($"'{part}' goes outside {MinPort}-{MaxPort}");
                    continue;
                }

                for (var p = start; p <= end; p++)
                {
                    ports.Add(p);
                }
            }

            result.Ports.AddRange(ports.OrderBy(p => p));
            return result;
        }

        private static bool IsValid(int port) => port is >= MinPort and <= MaxPort;
    }
}
