using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Tasks;
using PortWerks.Core.Models;

namespace PortWerks.Core.Export
{
    public class JsonExporter : IExporter
    {
        private static readonly JsonSerializerOptions Options = new()
        {
            WriteIndented = true,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
            Converters = { new JsonStringEnumConverter() }
        };

        public string FileExtension => ".json";

        public Task<string> ExportAsync(ScanResult result)
        {
            return Task.FromResult(JsonSerializer.Serialize(result, Options));
        }
    }
}
