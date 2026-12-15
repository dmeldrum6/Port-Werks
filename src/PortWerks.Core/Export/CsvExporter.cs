using System.Globalization;
using System.Text;
using System.Threading.Tasks;
using PortWerks.Core.Models;

namespace PortWerks.Core.Export
{
    public class CsvExporter : IExporter
    {
        public string FileExtension => ".csv";

        public Task<string> ExportAsync(ScanResult result)
        {
            var sb = new StringBuilder();

            // Header
            sb.AppendLine("Port,State,Protocol,Service,Version,Response Time (ms),Banner,Script Findings,Suggested Checks");

            // Data rows
            foreach (var port in result.PortResults)
            {
                sb.Append(port.Port.ToString(CultureInfo.InvariantCulture)).Append(',')
                  .Append(port.State).Append(',')
                  .Append(port.Protocol).Append(',')
                  .Append(Field(port.ServiceName)).Append(',')
                  .Append(Field(port.ServiceVersion)).Append(',')
                  .Append(port.ResponseTime.TotalMilliseconds.ToString("F2", CultureInfo.InvariantCulture)).Append(',')
                  .Append(Field(port.Banner)).Append(',')
                  .Append(Field(string.Join("; ", port.ScriptFindings))).Append(',')
                  .Append(Field(string.Join("; ", port.VulnerabilityHints)))
                  .AppendLine();
            }

            return Task.FromResult(sb.ToString());
        }

        /// <summary>
        /// Quotes a text field. Banners and versions come from the scanned
        /// host, so a value starting with = + - @ (or tab/CR) is prefixed with
        /// ' to stop Excel and similar tools running it as a formula.
        /// </summary>
        internal static string Field(string? value)
        {
            if (string.IsNullOrEmpty(value)) return "\"\"";

            value = value.Replace("\r", "").Replace("\n", " ");
            if (value[0] is '=' or '+' or '-' or '@' or '\t' or '\r')
            {
                value = "'" + value;
            }

            return "\"" + value.Replace("\"", "\"\"") + "\"";
        }
    }
}
