using System.Text;

namespace PortWerks.Core.Scanners
{
    internal static class BannerText
    {
        private const int MaxLength = 1024;

        /// <summary>
        /// Turns raw bytes from a remote service into display text: printable
        /// ASCII and line breaks are kept, anything else becomes '.'.
        /// </summary>
        public static string FromBytes(byte[] buffer, int count)
        {
            var length = count < MaxLength ? count : MaxLength;
            var sb = new StringBuilder(length);
            for (var i = 0; i < length; i++)
            {
                var b = buffer[i];
                sb.Append(b is >= 0x20 and < 0x7F or (byte)'\n' or (byte)'\r' or (byte)'\t' ? (char)b : '.');
            }

            return sb.ToString().Trim();
        }
    }
}
