using System;
using System.Collections;
using System.Globalization;
using System.Linq;
using System.Windows.Data;

namespace PortWerks
{
    /// <summary>Shows a list of strings in one grid cell, separated by "; ".</summary>
    public sealed class ListJoinConverter : IValueConverter
    {
        public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
            value is IEnumerable items and not string
                ? string.Join("; ", items.Cast<object>())
                : value ?? string.Empty;

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
            throw new NotSupportedException();
    }
}
