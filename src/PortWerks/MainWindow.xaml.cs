using System;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Media;
using Microsoft.Win32;
using PortWerks.Core.Export;
using PortWerks.Core.Interfaces;
using PortWerks.Core.Models;
using PortWerks.Core.Scanners;
using PortWerks.Core.Scripting;
using PortWerks.Core.Utilities;

namespace PortWerks
{
    public partial class MainWindow : Window
    {
        /// <summary>Older console lines are dropped past this, so long sessions stay responsive.</summary>
        private const int MaxConsoleLines = 500;

        private CancellationTokenSource? _scanCancellation;
        private ScanResult? _currentResult;

        /// <summary>Open ports, filled in while the scan runs.</summary>
        private readonly ObservableCollection<PortResult> _liveResults = new();

        public MainWindow()
        {
            InitializeComponent();
            LogConsole("Port Werks initialized. Ready for scanning operations.");
            LogConsole("WARNING: This tool is for authorized security testing only.");
        }

        private async void ScanButton_Click(object sender, RoutedEventArgs e)
        {
            if (string.IsNullOrWhiteSpace(TargetTextBox.Text))
            {
                MessageBox.Show("Please enter a target host.", "Invalid Input", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            var parsed = PortParser.Parse(PortsTextBox.Text);
            if (parsed.Errors.Count > 0)
            {
                MessageBox.Show("Please fix the port list:\n\n" + string.Join("\n", parsed.Errors.Take(10)),
                    "Invalid Ports", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            if (parsed.Ports.Count == 0)
            {
                MessageBox.Show("Please enter at least one port.", "Invalid Input", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            var ports = parsed.Ports;

            // Prepare UI
            SetBusy(true);
            _liveResults.Clear();
            ResultsDataGrid.ItemsSource = _liveResults;
            OpenPortsText.Text = ClosedPortsText.Text = FilteredPortsText.Text = "0";
            SetStatus("SCANNING", Colors.Yellow);

            _scanCancellation = new CancellationTokenSource();
            var token = _scanCancellation.Token;

            var config = new ScanConfiguration
            {
                TargetHost = TargetTextBox.Text.Trim(),
                Ports = ports,
                Technique = GetSelectedScanTechnique(),
                MaxConcurrentScans = GetConcurrencyValue(),
                TimeoutMs = GetTimeoutValue(),
                RateLimitPerSecond = GetRateLimitValue(),
                EnableServiceDetection = ServiceDetectionCheck.IsChecked == true,
                EnableOsFingerprinting = OsFingerprintCheck.IsChecked == true,
                EnableVersionDetection = VersionDetectionCheck.IsChecked == true
            };
            var runScripts = RunScriptsCheck.IsChecked == true;

            LogConsole($"Starting {config.Technique} scan of {config.TargetHost}");
            LogConsole($"Target ports: {ports.Count} ports");
            LogConsole($"Concurrency: {config.MaxConcurrentScans}" +
                       (config.RateLimitPerSecond > 0 ? $", rate limit {config.RateLimitPerSecond}/s" : string.Empty));

            try
            {
                IScanner scanner = config.Technique switch
                {
                    ScanTechnique.UdpScan => new UdpScanner(),
                    _ => new TcpConnectScanner()
                };

                var lastLoggedStep = 0;
                var scanReturned = false;
                var progress = new Progress<ScanProgress>(p =>
                {
                    // Progress<T> queues updates to the UI thread, so some can arrive
                    // after ScanAsync has returned. The final results already include
                    // them; showing them again would log stray lines after the summary.
                    if (scanReturned) return;

                    PortsScannedText.Text = $"{p.PortsScanned} / {p.TotalPorts}";
                    OpenPortsText.Text = p.OpenPortsFound.ToString();
                    ScanProgressBar.Value = p.PercentComplete;
                    ProgressText.Text = $"{p.PercentComplete:F1}%";
                    ScanSpeedText.Text = $"{p.PortsPerSecond:F0} p/s";

                    foreach (var found in p.NewResults.Where(r => r.State == PortState.Open))
                    {
                        _liveResults.Add(found);
                        LogConsole($"Open: {found.Port}/{found.Protocol} {found.ServiceName}".TrimEnd());
                    }

                    // Log once per 10% step crossed, not on every report.
                    var step = (int)(p.PercentComplete / 10);
                    if (step > lastLoggedStep)
                    {
                        lastLoggedStep = step;
                        LogConsole($"Progress: {step * 10}% - {p.PortsScanned}/{p.TotalPorts} ports scanned, {p.OpenPortsFound} open");
                    }
                });

                try
                {
                    _currentResult = await scanner.ScanAsync(config, progress, token);
                }
                finally
                {
                    scanReturned = true;
                }

                ShowFinalResults(_currentResult);

                if (_currentResult.WasCancelled)
                {
                    LogConsole($"Scan cancelled by user. Showing {_currentResult.PortResults.Count} of {_currentResult.Statistics.TotalPorts} ports.");
                    SetStatus("CANCELLED", Colors.Orange);
                    return;
                }

                if (runScripts && config.Technique == ScanTechnique.TcpConnect)
                {
                    await RunScriptsAsync(_currentResult, token);
                }

                if (config.EnableOsFingerprinting)
                {
                    LogConsole("Guessing OS from ping TTL...");
                    _currentResult.OperatingSystem = await new OsFingerprinter()
                        .DetectOperatingSystemAsync(config.TargetHost, config.TimeoutMs, token);
                    LogConsole($"OS guess: {_currentResult.OperatingSystem}");
                }

                LogConsole($"Scan complete! Duration: {_currentResult.Duration.TotalSeconds:F2}s");
                LogConsole($"Results: {_currentResult.Statistics.OpenPorts} open, " +
                          $"{_currentResult.Statistics.ClosedPorts} closed, " +
                          $"{_currentResult.Statistics.FilteredPorts} filtered");

                SetStatus("COMPLETE", Colors.Green);
            }
            catch (OperationCanceledException)
            {
                LogConsole("Scan cancelled by user.");
                SetStatus("CANCELLED", Colors.Orange);
            }
            catch (Exception ex)
            {
                LogConsole($"ERROR: {ex.Message}");
                MessageBox.Show($"Scan error: {ex.Message}", "Error", MessageBoxButton.OK, MessageBoxImage.Error);
                SetStatus("ERROR", Colors.Red);
            }
            finally
            {
                SetBusy(false);
                _scanCancellation?.Dispose();
                _scanCancellation = null;
            }
        }

        private void ShowFinalResults(ScanResult result)
        {
            ResultsDataGrid.ItemsSource = result.PortResults;
            PortsScannedText.Text = $"{result.PortResults.Count} / {result.Statistics.TotalPorts}";
            OpenPortsText.Text = result.Statistics.OpenPorts.ToString();
            ClosedPortsText.Text = result.Statistics.ClosedPorts.ToString();
            FilteredPortsText.Text = result.Statistics.FilteredPorts.ToString();

            // Set from the final result: the last progress update may have been dropped.
            var percent = result.Statistics.TotalPorts > 0
                ? result.PortResults.Count * 100.0 / result.Statistics.TotalPorts
                : 100;
            ScanProgressBar.Value = percent;
            ProgressText.Text = $"{percent:F1}%";
            ScanSpeedText.Text = $"{result.Statistics.PortsPerSecond:F0} p/s";
        }

        private async Task RunScriptsAsync(ScanResult result, CancellationToken token)
        {
            var applicable = result.PortResults.Sum(p => ScriptEngine.ScriptsFor(p).Count);
            if (applicable == 0)
            {
                LogConsole("Scripts: no open ports with a matching script.");
                return;
            }

            LogConsole($"Running {applicable} script(s) on open ports...");
            await new ScriptEngine().RunApplicableScriptsAsync(result, cancellationToken: token);

            foreach (var port in result.PortResults.Where(p => p.ScriptFindings.Count > 0))
            {
                foreach (var finding in port.ScriptFindings)
                {
                    LogConsole($"  {port.Port}: {finding}");
                }
            }

            // ScriptFindings is a plain list, so ask the grid to re-read it.
            ResultsDataGrid.Items.Refresh();
        }

        private async void DiscoverButton_Click(object sender, RoutedEventArgs e)
        {
            var spec = TargetTextBox.Text.Trim();
            int hostCount;
            try
            {
                hostCount = HostDiscovery.ExpandTargets(spec).Count;
            }
            catch (ArgumentException ex)
            {
                MessageBox.Show(ex.Message, "Invalid Target", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            SetBusy(true);
            SetStatus("DISCOVERING", Colors.Yellow);
            _scanCancellation = new CancellationTokenSource();
            LogConsole($"Ping sweep of {spec} ({hostCount} addresses)...");

            try
            {
                var sweepReturned = false;
                var progress = new Progress<int>(done =>
                {
                    if (sweepReturned) return; // late update; see the scan's progress handler
                    ScanProgressBar.Value = done * 100.0 / hostCount;
                    ProgressText.Text = $"{done} / {hostCount} hosts";
                });

                var alive = await new HostDiscovery().PingSweepAsync(
                    spec, GetTimeoutValue(), progress: progress, cancellationToken: _scanCancellation.Token);
                sweepReturned = true;

                LogConsole($"Discovery complete: {alive.Count} host(s) answered ping.");
                foreach (var host in alive)
                {
                    LogConsole($"  Host up: {host}");
                }

                if (alive.Count == 0)
                {
                    LogConsole("No replies. Hosts that block ICMP echo can still be up.");
                }
                else if (hostCount > 1)
                {
                    LogConsole("Enter one of these addresses as the target to scan it.");
                }

                SetStatus("COMPLETE", Colors.Green);
            }
            catch (OperationCanceledException)
            {
                LogConsole("Discovery cancelled by user.");
                SetStatus("CANCELLED", Colors.Orange);
            }
            catch (Exception ex)
            {
                LogConsole($"ERROR: {ex.Message}");
                SetStatus("ERROR", Colors.Red);
            }
            finally
            {
                SetBusy(false);
                _scanCancellation?.Dispose();
                _scanCancellation = null;
            }
        }

        private void StopButton_Click(object sender, RoutedEventArgs e)
        {
            _scanCancellation?.Cancel();
            LogConsole("Cancelling... Please wait.");
            SetStatus("CANCELLING", Colors.Orange);
            StopButton.IsEnabled = false; // Prevent multiple clicks
        }

        private void SetBusy(bool busy)
        {
            ScanButton.IsEnabled = !busy;
            DiscoverButton.IsEnabled = !busy;
            StopButton.IsEnabled = busy;
        }

        private void QuickPortsCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (PortsTextBox == null) return;

            switch (QuickPortsCombo.SelectedIndex)
            {
                case 1: // Top 20
                    PortsTextBox.Text = string.Join(",", CommonPorts.Top20);
                    break;
                case 2: // Top 100
                    PortsTextBox.Text = string.Join(",", CommonPorts.Top100);
                    break;
                case 3: // Full scan
                    PortsTextBox.Text = "1-65535";
                    break;
            }
        }

        private async void ExportJson_Click(object sender, RoutedEventArgs e)
        {
            await ExportResultsAsync(new JsonExporter());
        }

        private async void ExportXml_Click(object sender, RoutedEventArgs e)
        {
            await ExportResultsAsync(new XmlExporter());
        }

        private async void ExportCsv_Click(object sender, RoutedEventArgs e)
        {
            await ExportResultsAsync(new CsvExporter());
        }

        private async void ExportHtml_Click(object sender, RoutedEventArgs e)
        {
            await ExportResultsAsync(new HtmlExporter());
        }

        private async Task ExportResultsAsync(IExporter exporter)
        {
            if (_currentResult == null)
            {
                MessageBox.Show("No scan results to export.", "No Data", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            var dialog = new SaveFileDialog
            {
                Filter = $"{exporter.GetType().Name}|*{exporter.FileExtension}",
                FileName = $"portscan_{SafeFileNamePart(_currentResult.TargetHost)}_{DateTime.Now:yyyyMMdd_HHmmss}{exporter.FileExtension}"
            };

            if (dialog.ShowDialog() == true)
            {
                try
                {
                    var content = await exporter.ExportAsync(_currentResult);
                    await File.WriteAllTextAsync(dialog.FileName, content);
                    LogConsole($"Results exported to {dialog.FileName}");
                    MessageBox.Show($"Results exported successfully!", "Export Complete", MessageBoxButton.OK, MessageBoxImage.Information);
                }
                catch (Exception ex)
                {
                    LogConsole($"Export error: {ex.Message}");
                    MessageBox.Show($"Export failed: {ex.Message}", "Error", MessageBoxButton.OK, MessageBoxImage.Error);
                }
            }
        }

        /// <summary>Replaces characters Windows forbids in file names, such as the colons of an IPv6 address.</summary>
        private static string SafeFileNamePart(string value)
        {
            var invalid = Path.GetInvalidFileNameChars().Concat(new[] { ':', '/', '\\' }).ToHashSet();
            return new string(value.Select(c => invalid.Contains(c) ? '_' : c).ToArray());
        }

        private ScanTechnique GetSelectedScanTechnique()
        {
            return ScanTechniqueCombo.SelectedIndex switch
            {
                1 => ScanTechnique.UdpScan,
                _ => ScanTechnique.TcpConnect
            };
        }

        private int GetConcurrencyValue()
        {
            return ConcurrencyCombo.SelectedIndex switch
            {
                0 => 50,
                1 => 100,
                2 => 200,
                3 => 500,
                _ => 100
            };
        }

        private int GetTimeoutValue()
        {
            return TimeoutCombo.SelectedIndex switch
            {
                0 => 1000,
                1 => 2000,
                2 => 5000,
                _ => 2000
            };
        }

        private int GetRateLimitValue()
        {
            return RateLimitCombo.SelectedIndex switch
            {
                1 => 1000,
                2 => 500,
                3 => 100,
                4 => 10,
                _ => 0
            };
        }

        private void SetStatus(string status, Color color)
        {
            StatusText.Text = status;
            StatusText.Foreground = new SolidColorBrush(color);
            StatusLED.Fill = new SolidColorBrush(color);
        }

        private void LogConsole(string message)
        {
            // Appending inlines avoids rebuilding one ever-growing string per line.
            var inlines = ConsoleOutput.Inlines;
            if (inlines.Count > 0)
            {
                inlines.Add(new LineBreak());
            }
            inlines.Add(new Run($"[{DateTime.Now:HH:mm:ss}] {message}"));

            // Each line is a Run plus a LineBreak.
            while (inlines.Count > MaxConsoleLines * 2)
            {
                inlines.Remove(inlines.FirstInline);
            }
            if (inlines.FirstInline is LineBreak)
            {
                inlines.Remove(inlines.FirstInline);
            }

            if (ConsoleOutput.Parent is ScrollViewer scrollViewer)
            {
                scrollViewer.ScrollToEnd();
            }
        }
    }
}
