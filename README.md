# Port Werks

![Version](https://img.shields.io/badge/version-2.0.0-green)
![.NET](https://img.shields.io/badge/.NET-8.0-blue)
![License](https://img.shields.io/badge/license-MIT-blue)

**Port Werks** is an open-source port scanner designed for authorized red team security testing and penetration testing operations. Built with C# and WPF, it features a hardware-aesthetic interface and comprehensive scanning capabilities.

## ⚠️ IMPORTANT LEGAL NOTICE

**THIS TOOL IS FOR AUTHORIZED SECURITY TESTING ONLY**

- Only use Port Werks on networks and systems you own or have explicit written permission to test
- Unauthorized port scanning may be illegal in your jurisdiction
- Users are solely responsible for compliance with all applicable laws and regulations
- The authors assume no liability for misuse of this software

<img width="1372" height="795" alt="image" src="https://github.com/user-attachments/assets/04c2bc9a-41be-4e55-a7ab-48b441f91e0c" />

## Features

### Scanning Techniques
- **TCP Connect Scans** - Full three-way handshake for reliable detection
- **UDP Scans** - UDP port discovery with protocol-specific probes
- **Service Version Detection** - Identify running services and versions
- **OS Guess** - Rough operating-system hint from the TTL of a ping reply (not full fingerprinting)

### Performance Features
- **Async/Concurrent Scanning** - High-performance multi-threaded architecture
- **Configurable Worker Pools** - 50 to 500+ concurrent threads
- **Rate Limiting** - Cap new probes per second (10 to 1000/s) to reduce network strain
- **Adaptive Timing** - Configurable timeout values (1s, 2s, 5s)

### Output & Reporting
- **JSON Export** - Machine-readable structured data
- **XML Export** - Industry-standard format
- **CSV Export** - Spreadsheet-compatible results
- **HTML Reports** - Styled reports with script findings and suggested checks

### Advanced Capabilities
- **Port Range Specifications** - Single ports, ranges, or preset lists (Top 20, Top 100, Full)
- **Host Discovery** - DISCOVER button ping-sweeps an address, CIDR block (/16 to /32) or range and lists the hosts that answer
- **Scripts** - "Run Scripts" probes matching open TCP ports after the scan:
  - `http-headers`: missing security headers, server version disclosure
  - `ssl-info`: negotiated TLS version and cipher, certificate expiry, name mismatch, self-signed or untrusted chain, weak key or signature
  - `smtp-commands`: VRFY/EXPN user enumeration
- **Suggested Checks** - Generic checks worth doing for each detected service (not verified findings)
- **Real-time Progress** - Open ports appear as they are found, with live statistics and console output

### User Interface
- **Hardware Aesthetic** - Industrial appliance-inspired design
- **LED Status Indicators** - Visual system status
- **Real-time Statistics** - Live scan metrics
- **Console Output** - Detailed operation logging

## System Requirements

- **Operating System**: Windows 10/11 or Linux with .NET 8.0
- **.NET Runtime**: .NET 8.0 SDK or later
- **Privileges**: None required (no raw-socket scan types yet)
- **Memory**: 512 MB RAM minimum
- **Disk Space**: 100 MB

## Installation

### From Source

```bash
# Clone the repository
git clone https://github.com/yourusername/Port-Werks.git
cd Port-Werks

# Build the solution
dotnet build PortWerks.sln --configuration Release

# Run the application
dotnet run --project src/PortWerks/PortWerks.csproj
```

### Binary Release

Download the latest release from the Releases page and run `PortWerks.exe` (Windows only: the UI is WPF).
Build output is not committed to the repository.

## Usage

### Basic Scanning

1. **Enter Target**: Input IP address or hostname (e.g., `192.168.1.1`)
2. **Specify Ports**:
   - Individual: `80,443,22`
   - Ranges: `1-1000`
   - Presets: Select "Top 20" or "Top 100" from dropdown
3. **Choose Scan Type**: TCP Connect or UDP Scan
4. **Configure Options**:
   - Concurrency: 50-500 threads
   - Timeout: 1000-5000 ms
   - Rate limit: unlimited or 10-1000 probes per second
   - Enable service detection, version detection, OS guess, scripts
5. **Click "START SCAN"**

### Example Scans

#### Quick Web Server Check
```
Target: example.com
Ports: 80,443,8080,8443
Technique: TCP Connect
Concurrency: 100 threads
Options: Service Detection ✓, Version Detection ✓
```

#### Comprehensive Network Audit
```
Target: 192.168.1.100
Ports: Top 100 Ports
Technique: TCP Connect
Concurrency: 200 threads
Options: All enabled ✓
```

#### UDP Service Discovery
```
Target: 10.0.0.1
Ports: 53,161,123,500
Technique: UDP Scan
Concurrency: 50 threads
Options: Service Detection ✓
```

### Exporting Results

After a scan completes:
1. Click desired export format (JSON, XML, CSV, HTML)
2. Choose save location
3. Results include:
   - Port states (Open, Closed, Filtered)
   - Service identification
   - Version information
   - Script findings and suggested checks
   - Timing statistics (and whether the scan was cancelled part-way)

## Architecture

```
Port-Werks/
├── src/
│   ├── PortWerks.Core/          # Core scanning engine
│   │   ├── Models/              # Data models
│   │   ├── Scanners/            # Scan implementations
│   │   ├── Export/              # Export formats
│   │   ├── Scripting/           # Script engine
│   │   └── Utilities/           # Port parsing, host discovery
│   └── PortWerks/               # WPF UI application
│       ├── MainWindow.xaml      # UI layout
│       └── MainWindow.xaml.cs   # UI logic
├── tests/
│   └── PortWerks.Core.Tests/    # xUnit tests (run on Windows and Linux)
└── PortWerks.sln                # Solution file
```

## Security Considerations

### Defensive Measures
- Port scanning is easily detected by IDS/IPS systems
- Firewall rules may block or throttle scan traffic
- Some networks employ honeypots that flag scanning activity

### Best Practices
- Always obtain written authorization before scanning
- Use rate limiting to minimize network impact
- Schedule scans during approved maintenance windows
- Document all scanning activities
- Report findings through proper channels

### Stealth Considerations
- TCP Connect completes the full handshake and is logged by most targets; there is no half-open (SYN) scan yet
- Slower scan rates reduce detection probability

## Development

### Building from Source

```bash
dotnet restore
dotnet build
```

### Running Tests

```bash
dotnet test tests/PortWerks.Core.Tests
```

The tests start small loopback servers (HTTP, SMTP, TLS, UDP) and need no network access.
CI builds the solution and runs the tests on Windows for every pull request.

The WPF app can also be compiled on Linux (not run) with `dotnet build -p:EnableWindowsTargeting=true`.

### Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## Extending Port Werks

### Custom Scripts

Implement the `IPortScript` interface to create custom port checks:

```csharp
public class MyCustomScript : IPortScript
{
    public async Task<ScriptResult> ExecuteAsync(string host, int port, CancellationToken cancellationToken)
    {
        var result = new ScriptResult { Success = true };
        // Your custom logic here
        return result;
    }
}

// Register in ScriptEngine
scriptEngine.RegisterScript("my-check", new MyCustomScript());
```

`ScriptEngine.ExecuteScriptAsync` applies a timeout (10 seconds by default) and turns exceptions into a failed `ScriptResult`.
To run a script automatically after scans, add a rule for it in `ScriptEngine.ScriptsFor`.

### Custom Exporters

Implement `IExporter` for additional output formats:

```csharp
public class MyExporter : IExporter
{
    public string FileExtension => ".myformat";
    public async Task<string> ExportAsync(ScanResult result)
    {
        // Format conversion logic
        return formattedOutput;
    }
}
```

## Known Limitations

- No SYN (half-open) scan yet: it needs raw packet access (e.g. Npcap/SharpPcap) and is not implemented
- UDP scanning cannot definitively determine open vs. filtered states
- On Windows, TCP scans send each SYN once (no retransmission) so closed ports are reported instantly; on a lossy network a port can show as Filtered, so raise the timeout or rescan to confirm
- The OS guess only reads the ping TTL; hosts that block ping give no answer
- Host discovery uses ping only, so hosts that block ICMP echo are not listed
- Scans one target at a time: discover hosts first, then scan each
- `ssl-info` sees only the TLS version this machine and the server agree on; use testssl.sh for a full protocol and cipher audit
- Some services may not respond to generic probes
- IPv6 support requires additional implementation

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Disclaimer

THIS SOFTWARE IS PROVIDED "AS IS" WITHOUT WARRANTY OF ANY KIND. THE AUTHORS ARE NOT RESPONSIBLE FOR ANY MISUSE OF THIS TOOL. USE AT YOUR OWN RISK AND ONLY ON SYSTEMS YOU ARE AUTHORIZED TO TEST.

---

**Remember**: With great power comes great responsibility. Use Port Werks ethically and legally.
