# Port Werks

![Version](https://img.shields.io/badge/version-1.0.0-green)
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
- **SYN Scans** - Stealth half-open scans (requires administrator privileges)
- **UDP Scans** - UDP port discovery with protocol-specific probes
- **Service Version Detection** - Identify running services and versions
- **OS Fingerprinting** - Operating system detection via TCP/IP stack analysis

### Performance Features
- **Async/Concurrent Scanning** - High-performance multi-threaded architecture
- **Configurable Worker Pools** - 50 to 500+ concurrent threads
- **Rate Limiting** - Avoid detection and reduce network strain
- **Adaptive Timing** - Configurable timeout values (1s, 2s, 5s)

### Output & Reporting
- **JSON Export** - Machine-readable structured data
- **XML Export** - Industry-standard format
- **CSV Export** - Spreadsheet-compatible results
- **HTML Reports** - Professional, styled reports with security findings

### Advanced Capabilities
- **Port Range Specifications** - Single ports, ranges, or preset lists (Top 20, Top 100, Full)
- **Host Discovery** - Ping sweeps for network reconnaissance
- **Script Engine** - Extensible custom check system
  - HTTP header analysis
  - SSL/TLS information gathering
  - SMTP command testing
- **Vulnerability Hints** - Database of common service vulnerabilities
- **Real-time Progress** - Live scanning statistics and console output

### User Interface
- **Hardware Aesthetic** - Industrial appliance-inspired design
- **LED Status Indicators** - Visual system status
- **Real-time Statistics** - Live scan metrics
- **Console Output** - Detailed operation logging

## System Requirements

- **Operating System**: Windows 10/11 or Linux with .NET 8.0
- **.NET Runtime**: .NET 8.0 SDK or later
- **Privileges**: Administrator/root for SYN scans (optional)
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

Download the latest release from the Releases page.

```bash
# Windows
PortWerks.exe

# Linux (requires .NET runtime)
dotnet PortWerks.dll
```

## Usage

### Basic Scanning

1. **Enter Target**: Input IP address or hostname (e.g., `192.168.1.1`)
2. **Specify Ports**:
   - Individual: `80,443,22`
   - Ranges: `1-1000`
   - Presets: Select "Top 20" or "Top 100" from dropdown
3. **Choose Scan Type**: TCP Connect, SYN Scan, or UDP Scan
4. **Configure Options**:
   - Concurrency: 50-500 threads
   - Timeout: 1000-5000 ms
   - Enable service detection, OS fingerprinting, version detection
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
Technique: SYN Scan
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
   - Vulnerability hints
   - Timing statistics

## Architecture

```
Port-Werks/
├── src/
│   ├── PortWerks.Core/          # Core scanning engine
│   │   ├── Models/              # Data models
│   │   ├── Scanners/            # Scan implementations
│   │   ├── Export/              # Export formats
│   │   ├── Scripting/           # Script engine
│   │   └── Utilities/           # Helper classes
│   └── PortWerks/               # WPF UI application
│       ├── MainWindow.xaml      # UI layout
│       └── MainWindow.xaml.cs   # UI logic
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
- SYN scans are less detectable than full TCP connects
- Slower scan rates reduce detection probability
- Fragmentation and timing options available in configuration

## Development

### Building from Source

```bash
dotnet restore
dotnet build
```

### Running Tests

```bash
dotnet test
```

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
    public async Task<ScriptResult> ExecuteAsync(string host, int port)
    {
        var result = new ScriptResult { Success = true };
        // Your custom logic here
        return result;
    }
}

// Register in ScriptEngine
scriptEngine.RegisterScript("my-check", new MyCustomScript());
```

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

- SYN scanning on Windows requires WinPcap/Npcap for raw socket access
- UDP scanning cannot definitively determine open vs. filtered states
- OS fingerprinting accuracy depends on target responsiveness
- Some services may not respond to generic probes
- IPv6 support requires additional implementation

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Disclaimer

THIS SOFTWARE IS PROVIDED "AS IS" WITHOUT WARRANTY OF ANY KIND. THE AUTHORS ARE NOT RESPONSIBLE FOR ANY MISUSE OF THIS TOOL. USE AT YOUR OWN RISK AND ONLY ON SYSTEMS YOU ARE AUTHORIZED TO TEST.

---

**Remember**: With great power comes great responsibility. Use Port Werks ethically and legally.
