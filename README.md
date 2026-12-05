# Net Diagnostics 3.0

**An English/Spanish network diagnostics and encrypted DNS toolkit for iPhone and iPad, built for Scriptable.**

Troubleshoot connectivity, inspect DNS records, measure HTTP response times, compare DNS providers and generate Apple-compatible encrypted DNS configuration profiles from one dashboard.

## Download

- [Installable Scriptable package (.scriptable)](https://raw.githubusercontent.com/wend3l/Net-Diagnostics/main/Net-Diagnostics-3.0.scriptable)
- [JavaScript source (.js)](Net-Diagnostics-3.0.js)

## Features

| Tool | What it does |
| --- | --- |
| Network overview | Public IP, ISP, ASN, approximate IP location and IPv4/IPv6 checks |
| DNS lookup | A, AAAA, MX, TXT, NS, CNAME and SOA records via DNS-over-HTTPS |
| HTTP latency | Response-time samples, minimum/average/maximum, jitter and HTTP header inspection |
| RDAP | Domain and IP registration information, where available |
| DNS benchmark | Compare response times of supported encrypted DNS providers |
| Speed tests | Estimate download and upload throughput |
| Privacy checks | Inspect public IPv4/IPv6 connectivity and related network information |
| DNS profiles | Generate and manage Apple .mobileconfig files for DoH and DoT, with optional Wi-Fi exclusions |
| History and favorites | Save diagnostic history, metrics and pinned hosts |
| Home-screen widgets | Small and medium widgets showing public IP information |
| Appearance | English and Spanish, system/light/dark themes |

## Installation

1. Install [Scriptable](https://apps.apple.com/app/scriptable/id1405459188) on your device.
2. Download the .scriptable package above.
3. Open the downloaded file using Scriptable from the iOS share sheet.
4. Run Net Diagnostics inside Scriptable.

Alternatively, create a new script and paste the JavaScript source into it.

## DNS configuration profiles

Choose a supported DNS provider or enter your own compatible encrypted resolver, configure the profile and export it. Review the profile before installing it through iOS Settings. DNS filtering depends on the chosen provider and does not block every advertisement or tracker.

## Privacy and limitations

The app makes network requests to external diagnostic services. These services may see your public IP and requested test targets. History and settings are stored using Scriptable's iCloud or local file storage. Speed tests consume data. HTTP latency is not ICMP ping; results depend on the server, connection and iOS restrictions. This is not a VPN or a replacement for professional network monitoring.

## Requirements

Scriptable 1.8+ and a compatible iOS/iPadOS device. Internet access is required for live diagnostics.

## Contributing

Open an issue for bugs or feature requests, or submit a pull request. Include your iOS and Scriptable versions and reproduction steps, without sharing private IP-related details, tokens or personal configuration files.

## License

[MIT License](LICENSE) — Copyright (c) 2026 wend3l.
