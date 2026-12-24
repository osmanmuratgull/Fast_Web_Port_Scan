# Fast Port Scan

A fast, multi-threaded TCP port scanner written in pure Python (no external dependencies).
It finds open ports on an IP address or domain, shows the service name and can read service banners.

## Features

- Multi-threaded scanning (hundreds of ports at the same time)
- Flexible port selection: single port, ranges, lists or the most common ports (`top`)
- Accepts both IP addresses and domain names
- Service name detection (`80 -> http`, `22 -> ssh` ...)
- Banner grabbing (`-b`): SSH/FTP/SMTP versions, HTTP `Server` header
- Live progress, elapsed time, safe stop with `Ctrl+C`
- Save results as `.txt` or `.json`

## Requirements

Python 3.9 or newer. No packages to install.

## Usage

```bash
python FastPortScanner.py <target> [options]
```

| Option | Description | Default |
|---|---|---|
| `-p`, `--ports` | `top`, `80`, `1-1024`, `22,80,443`, `1-100,8000-8100` | `1-1024` |
| `-t`, `--threads` | Number of concurrent threads | `200` |
| `--timeout` | Connection timeout per port (seconds) | `1.0` |
| `-b`, `--banner` | Try to read service banners from open ports | off |
| `-o`, `--output` | Save results to a `.txt` or `.json` file | - |
| `-v`, `--verbose` | Also print closed ports | off |

## Examples

```bash
# Scan the first 1024 ports of the local machine
python FastPortScanner.py 127.0.0.1

# Scan the most common ports and read service banners
python FastPortScanner.py scanme.nmap.org -p top -b

# Full scan with 500 threads and save as JSON
python FastPortScanner.py 192.168.1.10 -p 1-65535 -t 500 --timeout 0.5 -o result.json
```

Example output:

```
------------------------------------------------------------
Hedef      : scanme.nmap.org (45.33.32.156)
Port sayısı: 73
Başlangıç  : 2026-12-24 16:30:00
------------------------------------------------------------
[+] Port 22    açık   ssh  ->  SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13
[+] Port 80    açık   http  ->  HTTP/1.1 200 OK | Server: Apache/2.4.7 (Ubuntu)
------------------------------------------------------------
Açık portlar (2):
  22/tcp     ssh
  80/tcp     http
Süre: 2.41 saniye
```

## Legal Notice

Only scan systems you own or have explicit permission to test.
Unauthorized port scanning may be illegal in your country.
