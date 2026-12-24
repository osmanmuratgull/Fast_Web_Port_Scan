import argparse
import concurrent.futures
import json
import socket
import sys
import time
from datetime import datetime

# Most commonly used ports (used with -p top)
TOP_PORTS = [
    20, 21, 22, 23, 25, 53, 67, 68, 69, 80, 110, 111, 123, 135, 137, 138, 139,
    143, 161, 162, 389, 443, 445, 465, 514, 587, 631, 636, 873, 993, 995, 1080,
    1194, 1433, 1521, 1723, 2049, 2082, 2083, 2086, 2087, 2181, 2375, 2376,
    3000, 3128, 3306, 3389, 4443, 5000, 5060, 5432, 5672, 5900, 5985, 5986,
    6379, 6443, 7001, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 9200,
    9300, 10000, 11211, 15672, 27017,
]

# Services that send a banner as soon as the connection is opened
PASSIVE_BANNER_PORTS = {21, 22, 23, 25, 110, 143, 587, 3306, 5900}

# Fallback names for ports the OS service database may not know
COMMON_SERVICES = {
    1433: "mssql", 1521: "oracle", 2375: "docker", 2376: "docker-tls",
    3000: "http-dev", 3306: "mysql", 3389: "rdp", 5000: "http-dev",
    5432: "postgresql", 5672: "amqp", 5900: "vnc", 5985: "winrm",
    5986: "winrm-https", 6379: "redis", 6443: "kubernetes", 8000: "http-alt",
    8080: "http-proxy", 8443: "https-alt", 9000: "http-alt", 9200: "elasticsearch",
    11211: "memcached", 15672: "rabbitmq", 27017: "mongodb",
}


def parse_ports(value):
    """'top', '80', '1-1024', '22,80,443' or '1-100,443,8000-8100'"""
    if value.lower() == "top":
        return list(TOP_PORTS)

    ports = set()
    try:
        for part in value.split(","):
            part = part.strip()
            if not part:
                continue
            if "-" in part:
                start, end = part.split("-", 1)
                start, end = int(start), int(end)
                if start > end:
                    start, end = end, start
                ports.update(range(start, end + 1))
            else:
                ports.add(int(part))
    except ValueError:
        raise argparse.ArgumentTypeError(f"Geçersiz port ifadesi: '{value}'")

    invalid = [p for p in ports if p < 1 or p > 65535]
    if invalid or not ports:
        raise argparse.ArgumentTypeError("Portlar 1-65535 arasında olmalı")
    return sorted(ports)


def resolve_target(target):
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        print(f"[-] '{target}' adresi çözümlenemedi.")
        sys.exit(1)


def get_service_name(port):
    if port in COMMON_SERVICES:
        return COMMON_SERVICES[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "bilinmiyor"


def parse_mysql_banner(raw):
    # Handshake packet: 4 byte header, protocol version 10, then the server version
    if len(raw) > 5 and raw[4] == 10:
        version = raw[5:].split(b"\x00", 1)[0].decode(errors="ignore")
        return f"MySQL {version}"
    # Error packet (0xff), e.g. "Host is not allowed to connect"
    if len(raw) > 7 and raw[4] == 0xFF:
        return raw[7:].decode(errors="ignore").strip()
    return ""


def grab_banner(sock, port, host):
    try:
        if port not in PASSIVE_BANNER_PORTS:
            # HTTP-like services only answer after a request
            sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
        raw = sock.recv(1024)
        if port == 3306:
            return parse_mysql_banner(raw)
        data = "".join(ch for ch in raw.decode(errors="ignore") if ch.isprintable() or ch in "\r\n").strip()
        if not data:
            return ""
        lines = data.splitlines()
        # Prefer the Server header for HTTP responses
        for line in lines:
            if line.lower().startswith("server:"):
                return f"{lines[0]} | {line.strip()}"
        return lines[0]
    except OSError:
        return ""


def scan_port(target, port, timeout, banner, host):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((target, port)) != 0:
                return None
            result = {"port": port, "service": get_service_name(port), "banner": ""}
            if banner:
                result["banner"] = grab_banner(sock, port, host)
            return result
    except socket.error:
        return None


def scan_ports(target, ports, threads, timeout, banner, host, verbose):
    open_ports = []
    total = len(ports)
    done = 0
    # Progress line is only drawn on a real terminal, not when output is redirected
    show_progress = sys.stdout.isatty() and not verbose

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=threads)
    futures = {
        executor.submit(scan_port, target, port, timeout, banner, host): port
        for port in ports
    }
    try:
        for future in concurrent.futures.as_completed(futures):
            done += 1
            result = future.result()
            if result:
                open_ports.append(result)
                line = f"[+] Port {result['port']:<5} açık   {result['service']}"
                if result["banner"]:
                    line += f"  ->  {result['banner'][:80]}"
                print(("\r" + " " * 40 + "\r" if show_progress else "") + line)
            elif verbose:
                print(f"[-] Port {futures[future]} kapalı")

            if show_progress and (done % 50 == 0 or done == total):
                print(f"\rTaranıyor: {done}/{total} (%{done * 100 // total})", end="", flush=True)
        executor.shutdown(wait=True)
    except KeyboardInterrupt:
        print("\n[!] Tarama durduruldu, şimdiye kadar bulunanlar gösteriliyor...")
        executor.shutdown(wait=False, cancel_futures=True)

    if show_progress:
        print()
    return sorted(open_ports, key=lambda r: r["port"])


def save_results(path, target, ip, open_ports, elapsed):
    if path.lower().endswith(".json"):
        data = {
            "target": target,
            "ip": ip,
            "date": datetime.now().isoformat(timespec="seconds"),
            "elapsed_seconds": round(elapsed, 2),
            "open_ports": open_ports,
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    else:
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"Hedef: {target} ({ip})\n")
            f.write(f"Tarih: {datetime.now():%Y-%m-%d %H:%M:%S}\n\n")
            for r in open_ports:
                f.write(f"{r['port']}/tcp\t{r['service']}\t{r['banner']}\n")
    print(f"[*] Sonuçlar kaydedildi: {path}")


def main():
    parser = argparse.ArgumentParser(
        description="Hızlı, çok iş parçacıklı TCP port tarayıcı",
        epilog="Örnek: python FastPortScanner.py scanme.nmap.org -p top -b",
    )
    parser.add_argument("target", help="Hedef IP adresi veya alan adı")
    parser.add_argument("-p", "--ports", type=parse_ports, default="1-1024",
                        help="Portlar: 'top', '80', '1-1024', '22,80,443' (varsayılan: 1-1024)")
    parser.add_argument("-t", "--threads", type=int, default=200,
                        help="Aynı anda kullanılacak iş parçacığı sayısı (varsayılan: 200)")
    parser.add_argument("--timeout", type=float, default=1.0,
                        help="Port başına bağlantı zaman aşımı, saniye (varsayılan: 1.0)")
    parser.add_argument("-b", "--banner", action="store_true",
                        help="Açık portlardan servis bilgisini (banner) okumaya çalış")
    parser.add_argument("-o", "--output", help="Sonuçları dosyaya kaydet (.txt veya .json)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Kapalı portları da göster")
    args = parser.parse_args()

    ip = resolve_target(args.target)

    print("-" * 60)
    print(f"Hedef      : {args.target} ({ip})")
    print(f"Port sayısı: {len(args.ports)}")
    print(f"Başlangıç  : {datetime.now():%Y-%m-%d %H:%M:%S}")
    print("-" * 60)

    start = time.time()
    open_ports = scan_ports(ip, args.ports, args.threads, args.timeout, args.banner, args.target, args.verbose)
    elapsed = time.time() - start

    print("-" * 60)
    if open_ports:
        print(f"Açık portlar ({len(open_ports)}):")
        for r in open_ports:
            print(f"  {str(r['port']) + '/tcp':<10} {r['service']}")
    else:
        print("Açık port bulunamadı.")
    print(f"Süre: {elapsed:.2f} saniye")

    if args.output:
        save_results(args.output, args.target, ip, open_ports, elapsed)


if __name__ == "__main__":
    main()
