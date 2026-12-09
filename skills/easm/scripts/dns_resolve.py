"""
DNS 解析工具

读取域名列表，并发批量解析 A / CNAME 记录。
跨域名自动 IP 去重。

用法:
  # 从文件读取（推荐）
  python dns_resolve.py --input domains.txt

  # 命令行直接指定
  python dns_resolve.py example.com www.example.com

  # 自定义并发数和超时
  python dns_resolve.py --input domains.txt --workers 50 --timeout 3

domains.txt 格式：每行一个域名，空行和 # 开头行忽略
"""

import json
import sys
import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

try:
    import dns.resolver
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False
    import socket


def load_domains_from_file(path: str) -> list:
    """从文件读取域名列表（一行一个，去空白、去重、忽略注释和空行）。"""
    domains = []
    seen = set()
    with open(path, "r", encoding="utf-8-sig") as f:
        for line in f:
            domain = line.strip().lower()
            if not domain or domain.startswith("#"):
                continue
            if domain not in seen:
                seen.add(domain)
                domains.append(domain)
    return domains


def resolve_domain(domain: str, timeout: float = 3.0) -> dict:
    """解析单个域名的 A 和 CNAME 记录。"""
    domain = domain.lower().strip()

    result = {
        "domain": domain,
        "a_records": [],
        "cname_chain": [],
        "error": None
    }

    if HAS_DNSPYTHON:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout
        try:
            # CNAME 查询
            try:
                cname_answers = resolver.resolve(domain, 'CNAME')
                result["cname_chain"] = [str(r.target).rstrip('.').lower() for r in cname_answers]
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                pass

            # A 记录查询
            try:
                a_answers = resolver.resolve(domain, 'A')
                result["a_records"] = sorted(set(str(r) for r in a_answers))
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                pass

        except dns.resolver.LifetimeTimeout:
            result["error"] = f"timeout ({timeout}s)"
        except Exception as e:
            result["error"] = str(e)
    else:
        try:
            addrs = socket.getaddrinfo(domain, None, socket.AF_INET)
            result["a_records"] = sorted(set(addr[4][0] for addr in addrs))
        except Exception as e:
            result["error"] = str(e)

    return result


def dedup_by_ip(results: list) -> list:
    """按 IP 去重：同一 IP 被多个域名解析时合并，只保留一条"""
    ip_to_domains = defaultdict(list)

    for r in results:
        if r["a_records"]:
            for ip in r["a_records"]:
                ip_to_domains[ip].append(r["domain"])

    deduped = []
    for ip, domains in sorted(ip_to_domains.items()):
        deduped.append({
            "ip": ip,
            "domains": sorted(set(domains))
        })

    return deduped


def main():
    parser = argparse.ArgumentParser(description="DNS 并发批量解析工具")
    parser.add_argument("domains", nargs="*",
                        help="域名列表（命令行直接指定）")
    parser.add_argument("--input", "-i", dest="input_file", default="",
                        help="从文件读取域名（每行一个，优先于命令行参数）")
    parser.add_argument("--workers", "-w", dest="workers", type=int, default=30,
                        help="并发线程数（默认 30）")
    parser.add_argument("--timeout", "-t", dest="timeout", type=float, default=3.0,
                        help="单个 DNS 查询超时秒数（默认 3.0）")
    args = parser.parse_args()

    # 收集域名
    if args.input_file:
        domains = load_domains_from_file(args.input_file)
    elif args.domains:
        domains = args.domains
    else:
        print("用法: python dns_resolve.py --input domains.txt")
        print("      python dns_resolve.py example.com www.example.com")
        sys.exit(1)

    # 并发解析
    raw_results = [None] * len(domains)
    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        future_to_idx = {
            executor.submit(resolve_domain, d, args.timeout): i
            for i, d in enumerate(domains)
        }
        for future in as_completed(future_to_idx):
            idx = future_to_idx[future]
            try:
                raw_results[idx] = future.result()
            except Exception as e:
                raw_results[idx] = {
                    "domain": domains[idx],
                    "a_records": [],
                    "cname_chain": [],
                    "error": str(e)
                }

    dedup_ips = dedup_by_ip(raw_results)

    # 统计
    resolved = sum(1 for r in raw_results if r["a_records"])
    with_cname = sum(1 for r in raw_results if r["cname_chain"])
    with_error = sum(1 for r in raw_results if r["error"])

    output = {
        "resolved_at": datetime.now(timezone.utc).isoformat(),
        "total_domains": len(domains),
        "resolved_count": resolved,
        "cname_count": with_cname,
        "error_count": with_error,
        "results": raw_results,
        "unique_ips": dedup_ips,
        "unique_ip_count": len(dedup_ips)
    }

    print(json.dumps(output, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
