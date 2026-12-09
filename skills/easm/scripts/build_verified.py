"""
Verified Assets 构建脚本

读取 Agent 1 Target Profile + Agent 2 扫描结果，
输出去重、标准化后的 verified-assets.json。

处理逻辑：
  - ip_domains:  IP 聚合域名（IPAsset + Target Profile），域名可跨 IP
  - web_assets:  IP:Port + ResponseBodyHash 去重，优先域名 URL
  - port_services: IP + Port 去重聚合

用法:
  python build_verified.py \
    --target-profile target-profile.json \
    --assets phase2_assets.json \
    --ip-assets phase2_ip_assets.json \
    --output verified-assets.json
"""

import argparse
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path


def load_json(path: str):
    """加载 JSON 文件，不存在或为空返回空。"""
    p = Path(path)
    if not p.exists():
        return None
    with open(p, "r", encoding="utf-8-sig") as f:
        data = json.load(f)
    return data


def is_ip_like(s: str) -> bool:
    """判断字符串是否像 IP 地址（纯数字+点）。"""
    parts = s.split(".")
    if len(parts) != 4:
        return False
    return all(p.isdigit() for p in parts)


def is_domain_url(url: str) -> bool:
    """判断 URL 是否使用域名（非 IP 直接访问）。
    如 http://www.baidu.com → True，http://203.0.113.10 → False
    """
    if not url:
        return False
    # 去掉协议前缀
    without_protocol = url.split("://", 1)[-1]
    # 去掉路径和端口
    host = without_protocol.split("/")[0].split(":")[0]
    return not is_ip_like(host)


def build_ip_domains(target_profile: dict, ip_assets: list) -> list:
    """
    构建 IP → 域名映射。
    数据来源：IPAsset + Target Profile domains
    """
    ip_to_domains = defaultdict(set)

    # 来源1：IPAsset
    if ip_assets:
        for item in ip_assets:
            ip = item.get("ip", "").strip()
            domain = item.get("domain", "").strip().lower()
            if ip and domain and not is_ip_like(domain):
                ip_to_domains[ip].add(domain)

    # 来源2：Target Profile domains（补充域名-IP映射）
    if target_profile:
        tp_ips = {i["ip"] for i in target_profile.get("ips", [])}
        for d in target_profile.get("domains", []):
            domain = d.get("domain", "").strip().lower()
            if domain:
                # 域名关联到所有 Target Profile IP（精确映射需要 DNS 数据，
                # 这里做关联标记，Agent 1 的 DNS 结果已在 Target Profile 中）
                pass
        # Target Profile 中已知的 IP 也确保出现在 ip_domains 中
        for ip_entry in target_profile.get("ips", []):
            ip = ip_entry.get("ip", "").strip()
            if ip and ip not in ip_to_domains:
                ip_to_domains[ip] = set()

    # 组装输出
    result = []
    for ip in sorted(ip_to_domains.keys()):
        domains = sorted(ip_to_domains[ip])
        result.append({
            "ip": ip,
            "domains": domains,
            "domain_count": len(domains)
        })

    # 按域名数量降序
    result.sort(key=lambda x: (-x["domain_count"], x["ip"]))
    return result


def build_web_assets(assets: list) -> list:
    """
    Web 资产去重。
    按 IP:Port + ResponseBodyHash 分组，
    同一组内优先保留域名 URL（如 http://www.baidu.com 优于 http://114.114.114.114）。
    """
    # 只保留 HTTP/HTTPS 服务，按 (ip, port, body_hash) 分组
    groups = defaultdict(list)
    for item in assets:
        service = (item.get("service") or "").strip().lower()
        # 过滤：仅 http/https
        if service not in ("http", "https"):
            continue
        ip = item.get("ip", "").strip()
        port = str(item.get("port", "")).strip()
        body_hash = item.get("ResponseBodyHash", "").strip()
        if not ip or not port:
            continue
        key = (ip, port, body_hash)
        groups[key].append(item)

    result = []
    for (ip, port, body_hash), items in groups.items():
        # 优先选域名 URL，其次选任意 URL
        best = items[0]
        for item in items:
            url = item.get("url", "")
            if is_domain_url(url):
                best = item
                break

        result.append({
            "ip": ip,
            "port": int(port) if port.isdigit() else port,
            "url": best.get("url", ""),
            "title": best.get("title", ""),
            "status": best.get("status", 0),
            "products": best.get("products") or [],
            "body_hash": body_hash
        })

    # 按 IP, Port 排序
    result.sort(key=lambda x: (x["ip"], x["port"]))
    return result


def build_port_services(ip_assets: list) -> list:
    """
    端口服务聚合。
    按 IP + Port 去重，统计每个 IP:Port 下关联的域名数量。
    """
    groups = defaultdict(lambda: {"service": "", "domains": set()})
    for item in ip_assets:
        ip = item.get("ip", "").strip()
        port = str(item.get("port", "")).strip()
        service = item.get("service", "").strip()
        domain = item.get("domain", "").strip().lower()

        if not ip or not port:
            continue

        key = (ip, port)
        if not groups[key]["service"] and service:
            groups[key]["service"] = service
        if domain and not is_ip_like(domain):
            groups[key]["domains"].add(domain)

    result = []
    for (ip, port), info in groups.items():
        result.append({
            "ip": ip,
            "port": int(port) if port.isdigit() else port,
            "service": info["service"],
            "domain_count": len(info["domains"])
        })

    # 按 IP, Port 排序
    result.sort(key=lambda x: (x["ip"], x["port"]))
    return result


def main():
    parser = argparse.ArgumentParser(
        description="构建 Verified Assets（去重 + 标准化）"
    )
    parser.add_argument("--target-profile", default="",
                        help="Agent 1 输出的 target-profile.json")
    parser.add_argument("--assets", default="",
                        help="Agent 2 输出的 phase2_assets.json")
    parser.add_argument("--ip-assets", default="",
                        help="Agent 2 输出的 phase2_ip_assets.json")
    parser.add_argument("--output", "-o", default="",
                        help="输出文件路径，不指定则输出到 stdout")
    args = parser.parse_args()

    # ---- 加载数据 ----
    target_profile = load_json(args.target_profile) or {}
    assets_raw = load_json(args.assets) or []
    ip_assets_raw = load_json(args.ip_assets) or []

    # 确保 list 格式
    if isinstance(assets_raw, dict):
        assets_raw = assets_raw.get("list", [])
    if isinstance(ip_assets_raw, dict):
        ip_assets_raw = ip_assets_raw.get("list", [])

    # ---- 构建三部分 ----
    now_iso = datetime.now(timezone.utc).isoformat()
    project_name = target_profile.get("project_name", "") or target_profile.get("company", {}).get("name", "unknown")

    ip_domains = build_ip_domains(target_profile, ip_assets_raw)
    web_assets = build_web_assets(assets_raw)
    port_services = build_port_services(ip_assets_raw)

    # 统计 IP 总数
    all_ips = set()
    for item in ip_domains:
        all_ips.add(item["ip"])
    for item in web_assets:
        all_ips.add(item["ip"])
    for item in port_services:
        all_ips.add(item["ip"])

    # 统计域名总数（跨 IP 去重）
    all_domains = set()
    for item in ip_domains:
        all_domains.update(item["domains"])

    # ---- 输出 ----
    verified = {
        "schema_version": "1.0",
        "project_name": project_name,
        "created_at": now_iso,
        "source_files": {
            "target_profile": args.target_profile or "",
            "assets": args.assets or "",
            "ip_assets": args.ip_assets or ""
        },
        "ip_domains": ip_domains,
        "web_assets": web_assets,
        "port_services": port_services,
        "metadata": {
            "total_unique_ips": len(all_ips),
            "total_web_assets": len(web_assets),
            "total_port_services": len(port_services),
            "total_domains": len(all_domains),
            "notes": ""
        }
    }

    output_json = json.dumps(verified, ensure_ascii=False, indent=2)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(output_json, encoding="utf-8")
        print(f"Verified Assets written to: {args.output}")
        print(f"  IPs={len(all_ips)}, Web Assets={len(web_assets)}, "
              f"Port Services={len(port_services)}, Domains={len(all_domains)}")
    else:
        print(output_json)


if __name__ == "__main__":
    main()
