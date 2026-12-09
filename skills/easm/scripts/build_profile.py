"""
Target Profile 构建脚本

读取 ICP 查询结果 + DNS 解析结果，输出 target-profile.json。
确定性处理（去重、标准化、计数、JSON 汇编）由脚本完成，
CDN/WAF 判断保留给 LLM。

确定性处理按 dns_resolve.py 的 DNS 原始数据判断：
当 CNAME 记录为空，且 DNS 解析出 A 记录的 IP 为原站 IP
当 CNAME 记录不为空，则一般为 CDN/WAF 厂商，标记为 pending

用法:
  python build_profile.py \
    --icp-web icp_web.json \
    --icp-app icp_app.json \
    --icp-mapp icp_mapp.json \
    --icp-kapp icp_kapp.json \
    --dns dns_result.json \
    --output target-profile.json
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

# ============================================================
# Public Suffix 列表（常见注册局后缀，用于 root_domain 提取）
# 排序规则：长后缀在前，确保 .com.cn 优先于 .cn 匹配
# ============================================================
PUBLIC_SUFFIXES = sorted([
    # 中国
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "mil.cn",
    "ah.cn", "bj.cn", "cq.cn", "fj.cn", "gd.cn", "gs.cn", "gz.cn",
    "ha.cn", "hb.cn", "he.cn", "hi.cn", "hl.cn", "hn.cn", "jl.cn",
    "js.cn", "jx.cn", "ln.cn", "nm.cn", "nx.cn", "qh.cn", "sc.cn",
    "sd.cn", "sh.cn", "sn.cn", "sx.cn", "tj.cn", "tw.cn", "xj.cn",
    "xz.cn", "yn.cn", "zj.cn",
    # 中文 IDN
    "公司.cn", "网络.cn", "中国", "香港",
    # 香港
    "com.hk", "net.hk", "org.hk", "edu.hk", "gov.hk", "idv.hk",
    # 台湾
    "com.tw", "net.tw", "org.tw", "gov.tw", "edu.tw", "idv.tw",
    # 通用
    "com", "net", "org", "edu", "gov", "mil", "int",
    "info", "biz", "name", "pro", "mobi", "tel", "travel", "xxx",
    "io", "ai", "app", "dev", "tech", "cloud", "site", "online",
    "store", "work", "blog", "wiki", "ink", "design", "live",
    "asia", "co", "me", "tv", "cc", "ws", "bz", "nu", "la",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
    "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "com.sg", "net.sg", "org.sg", "edu.sg", "gov.sg",
    "co.kr", "or.kr", "ne.kr", "go.kr", "ac.kr",
    "de", "fr", "es", "it", "nl", "ru", "br", "in", "mx", "ca",
    "cn", "hk", "tw", "sg", "jp", "kr", "uk", "us", "au",
], key=lambda x: (-len(x), x))


def extract_root_domain(domain: str) -> str:
    """从完整域名提取注册局级根域名。"""
    domain = domain.lower().strip().rstrip(".")

    # 从最长后缀开始匹配
    for suffix in PUBLIC_SUFFIXES:
        suffix_lower = suffix.lower()
        if domain.endswith("." + suffix_lower):
            # 找到 suffix 前面的那一段 + suffix
            prefix = domain[:-(len(suffix_lower) + 1)]
            parts = prefix.rsplit(".", 1)
            if len(parts) == 2 and parts[1]:
                return parts[1] + "." + suffix_lower
            else:
                return prefix + "." + suffix_lower

    # 未匹配：按最后两段处理
    parts = domain.rsplit(".", 1)
    if len(parts) == 2 and parts[1]:
        return domain
    return domain


def load_json(path: str):
    """加载 JSON 文件，返回原始解析结果。文件不存在时返回 None。"""
    p = Path(path)
    if not p.exists():
        return None
    with open(p, "r", encoding="utf-8-sig") as f:
        return json.load(f)


def extract_records(data) -> list:
    """从 MCP 响应中提取记录列表。支持裸数组和多种包裹格式。"""
    if data is None:
        return []
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        # ICP MCP: params.list
        if "params" in data and isinstance(data["params"], dict):
            inner = data["params"]
            if "list" in inner and isinstance(inner["list"], list):
                return inner["list"]
        # 通用包裹字段
        for key in ("list", "data", "records"):
            if key in data and isinstance(data[key], list):
                return data[key]
    return []


def build_company(icp_records: list) -> dict:
    """从 ICP 记录中提取公司信息。"""
    name = None
    nature = None
    icp_numbers = set()

    for r in icp_records:
        if not name and r.get("unitName"):
            name = r["unitName"]
        if not nature and r.get("natureName"):
            nature = r["natureName"]
        if r.get("mainLicence"):
            icp_numbers.add(r["mainLicence"])

    return {
        "name": name or "",
        "nature": nature or "",
        "icp_numbers": sorted(icp_numbers),
        "source": "icp_query",
    }


def build_domains(web_records: list) -> list:
    """处理 ICP web 记录 → domains 数组（去重、小写、提取 root_domain）。"""
    seen = {}
    for r in web_records:
        domain = (r.get("domain") or "").lower().strip().rstrip(".")
        if not domain:
            continue
        if domain in seen:
            continue
        seen[domain] = {
            "domain": domain,
            "root_domain": extract_root_domain(domain),
            "icp_service_number": r.get("serviceLicence", ""),
            "icp_main_number": r.get("mainLicence", ""),
            "record_status": "active",
            "last_update": r.get("updateRecordTime", ""),
            "source": "icp_query",
        }
    return sorted(seen.values(), key=lambda x: x["domain"])


def build_services(records: list) -> list:
    """处理 app/mapp/kapp 记录 → 按 serviceLicence 去重。"""
    seen = {}
    for r in records:
        licence = r.get("serviceLicence", "")
        name = r.get("serviceName", "")
        if not name:
            continue
        key = licence or name
        if key in seen:
            continue
        seen[key] = {
            "name": name,
            "service_type": r.get("serviceType", 0),
            "icp_service_number": licence,
            "icp_main_number": r.get("mainLicence", ""),
            "last_update": r.get("updateRecordTime", ""),
            "source": "icp_query",
        }
    return sorted(seen.values(), key=lambda x: x["name"])


def build_ips_and_pending(dns_data: dict, icp_domains: set) -> tuple:
    """
    处理 DNS 解析结果。

    返回:
      direct_ips: 无 CNAME + 有 A 记录的 IP（直接写入 ips[]）
      pending: 有 CNAME 链的 IP（待 LLM 判断 CDN/WAF）
    """
    results = dns_data.get("results", [])
    if not results:
        return [], []

    direct = {}   # ip -> {ip, type, source, domains}
    pending = {}  # ip -> {ip, domains, cname_chain, a_records}

    for r in results:
        domain = r.get("domain", "")
        a_records = r.get("a_records", [])
        cname_chain = r.get("cname_chain", [])
        error = r.get("error")

        if error or not a_records:
            continue

        for ip in a_records:
            if cname_chain:
                # 有 CNAME → 标记为待 LLM 审核
                if ip not in pending:
                    pending[ip] = {
                        "ip": ip,
                        "domains": [],
                        "cname_chain": cname_chain,
                        "a_records": a_records,
                    }
                if domain not in pending[ip]["domains"]:
                    pending[ip]["domains"].append(domain)
            else:
                # 无 CNAME → 直接记录为原站 IP
                if ip not in direct:
                    direct[ip] = {
                        "ip": ip,
                        "type": "ipv4",
                        "source": "dns_resolve",
                    }

    direct_list = sorted(direct.values(), key=lambda x: x["ip"])
    pending_list = sorted(pending.values(), key=lambda x: x["ip"])
    return direct_list, pending_list


def main():
    parser = argparse.ArgumentParser(
        description="构建 Target Profile（确定性处理 + 待审 IP 标记）"
    )
    parser.add_argument("--icp-web", dest="icp_web", default="",
                        help="ICP web 类型查询结果 JSON 文件")
    parser.add_argument("--icp-app", dest="icp_app", default="",
                        help="ICP app 类型查询结果 JSON 文件")
    parser.add_argument("--icp-mapp", dest="icp_mapp", default="",
                        help="ICP mapp 类型查询结果 JSON 文件")
    parser.add_argument("--icp-kapp", dest="icp_kapp", default="",
                        help="ICP kapp 类型查询结果 JSON 文件")
    parser.add_argument("--dns", default="",
                        help="dns_resolve.py 输出的 JSON 文件")
    parser.add_argument("--company", default="",
                        help="公司名称（可选，不提供则从 ICP 数据提取）")
    parser.add_argument("--output", "-o", default="",
                        help="输出文件路径，不指定则输出到 stdout")
    args = parser.parse_args()

    # ---- 加载原始数据 ----
    web_records = extract_records(load_json(args.icp_web)) if args.icp_web else []
    app_records = extract_records(load_json(args.icp_app)) if args.icp_app else []
    mapp_records = extract_records(load_json(args.icp_mapp)) if args.icp_mapp else []
    kapp_records = extract_records(load_json(args.icp_kapp)) if args.icp_kapp else []

    dns_data = load_json(args.dns) if args.dns else {}
    if dns_data is None:
        dns_data = {}
    if isinstance(dns_data, list):
        dns_data = dns_data[0] if dns_data else {}

    # ---- 构建各部分 ----
    now_iso = datetime.now(timezone.utc).isoformat()

    # 公司信息
    all_icp = web_records + app_records + mapp_records + kapp_records
    company = build_company(all_icp)
    if args.company:
        company["name"] = args.company
    project_name = company["name"] or args.company or "unknown"

    # 域名
    domains = build_domains(web_records)
    icp_domain_set = {d["domain"] for d in domains}

    # APP / 小程序 / 快应用
    apps = build_services(app_records)
    mini_programs = build_services(mapp_records)
    quick_apps = build_services(kapp_records)

    # IP（直接原站） + 待审列表
    direct_ips, pending_review = build_ips_and_pending(dns_data, icp_domain_set)

    # ---- 计算 statistics ----
    root_domains = set(d["root_domain"] for d in domains)

    # ---- 输出 ----
    profile = {
        "schema_version": "1.0",
        "project_name": project_name,
        "created_at": now_iso,
        "updated_at": now_iso,
        "input": {
            "type": "company_name",
            "value": project_name,
            "source": "user_input",
        },
        "company": company,
        "domains": domains,
        "apps": apps,
        "mini_programs": mini_programs,
        "quick_apps": quick_apps,
        "ips": direct_ips,
        "pending_ip_review": pending_review,
        "metadata": {
            "total_domains": len(domains),
            "total_root_domains": len(root_domains),
            "total_apps": len(apps),
            "total_mini_programs": len(mini_programs),
            "total_quick_apps": len(quick_apps),
            "total_ips": len(direct_ips),
            "pending_ip_review_count": len(pending_review),
            "data_sources": ["icp_query", "dns_resolve"],
            "completeness": "partial",
            "notes": (
                f"{len(pending_review)} IP(s) flagged for LLM CDN/WAF review. "
                f"{len(direct_ips)} IP(s) auto-confirmed as direct origin (no CNAME)."
            ),
        },
    }

    output_json = json.dumps(profile, ensure_ascii=False, indent=2)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(output_json, encoding="utf-8")
        print(f"✅ Target Profile written to: {args.output}")
        print(f"   domains={len(domains)}, apps={len(apps)}, "
              f"mini={len(mini_programs)}, quick={len(quick_apps)}")
        print(f"   direct IPs={len(direct_ips)}, pending review={len(pending_review)}")
    else:
        print(output_json)


if __name__ == "__main__":
    main()
