"""
子域名合并去重脚本

读取三个来源的子域名列表，合并、小写标准化、去重、排序，输出合并结果。
用于 Agent 2 的 Step 4，为 Phase 2 端口扫描准备域名目标列表。

三个来源：
  - Target Profile:  domains[].domain（Agent 1 输出）
  - Phase 0 Hunter:  subdomains[]（被动搜索发现）
  - Phase 1 ScopeSentry: domains[]（主动扫描发现）

用法:
  python tools/scripts/merge_subdomains.py \
    --target-profile workspace/projects/<项目>/agent1-target-intelligence/target-profile.json \
    --phase0 workspace/projects/<项目>/agent2-asset-discovery/raw/phase0_hunter_subdomains.json \
    --phase1 workspace/projects/<项目>/agent2-asset-discovery/raw/phase1_subdomains.json \
    --output workspace/projects/<项目>/agent2-asset-discovery/raw/merged_subdomains.json

所有输入均可选——不存在的文件视为空，对应 source count=0。
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path


def load_json(path: str):
    """加载 JSON 文件，不存在返回 None，解析失败返回 None 并打 warning。"""
    if not path:
        return None
    p = Path(path)
    if not p.exists():
        return None
    try:
        with open(p, "r", encoding="utf-8-sig") as f:
            return json.load(f)
    except (json.JSONDecodeError, Exception) as e:
        print(f"[WARN] Failed to parse {path}: {e}", file=sys.stderr)
        return None


def is_ip_like(s: str) -> bool:
    """判断字符串是否像 IP 地址（纯数字+点）。"""
    parts = s.split(".")
    if len(parts) != 4:
        return False
    return all(p.isdigit() for p in parts)


def normalize_domain(d: str) -> str:
    """域名标准化：小写、去空白、去末尾点。"""
    return d.lower().strip().rstrip(".")


def extract_from_target_profile(data) -> list:
    """从 Target Profile 提取域名列表。"""
    if data is None:
        return []
    domains = data.get("domains", [])
    if not isinstance(domains, list):
        return []
    result = []
    for item in domains:
        if isinstance(item, dict):
            d = item.get("domain", "")
        elif isinstance(item, str):
            d = item
        else:
            continue
        d = normalize_domain(d)
        if d and not is_ip_like(d):
            result.append(d)
    return result


def extract_from_phase0(data) -> list:
    """从 Phase 0 Hunter 结果提取子域名列表。"""
    if data is None:
        return []
    # Phase 0 使用 "subdomains" 键
    raw = data.get("subdomains", [])
    if not isinstance(raw, list):
        return []
    result = []
    for item in raw:
        if isinstance(item, str):
            d = normalize_domain(item)
            if d and not is_ip_like(d):
                result.append(d)
    return result


def extract_from_phase1(data) -> list:
    """从 Phase 1 ScopeSentry 结果提取子域名列表。"""
    if data is None:
        return []
    # Phase 1 使用 "domains" 键（也可能被包裹在 list 中）
    if isinstance(data, list):
        raw = data
    elif isinstance(data, dict):
        # 尝试多个可能的键
        raw = data.get("domains", [])
        if not raw:
            raw = data.get("list", [])
        if not raw:
            raw = data.get("subdomains", [])
    else:
        return []
    if not isinstance(raw, list):
        return []
    result = []
    for item in raw:
        if isinstance(item, dict):
            d = item.get("domain", "") or item.get("name", "")
        elif isinstance(item, str):
            d = item
        else:
            continue
        d = normalize_domain(d)
        if d and not is_ip_like(d):
            result.append(d)
    return result


def main():
    parser = argparse.ArgumentParser(
        description="合并三个来源的子域名列表，去重排序输出"
    )
    parser.add_argument("--target-profile", default="",
                        help="Agent 1 输出的 target-profile.json")
    parser.add_argument("--phase0", default="",
                        help="Phase 0 Hunter 被动子域名结果")
    parser.add_argument("--phase1", default="",
                        help="Phase 1 ScopeSentry 主动子域名结果")
    parser.add_argument("--output", "-o", default="",
                        help="输出文件路径，不指定则输出到 stdout")
    args = parser.parse_args()

    # ---- 加载三个来源 ----
    tp_data = load_json(args.target_profile) if args.target_profile else None
    p0_data = load_json(args.phase0) if args.phase0 else None
    p1_data = load_json(args.phase1) if args.phase1 else None

    # ---- 提取域名 ----
    tp_domains = extract_from_target_profile(tp_data)
    p0_domains = extract_from_phase0(p0_data)
    p1_domains = extract_from_phase1(p1_data)

    # ---- 统计原始数量 ----
    tp_raw_count = len(tp_domains)
    p0_raw_count = len(p0_domains)
    p1_raw_count = len(p1_domains)
    raw_total = tp_raw_count + p0_raw_count + p1_raw_count

    # ---- 合并去重排序 ----
    all_domains = sorted(set(tp_domains + p0_domains + p1_domains))
    unique_count = len(all_domains)
    duplicates_removed = raw_total - unique_count

    # ---- 输出 ----
    now_iso = datetime.now(timezone.utc).isoformat()

    result = {
        "merged_at": now_iso,
        "domains": all_domains,
        "total": unique_count,
        "sources": {
            "target_profile": {
                "count": tp_raw_count,
                "file": args.target_profile or None,
            },
            "phase0_hunter": {
                "count": p0_raw_count,
                "file": args.phase0 or None,
            },
            "phase1_scopesentry": {
                "count": p1_raw_count,
                "file": args.phase1 or None,
            },
        },
        "dedup": {
            "total_raw": raw_total,
            "duplicates_removed": duplicates_removed,
            "unique_final": unique_count,
        },
    }

    output_json = json.dumps(result, ensure_ascii=False, indent=2)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(output_json, encoding="utf-8")
        print(f"✅ Merged subdomains written to: {args.output}")
        print(f"   TP={tp_raw_count}, Hunter={p0_raw_count}, "
              f"ScopeSentry={p1_raw_count}")
        print(f"   Raw total={raw_total}, Duplicates removed={duplicates_removed}, "
              f"Unique={unique_count}")
    else:
        print(output_json)


if __name__ == "__main__":
    main()
