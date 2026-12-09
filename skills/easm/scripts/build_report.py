"""
报告生成脚本

读取 Target Profile + Verified Assets，生成标准化报告：
  - report.md  （Markdown）
  - report.xlsx（Excel，5 个 Sheet）

用法:
  python build_report.py \
    --target-profile target-profile.json \
    --verified verified-assets.json \
    --output-dir workspace/projects/<项目>/agent4-report/
"""

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path


def load_json(path: str):
    p = Path(path)
    if not p.exists():
        return None
    with open(p, "r", encoding="utf-8-sig") as f:
        return json.load(f)


def generate_md(company: dict, verified: dict, tp_meta: dict, now: str) -> str:
    """生成 Markdown 报告。"""
    vmeta = verified.get("metadata", {})
    ip_domains = verified.get("ip_domains", [])
    web_assets = verified.get("web_assets", [])
    port_services = verified.get("port_services", [])
    apps = verified.get("apps", [])
    mini_programs = verified.get("mini_programs", [])
    quick_apps = verified.get("quick_apps", [])

    company_name = company.get("name", "") or tp_meta.get("project_name", "Unknown")
    total_ips = vmeta.get("total_unique_ips", 0)
    total_web = vmeta.get("total_web_assets", 0)
    total_ports = vmeta.get("total_port_services", 0)
    total_domains = vmeta.get("total_domains", 0)
    total_apps = len(apps)
    total_mini = len(mini_programs)
    total_quick = len(quick_apps)

    sensitive_ports = {22: "SSH", 3306: "MySQL", 3389: "RDP", 6379: "Redis",
                       27017: "MongoDB", 5432: "PostgreSQL", 1433: "MSSQL"}
    found_sensitive = []
    for ps in port_services:
        p = ps.get("port", 0)
        if p in sensitive_ports:
            found_sensitive.append(f"{sensitive_ports[p]}({p})")
    sensitive_str = "、".join(sorted(set(found_sensitive))) if found_sensitive else "无"

    lines = []
    lines.append(f"# {company_name} 外部攻击面资产报告")
    lines.append("")
    lines.append(f"> 生成时间：{now}")
    lines.append(f"> 数据来源：ICP 备案查询、DNS 解析、子域名扫描、端口扫描、资产测绘")
    lines.append("")

    # ---- 概览 ----
    lines.append("## 概览")
    lines.append("")
    lines.append("| 指标 | 数量 |")
    lines.append("|------|------|")
    lines.append(f"| 唯一 IP | {total_ips} |")
    lines.append(f"| 域名总数 | {total_domains} |")
    lines.append(f"| Web 资产 | {total_web} |")
    lines.append(f"| 开放端口服务 | {total_ports} |")
    lines.append(f"| APP 应用 | {total_apps} |")
    lines.append(f"| 小程序 | {total_mini} |")
    lines.append(f"| 快应用 | {total_quick} |")
    lines.append("")

    # ---- 一、IP 与域名 ----
    lines.append("## 一、IP 与域名")
    lines.append("")
    lines.append("| IP | 关联域名数 | 域名列表 |")
    lines.append("|----|-----------|---------|")
    for item in ip_domains:
        ip = item.get("ip", "")
        count = item.get("domain_count", 0)
        domain_str = "<br>".join(item.get("domains", []))
        lines.append(f"| {ip} | {count} | {domain_str} |")
    lines.append("")

    # ---- 二、Web 资产 ----
    lines.append("## 二、Web 资产")
    lines.append("")
    lines.append("| IP | 端口 | URL | 标题 | 状态码 | 产品指纹 |")
    lines.append("|----|------|-----|------|--------|---------|")
    for item in web_assets:
        ip = item.get("ip", "")
        port = item.get("port", "")
        url = item.get("url", "")
        title = item.get("title", "")
        status = item.get("status", "")
        products = ", ".join(item.get("products", []))
        lines.append(f"| {ip} | {port} | {url} | {title} | {status} | {products} |")
    lines.append("")

    # ---- 三、端口服务 ----
    lines.append("## 三、端口服务")
    lines.append("")
    lines.append("| IP | 端口 | 服务 | 关联域名数 |")
    lines.append("|----|------|------|-----------|")
    for item in port_services:
        ip = item.get("ip", "")
        port = item.get("port", "")
        service = item.get("service", "")
        count = item.get("domain_count", 0)
        lines.append(f"| {ip} | {port} | {service} | {count} |")
    lines.append("")
    lines.append(f"> 敏感端口：{sensitive_str}")
    lines.append("")

    # ---- 四、APP 应用 ----
    lines.append("## 四、APP 应用")
    lines.append("")

    if apps:
        lines.append("### APP")
        lines.append("")
        lines.append("| 名称 | 备案号 | 最后更新 |")
        lines.append("|------|--------|---------|")
        for a in apps:
            lines.append(f"| {a.get('name','')} | {a.get('icp_service_number','')} | {a.get('last_update','')} |")
        lines.append("")
    else:
        lines.append("### APP")
        lines.append("")
        lines.append("*无 APP 记录*")
        lines.append("")

    if mini_programs:
        lines.append("### 小程序")
        lines.append("")
        lines.append("| 名称 | 备案号 | 最后更新 |")
        lines.append("|------|--------|---------|")
        for m in mini_programs:
            lines.append(f"| {m.get('name','')} | {m.get('icp_service_number','')} | {m.get('last_update','')} |")
        lines.append("")
    else:
        lines.append("### 小程序")
        lines.append("")
        lines.append("*无小程序记录*")
        lines.append("")

    if quick_apps:
        lines.append("### 快应用")
        lines.append("")
        lines.append("| 名称 | 备案号 | 最后更新 |")
        lines.append("|------|--------|---------|")
        for q in quick_apps:
            lines.append(f"| {q.get('name','')} | {q.get('icp_service_number','')} | {q.get('last_update','')} |")
        lines.append("")
    else:
        lines.append("### 快应用")
        lines.append("")
        lines.append("*无快应用记录*")
        lines.append("")

    return "\n".join(lines)


def generate_xlsx(company: dict, verified: dict, tp_meta: dict, now: str, output_path: str):
    """生成 Excel 报告。"""
    try:
        import openpyxl
        from openpyxl.styles import Font, Alignment, PatternFill, Border, Side
        from openpyxl.utils import get_column_letter
    except ImportError:
        print("[WARN] openpyxl not installed, skipping Excel generation. pip install openpyxl")
        return

    vmeta = verified.get("metadata", {})
    ip_domains = verified.get("ip_domains", [])
    web_assets = verified.get("web_assets", [])
    port_services = verified.get("port_services", [])
    apps = verified.get("apps", [])
    mini_programs = verified.get("mini_programs", [])
    quick_apps = verified.get("quick_apps", [])

    company_name = company.get("name", "") or "Unknown"

    wb = openpyxl.Workbook()

    # ---- 通用样式 ----
    header_font = Font(bold=True, size=11)
    header_fill = PatternFill(start_color="4472C4", end_color="4472C4", fill_type="solid")
    header_font_white = Font(bold=True, size=11, color="FFFFFF")
    thin_border = Border(
        left=Side(style="thin"),
        right=Side(style="thin"),
        top=Side(style="thin"),
        bottom=Side(style="thin"),
    )

    def style_header(ws, cols):
        for col_idx, _ in enumerate(cols, 1):
            cell = ws.cell(row=1, column=col_idx)
            cell.font = header_font_white
            cell.fill = header_fill
            cell.alignment = Alignment(horizontal="center", vertical="center")
            cell.border = thin_border

    def auto_width(ws, cols):
        for col_idx, header in enumerate(cols, 1):
            max_len = len(str(header)) + 4
            for row in ws.iter_rows(min_row=2, min_col=col_idx, max_col=col_idx):
                for cell in row:
                    val = str(cell.value or "")
                    max_len = max(max_len, min(len(val) + 2, 60))
            ws.column_dimensions[get_column_letter(col_idx)].width = max_len

    # ---- Sheet 1: 概览 ----
    ws1 = wb.active
    ws1.title = "概览"
    ws1.append(["指标", "数量"])
    style_header(ws1, ["指标", "数量"])
    overview_data = [
        ("项目名称", company_name),
        ("生成时间", now),
        ("唯一 IP", vmeta.get("total_unique_ips", 0)),
        ("域名总数", vmeta.get("total_domains", 0)),
        ("Web 资产", vmeta.get("total_web_assets", 0)),
        ("开放端口服务", vmeta.get("total_port_services", 0)),
        ("APP 应用", len(apps)),
        ("小程序", len(mini_programs)),
        ("快应用", len(quick_apps)),
    ]
    for row_data in overview_data:
        ws1.append(row_data)
    auto_width(ws1, ["指标", "数量"])

    # ---- Sheet 2: IP与域名 ----
    ws2 = wb.create_sheet("IP与域名")
    cols = ["IP", "关联域名数", "域名列表"]
    ws2.append(cols)
    style_header(ws2, cols)
    for item in ip_domains:
        ws2.append([
            item.get("ip", ""),
            item.get("domain_count", 0),
            "\n".join(item.get("domains", []))
        ])
    auto_width(ws2, cols)

    # ---- Sheet 3: Web资产 ----
    ws3 = wb.create_sheet("Web资产")
    cols = ["IP", "端口", "URL", "标题", "状态码", "产品指纹"]
    ws3.append(cols)
    style_header(ws3, cols)
    for item in web_assets:
        ws3.append([
            item.get("ip", ""),
            item.get("port", ""),
            item.get("url", ""),
            item.get("title", ""),
            item.get("status", ""),
            ", ".join(item.get("products", []))
        ])
    auto_width(ws3, cols)

    # ---- Sheet 4: 端口服务 ----
    ws4 = wb.create_sheet("端口服务")
    cols = ["IP", "端口", "服务", "关联域名数"]
    ws4.append(cols)
    style_header(ws4, cols)
    for item in port_services:
        ws4.append([
            item.get("ip", ""),
            item.get("port", ""),
            item.get("service", ""),
            item.get("domain_count", 0)
        ])
    auto_width(ws4, cols)

    # ---- Sheet 5: APP应用 ----
    ws5 = wb.create_sheet("APP应用")
    cols = ["类型", "名称", "备案号", "最后更新"]
    ws5.append(cols)
    style_header(ws5, cols)
    for a in apps:
        ws5.append(["APP", a.get("name", ""), a.get("icp_service_number", ""), a.get("last_update", "")])
    for m in mini_programs:
        ws5.append(["小程序", m.get("name", ""), m.get("icp_service_number", ""), m.get("last_update", "")])
    for q in quick_apps:
        ws5.append(["快应用", q.get("name", ""), q.get("icp_service_number", ""), q.get("last_update", "")])
    auto_width(ws5, cols)

    wb.save(output_path)


def main():
    parser = argparse.ArgumentParser(description="生成标准化报告（Markdown + Excel）")
    parser.add_argument("--target-profile", required=True, help="Agent 1 输出的 target-profile.json")
    parser.add_argument("--verified", required=True, help="Agent 3 输出的 verified-assets.json")
    parser.add_argument("--output-dir", required=True, help="输出目录")
    args = parser.parse_args()

    # ---- 加载数据 ----
    tp = load_json(args.target_profile) or {}
    verified = load_json(args.verified) or {}

    company = tp.get("company", {})
    tp_meta = tp.get("metadata", {})

    # Merge apps/mini_programs/quick_apps from target-profile
    verified["apps"] = tp.get("apps", [])
    verified["mini_programs"] = tp.get("mini_programs", [])
    verified["quick_apps"] = tp.get("quick_apps", [])

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # ---- 创建输出目录 ----
    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # ---- 生成 Markdown ----
    md_content = generate_md(company, verified, tp_meta, now)
    md_path = out_dir / "report.md"
    md_path.write_text(md_content, encoding="utf-8")
    print(f"Markdown report: {md_path}")

    # ---- 生成 Excel ----
    xlsx_path = out_dir / "report.xlsx"
    generate_xlsx(company, verified, tp_meta, now, str(xlsx_path))
    if xlsx_path.exists():
        print(f"Excel report: {xlsx_path}")
    else:
        print("[WARN] Excel generation skipped (openpyxl not available)")


if __name__ == "__main__":
    main()
