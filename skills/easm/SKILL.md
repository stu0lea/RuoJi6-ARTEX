---
name: easm
description: 外部攻击面管理（EASM）：输入公司名/域名/IP，自动完成 ICP 备案查询 → 资产发现 → 资产智能 → 标准化报告全流程。
mcps: fofa-quake-hunter, hunter-mcp, icp-query, scopesentry
---
# EASM — 外部攻击面管理

输入一个公司名、域名或 IP，按四阶段流水线自动完成攻击面发现、测绘、分析与报告。

```
用户输入（公司名 / 域名 / IP）
    │
    ▼
Phase 1: 目标情报 ──→ ICP 备案 + DNS 解析 → target-profile.json
    │
    ▼
Phase 2: 资产发现 ──→ Hunter 被动 + 子域名 + 端口/指纹 → 原始资产
    │
    ▼
Phase 3: 资产智能 ──→ 去重合并 + 标准化 → verified-assets.json
    │
    ▼
Phase 4: 报告生成 ──→ Markdown + Excel → report.md + report.xlsx
```

## 核心原则

- **Python 负责数据，LLM 负责推理** — 去重、合并、标准化由脚本完成，不手工拼 JSON
- **原始数据不修改** — 所有处理生成新文件，保留 raw/ 目录下的原始数据
- **所有结论可追溯** — 每条数据必须记录 source 字段
- **单步失败不终止** — 记录错误，继续执行可完成的步骤
- **Workspace 优先** — 如已有阶段输出，先读取复用，不重复执行

## Phase 1 — 目标情报

**目标**：建立 Target Profile（公司信息、域名列表、APP/小程序/快应用、IP 列表）。

### 输入路由

| 输入类型 | 处理 |
|----------|------|
| 公司名 | ICP 查询 4 种类型全量分页 → DNS → 原站 IP 判断 |
| 域名 | 去 www → ICP 反查公司名 → 全量扩展 → DNS |
| IP / IP段 / APP / 备案号 | 直接记录，不做扩展 |

### 工具

| 工具 | 用途 |
|------|------|
| `mcp__icp-query__icp_query` | ICP 备案查询 |
| `mcp__icp-query__icp_query_types` | 查询允许的类型列表 |
| `python3 /app/skills/easm/scripts/dns_resolve.py` | DNS 批量解析 |
| `python3 /app/skills/easm/scripts/build_profile.py` | 构建 Target Profile |

### 步骤

1. **ICP 查询**：识别输入类型，按路由执行。公司名/域名走全量分页（web + app + mapp + kapp），逐页直到拿完。保存原始数据到 `raw/icp_*.json`。

2. **DNS 解析**：将所有域名写入 `raw/domains.txt`（含 www 和裸域名，跳过中文 IDN），运行：
   ```bash
   python3 /app/skills/easm/scripts/dns_resolve.py --input raw/domains.txt > raw/dns_result.json
   ```

3. **构建 Target Profile**：
   ```bash
   python3 /app/skills/easm/scripts/build_profile.py \
     --icp-web raw/icp_web.json --icp-app raw/icp_app.json \
     --icp-mapp raw/icp_mapp.json --icp-kapp raw/icp_kapp.json \
     --dns raw/dns_result.json -o target-profile.json
   ```

4. **审核 pending_ip_review**：读取 target-profile.json 中的 `pending_ip_review`，根据 CNAME 链判断 CDN/WAF。无 CNAME + 有 A 记录 → 原站 IP → 加入 ips[]。删除 `pending_ip_review`，更新 metadata。

### 输出目录

```
workspace/<项目名>/agent1-target-intelligence/
├── raw/  (icp_*.json, domains.txt, dns_result.json)
└── target-profile.json
```

## Phase 2 — 资产发现

**目标**：基于 Target Profile 执行子域名收集和端口/指纹扫描。

### 工作流

```
读取 target-profile.json
    │
    ├── 有根域名 → Phase 2a: Hunter 被动搜索根域名（近半年数据）
    │            → Phase 2b: ScopeSentry 子域名收集
    │            → 查询新子域名 → 合并去重
    │            → Phase 2c: ScopeSentry 端口/指纹/资产测绘
    │
    └── 只有 IP → 直接 Phase 2c
```

### 工具

| 工具 | 用途 |
|------|------|
| `mcp__hunter-mcp__hunter_search` | 鹰图被动搜索子域名 |
| `mcp__scopesentry__*` | ScopeSentry 主动扫描平台 |
| `python3 /app/skills/easm/scripts/merge_subdomains.py` | 子域名合并去重 |

### 步骤

**Phase 2a — Hunter 被动搜索**

对每个根域名查询：`hunter_search(search='domain="<根域名>"', page_size=100, fields="ip,port,domain")`。提取子域名保存到 `raw/phase2a_hunter_subdomains.json`。

**Phase 2b — 子域名主动收集**

ScopeSentry 创建子域名扫描任务（参考 scopesentry skill），完成后查询子域名资产，合并去重：
```bash
python3 /app/skills/easm/scripts/merge_subdomains.py \
  --hunter raw/phase2a_hunter_subdomains.json \
  --target-profile target-profile.json \
  -o raw/phase2b_all_subdomains.json
```

**Phase 2c — 端口/指纹扫描**

对全部子域名创建 ScopeSentry 端口扫描任务。完成后查询 Web 资产和 IP 资产，保存到 `raw/phase2c_web_assets.json` 和 `raw/phase2c_ip_assets.json`。

### 输出目录

```
workspace/<项目名>/agent2-asset-discovery/raw/
├── phase2a_hunter_subdomains.json
├── phase2b_all_subdomains.json
├── phase2c_web_assets.json
└── phase2c_ip_assets.json
```

## Phase 3 — 资产智能

**目标**：对原始数据去重、合并、标准化。

```bash
python3 /app/skills/easm/scripts/build_verified.py \
  --target-profile target-profile.json \
  --web-assets raw/phase2c_web_assets.json \
  --ip-assets raw/phase2c_ip_assets.json \
  -o verified-assets.json
```

脚本自动完成：IP↔域名映射、Web 资产 URL 去重（IP:Port+BodyHash）、端口服务聚合。

LLM 审核 verified-assets.json 中的异常记录和 metadata 统计。

输出：`workspace/<项目名>/agent3-asset-intelligence/verified-assets.json`

## Phase 4 — 报告生成

```bash
python3 /app/skills/easm/scripts/build_report.py \
  --target-profile target-profile.json \
  --verified-assets verified-assets.json \
  --output-dir .
```

报告内容：概览 / IP与域名 / Web资产 / 端口服务 / APP应用。同时生成 Markdown 和 Excel。

输出：`workspace/<项目名>/agent4-report/report.md` + `report.xlsx`

## 异常处理

| 阶段 | 异常 | 处理 |
|------|------|------|
| Phase 1 | ICP 查询无结果 | DNS 仍执行（如有域名） |
| Phase 1 | DNS 解析失败 | 记录 error，继续 build_profile |
| Phase 2 | Hunter 无结果 | 跳过，继续子域名收集 |
| Phase 2 | ScopeSentry 任务失败 | 保存已查到的部分结果 |
| Phase 3 | 输入文件缺失 | 跳过对应部分，notes 记录 |
| Phase 4 | Excel 生成失败 | 至少保证 Markdown 输出 |
