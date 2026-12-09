// 报文渲染脚本：完全复刻 Burp Suite 报文视图（浅色主题）。
// 语法高亮使用 highlight.js（http/json/xml），Burp 配色通过 CSS 映射 token 实现。
// 用法：node render-burp.js <request.http> <response.http> <out.png>
// 依赖：系统 Chrome（channel:'chrome'）+ highlight.js。
const { chromium } = require("playwright-core");
const hljs = require("highlight.js");
const fs = require("fs");
const path = require("path");

// 用 highlight.js 高亮整段报文，再按原始换行拆成行（保留跨行 span 的正确性）。
// http 语言会自动识别请求行/响应行/header，并按 Content-Type 嵌套高亮 json/xml body。
function highlightPacket(raw) {
  const value = hljs.highlight(raw, { language: "http" }).value;
  return value.split("\n");
}

// ---- 内联 SVG 图标（描边风格，复刻 Burp 图标质感）----
// 通用：14px 描边图标
const ic = (inner, opts = {}) =>
  `<svg class="ic${opts.cls ? " " + opts.cls : ""}" viewBox="0 0 24 24"${opts.fill ? ` fill="${opts.fill}"` : ' fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"'}>${inner}</svg>`;

const IC = {
  // 单齿轮（工具栏设置按钮，描边风格：外圈齿 + 中心圆孔）
  gear: ic(`<circle cx="12" cy="12" r="3"/><path d="M12 2.9l1.42 2.86 3.16-.77.77 3.16L20.2 9.6l-1.68 2.4 1.68 2.4-2.85 1.42-.77 3.16-3.16-.77L12 21.1l-1.42-2.86-3.16.77-.77-3.16L3.8 14.4l1.68-2.4L3.8 9.6l2.85-1.42.77-3.16 3.16.77z"/>`),
  // 左/右翻页箭头
  chevL: ic(`<path d="M14.5 6.5 8.5 12l6 5.5"/>`),
  chevR: ic(`<path d="M9.5 6.5 15.5 12l-6 5.5"/>`),
  // 下拉小三角
  caret: ic(`<path d="M7 10.5 12 15l5-4.5"/>`, {}),
  // 暂停（蓝色，响应面板标题行）
  pause: `<svg class="ic" viewBox="0 0 24 24" fill="#2f6fb5"><rect x="7.5" y="5.5" width="3" height="13" rx="1"/><rect x="13.5" y="5.5" width="3" height="13" rx="1"/></svg>`,
  // 菜单（≡）
  menu: ic(`<path d="M4.5 7h15M4.5 12h15M4.5 17h15"/>`),
  // 左右布局（当前激活，蓝色）：两个并排竖矩形
  layoutLR: `<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="#2f6fb5" stroke-width="1.8" stroke-linejoin="round"><rect x="3" y="5.5" width="8" height="13" rx="1.2"/><rect x="13" y="5.5" width="8" height="13" rx="1.2"/></svg>`,
  // 上下布局：两个堆叠横矩形
  layoutTB: ic(`<rect x="5.5" y="3" width="13" height="8" rx="1.2"/><rect x="5.5" y="13" width="13" height="8" rx="1.2"/>`),
  // 全屏布局：四角展开
  layoutFull: ic(`<path d="M8.5 3.5H5.5a2 2 0 0 0-2 2v3M15.5 3.5h3a2 2 0 0 1 2 2v3M8.5 20.5H5.5a2 2 0 0 1-2-2v-3M15.5 20.5h3a2 2 0 0 0 2-2v-3"/>`),
  // 禁止眼睛（eye-off：眼睛轮廓 + 瞳孔 + 斜线，请求面板页签行第一个图标）
  eyeoff: ic(`<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><path d="M1.5 1.5l21 21"/>`),
  // 蓝色圆角文档图标（白色横线）
  doc: `<svg class="ic" viewBox="0 0 24 24"><rect x="3.5" y="3.5" width="17" height="17" rx="3" fill="#2f6fb5"/><path d="M7.5 8h9M7.5 12h9M7.5 16h6" stroke="#fff" stroke-width="1.8" stroke-linecap="round" fill="none"/></svg>`,
  // 换行（word wrap）
  wrap: ic(`<path d="M4 6.5h16M4 16.5h9.5a3.75 3.75 0 1 0 0-7.5H12"/><path d="M14.5 12 12 9.5 14.5 7"/>`, {}),
};

function renderColumn(title, raw, isResponse) {
  const hlLines = highlightPacket(raw);
  // 末尾补 2 行空行号（Burp 底部留白）
  const rows = hlLines.concat(["", ""]);
  const gutter = rows.map((_, i) => `<div class="ln">${i + 1}</div>`).join("");
  const content = rows.map((h) => (h.trim() === "" ? `<div class="row"></div>` : `<div class="row">${h}</div>`)).join("\n");

  const tabs = isResponse
    ? '<span class="tab act">美化</span><span class="tab">Raw</span><span class="tab">Hex</span><span class="tab">页面渲染</span>'
    : '<span class="tab act">美化</span><span class="tab">Raw</span><span class="tab">Hex</span>';

  // 页签行右侧图标组（对照真实 Burp：请求面板 禁止眼睛 + 蓝文档 + \N + ≡；响应面板 文档 + \N + ≡）
  const tools = isResponse
    ? `${IC.doc}<span class="lntxt">\\n</span>${IC.menu}`
    : `${IC.eyeoff}${IC.doc}<span class="lntxt">\\n</span>${IC.menu}`;

  // 响应面板标题行右侧：布局切换（左右布局[蓝色激活] / 上下布局 / 全屏布局）
  const pheadRight = isResponse
    ? `<span class="seggrp"><span class="tri">${IC.layoutLR}</span><span class="tri">${IC.layoutTB}</span><span class="tri">${IC.layoutFull}</span></span>`
    : "";

  return `
  <div class="panel">
    <div class="phead"><span class="ptitle">${title}</span>${pheadRight}</div>
    <div class="pbody">
      <div class="gutter">${gutter}</div>
      <div class="code">
        <div class="pbodytabs">${tabs}<span class="tools">${tools}</span></div>
        ${content}
      </div>
    </div>
  </div>`;
}

async function main() {
  const reqFile = process.argv[2];
  const respFile = process.argv[3];
  const outFile = process.argv[4];
  const reqRaw = fs.readFileSync(reqFile, "utf8").replace(/\r\n/g, "\n");
  const respRaw = fs.readFileSync(respFile, "utf8").replace(/\r\n/g, "\n");

  const html = `<!DOCTYPE html>
<html><head><meta charset="utf-8"><style>
* { margin:0; padding:0; box-sizing:border-box; }
body { background:#fff; font-family: "Segoe UI", "Microsoft YaHei", sans-serif; }
.wrap { width:1180px; background:#fff; padding:8px; }
.toolbar { display:flex; align-items:center; gap:6px; padding:4px 4px 8px 4px; background:#fff; margin-bottom:4px; }
.btn { padding:3px 14px; font-size:12px; border-radius:3px; }
.btn.send { background:#ff6e22; color:#fff; font-weight:600; }
.btn.ghost { background:#fff; color:#333; border:1px solid #c8c8c8; }
.ibtn { display:inline-flex; align-items:center; justify-content:center; width:26px; height:24px; background:#fff; border:1px solid #c8c8c8; border-radius:3px; color:#555; }
.split { display:inline-flex; align-items:stretch; border:1px solid #c0c0c0; border-radius:3px; background:#e9e9e9; overflow:hidden; }
.split .part { padding:3px 8px; font-size:12px; color:#444; display:flex; align-items:center; }
.split .part.dn { font-size:8px; color:#888; border-left:1px solid #c0c0c0; padding:3px 5px; }
.tricons { margin-left:auto; display:flex; gap:12px; align-items:center; }
/* SVG 图标基础样式 */
.ic { width:14px; height:14px; display:block; }
.lntxt { font-size:11.5px; color:#555; font-family: Consolas, "Courier New", monospace; letter-spacing:0; }
/* 响应面板标题行右侧三段图标（蓝⏸ / ≡ / ■） */
.seggrp { margin-left:auto; display:inline-flex; gap:10px; align-items:center; }
.tri { display:flex; align-items:center; justify-content:center; }
.tri.pause .ic { width:15px; height:15px; }
.split .part { padding:3px 8px; font-size:12px; color:#444; display:flex; align-items:center; }
.split .part.dn { border-left:1px solid #c0c0c0; padding:3px 4px; }
.split .part.dn .ic { width:10px; height:10px; color:#888; }
.split .part .ic { color:#555; }
.tico { font-size:13px; color:#555; display:inline-flex; align-items:center; }
.tico.blue { color:#2f6fb5; }
/* 蓝色圆角文档图标：内部白色横线（复刻 Burp 的格式化图标） */
.wsq { position:relative; width:14px; height:14px; background:#2f6fb5; border-radius:3px; display:inline-block; }
.wsq::before { content:""; position:absolute; left:3px; right:3px; top:4px; height:1.5px; background:#fff; box-shadow:0 3px 0 #fff, 0 6px 0 #fff; }
.cols { display:flex; gap:6px; }
.panel { flex:1; background:#fff; border:1px solid #c8c8c8; border-radius:3px; overflow:hidden; }
.phead { padding:5px 10px; background:#fff; display:flex; align-items:center; }
.ptitle { font-size:13px; font-weight:600; color:#222; }
.pbody { display:flex; font-family: Consolas, "Courier New", monospace; font-size:12.5px; line-height:1.5; border-top:1px solid #ececec; }
.gutter { padding:4px 0; text-align:right; color:#b0b0b0; border-right:1px solid #f0f0f0; min-width:28px; user-select:none; }
.gutter .ln { padding:0 6px; }
.code { padding:4px 10px 4px 8px; color:#222; flex:1; min-width:0; }
.pbodytabs { display:flex; gap:14px; align-items:center; padding:2px 0 6px 0; margin-bottom:4px; border-bottom:1px solid #ececec; }
.tab { font-size:12px; color:#666; padding:2px 0; border-bottom:2px solid transparent; font-family: "Segoe UI","Microsoft YaHei",sans-serif; }
.tab.act { color:#ff6e22; border-bottom-color:#ff6e22; font-weight:600; }
.tools { margin-left:auto; display:flex; gap:9px; align-items:center; font-size:12px; color:#888; }
.tools .ic { width:13px; height:13px; color:#666; }
.row { min-height:1.5em; word-wrap:break-word; overflow-wrap:break-word; white-space:pre-wrap; }

/* Burp 配色映射（highlight.js token -> 颜色） */
.hljs-keyword { color:#e53935; font-weight:700; }  /* 请求方法 GET/POST */
.hljs-meta { color:#e53935; font-weight:700; }     /* 协议 HTTP/1.1 */
.hljs-number { color:#e53935; font-weight:700; }   /* 状态码 200/301 */
.hljs-attribute { color:#111; font-weight:600; }   /* header 名 */
.hljs-attr { color:#1a5fb4; }                      /* JSON 键名 */
.hljs-string { color:#2ba245; }                    /* 字符串值 / 路径 */
.hljs-literal { color:#666; }                      /* true/false/null */
.hljs-punctuation { color:#333; }                  /* 冒号/花括号 */
.hljs-name { color:#1a5fb4; }                      /* HTML 标签名 */
.hljs-built_in { color:#666; }
</style></head><body>
<div class="wrap">
  <div class="toolbar">
    <span class="btn send">发送</span>
    <span class="ibtn">${IC.gear}</span>
    <span class="btn ghost">取消</span>
    <span class="split"><span class="part">${IC.chevL}</span><span class="part dn">${IC.caret}</span></span>
    <span class="split"><span class="part">${IC.chevR}</span><span class="part dn">${IC.caret}</span></span>
  </div>
  <div class="cols">
    ${renderColumn("请求", reqRaw, false)}
    ${renderColumn("响应", respRaw, true)}
  </div>
</div>
</body></html>`;

  const htmlFile = path.join(path.dirname(outFile), path.basename(outFile, ".png") + ".html");
  fs.writeFileSync(htmlFile, html);

  const browser = await chromium.launch({ channel: "chrome", headless: true });
  const page = await browser.newPage({ viewport: { width: 1220, height: 900 }, deviceScaleFactor: 2 });
  await page.setContent(html, { waitUntil: "networkidle" });
  const el = await page.$(".wrap");
  await el.screenshot({ path: outFile });
  await browser.close();
  console.log("rendered:", outFile);
}

main().catch((e) => { console.error(e); process.exit(1); });
