package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func testBinding(id int64, method, url string) db.FindingTrafficBinding {
	return db.FindingTrafficBinding{
		ID:   id,
		Role: "proof",
		Snapshot: db.TrafficEvidenceSnapshot{
			Method:   method,
			URL:      url,
			Status:   200,
			ReqHead:  method + " " + url + " HTTP/1.1\nHost: example.com",
			RespHead: "HTTP/1.1 200 OK\nContent-Type: text/plain",
		},
	}
}

func fakeLoader(bodies map[string]string) PacketLoader {
	return func(_ *db.DBFinding, b *db.FindingTrafficBinding, side string) PacketData {
		key := side + "-" + itoa(b.ID)
		body, ok := bodies[key]
		if !ok {
			return PacketData{Total: 0}
		}
		return PacketData{Body: []byte(body), Total: int64(len(body))}
	}
}

func itoa(id int64) string {
	const digits = "0123456789"
	if id == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for id > 0 {
		i--
		buf[i] = digits[id%10]
		id /= 10
	}
	return string(buf[i:])
}

func TestInlineStepPacketsAttachesDeclaredBindings(t *testing.T) {
	report := "# x\n\n## 复现步骤\n\n" +
		"### 步骤 1：基线\n\n- **证据来源**：绑定流量 baseline / binding 38。\n\n" +
		"```http\nGET /baseline HTTP/1.1\nHost: example.com\n```\n\n" +
		"![step-1](findings/screenshots/finding-1-step-1.png)\n\n" +
		"### 步骤 2：验证\n\n- **证据来源**：绑定流量 binding 39、40。\n\n" +
		"### 步骤 3：无绑定\n\n只观察，不引用流量。\n\n## 修复建议\n\n修。\n"
	f := &db.DBFinding{
		ID: 1,
		TrafficBindings: []db.FindingTrafficBinding{
			testBinding(38, "GET", "/baseline"),
			testBinding(39, "GET", "/a"),
			testBinding(40, "GET", "/b"),
			testBinding(42, "GET", "/unused"),
		},
	}
	out := inlineStepPackets(report, f, InlineOptions{Load: fakeLoader(map[string]string{
		"request-38":  "req38",
		"response-38": "resp38",
		"request-39":  "req39",
		"request-40":  "req40",
	})})

	step1 := sectionBetween(out, "### 步骤 1", "### 步骤 2")
	if !strings.Contains(step1, "- **请求包（证据ID 38）**：") || !strings.Contains(step1, "req38") ||
		!strings.Contains(step1, "- **响应包（证据ID 38）**：") || !strings.Contains(step1, "resp38") {
		t.Fatalf("步骤 1 未附上 #38 的请求/响应:\n%s", step1)
	}
	if got := strings.Count(step1, "GET /baseline HTTP/1.1"); got != 1 {
		t.Fatalf("AI 手写的 http 块应被绑定报文替换，实际出现 %d 次:\n%s", got, step1)
	}
	if !strings.Contains(step1, "- **证据来源**：已绑定真实流量（证据ID 38 / 用途：漏洞证明）") {
		t.Fatalf("证据来源行应规范化:\n%s", step1)
	}
	reqAt := strings.Index(step1, "请求包（证据ID 38）")
	respAt := strings.Index(step1, "响应包（证据ID 38）")
	shotAt := strings.Index(step1, "![step-1]")
	if reqAt < 0 || respAt < reqAt || shotAt < respAt {
		t.Fatalf("顺序应为 请求包 → 响应包 → 截图:\n%s", step1)
	}
	evAt := strings.Index(step1, "- **证据来源**：")
	if evAt < 0 || reqAt < evAt {
		t.Fatalf("顺序应为 证据来源 → 请求包:\n%s", step1)
	}

	step2 := sectionBetween(out, "### 步骤 2", "### 步骤 3")
	if !strings.Contains(step2, "req39") || !strings.Contains(step2, "req40") {
		t.Fatalf("步骤 2 未附上 #39/#40:\n%s", step2)
	}

	step3 := sectionBetween(out, "### 步骤 3", "## 修复建议")
	if strings.Contains(step3, "证据ID 42") || strings.Contains(step3, "req42") {
		t.Fatalf("未声明的 #42 不应附加:\n%s", step3)
	}
	if !strings.Contains(step3, "只观察") {
		t.Fatalf("无绑定步骤正文不应丢失:\n%s", step3)
	}
}

func TestInlineStepPacketsCanonicalEvidenceSource(t *testing.T) {
	report := "## 复现步骤\n\n" +
		"### 步骤 1：基线\n\n" +
		"- **证据来源（已绑定真实流量 binding 30 / traffic_id `1796830249-0775`，role=baseline）**：\n\n" +
		"  真实响应（binding 30）：\n\n" +
		"  ```http\n  HTTP/1.1 200 OK\n  ```\n\n" +
		"![步骤 1 截图](findings/screenshots/finding-1-step-1.png)\n"
	binding := testBinding(30, "GET", "/api/install")
	binding.Role = "baseline"
	binding.Snapshot.SourceTrafficID = "1796830249-0775"
	f := &db.DBFinding{ID: 1, TrafficBindings: []db.FindingTrafficBinding{binding}}
	out := inlineStepPackets(report, f, InlineOptions{Load: fakeLoader(map[string]string{
		"request-30":  "req30",
		"response-30": "resp30",
	})})

	want := "- **证据来源**：已绑定真实流量（证据ID 30 / 流量ID 1796830249-0775 / 用途：对照基线）"
	if !strings.Contains(out, want) {
		t.Fatalf("证据来源应为 %q:\n%s", want, out)
	}
	if strings.Contains(out, "**证据来源（") {
		t.Fatalf("旧的括号式证据来源不应残留:\n%s", out)
	}
	evAt := strings.Index(out, want)
	reqAt := strings.Index(out, "请求包（证据ID 30 / 流量ID 1796830249-0775）")
	shotAt := strings.Index(out, "![步骤 1 截图]")
	if evAt < 0 || reqAt < evAt || shotAt < reqAt {
		t.Fatalf("顺序应为 证据来源 → 请求包 → 截图:\n%s", out)
	}
}

func TestInlineStepPacketsDecoratedEvidenceWithoutColon(t *testing.T) {
	report := "## 复现步骤\n\n" +
		"### 步骤 1：同族\n\n" +
		"- **证据来源（已绑定真实流量 binding 28 / traffic_id `x`，role=supporting）**，响应体节选（原样）：\n\n" +
		"  ```text\n  agent-excerpt\n  ```\n\n" +
		"- **截图**：\n\n" +
		"![步骤 1](findings/screenshots/a.png)\n"
	binding := testBinding(28, "GET", "/category")
	binding.Role = "supporting"
	binding.Snapshot.SourceTrafficID = "1796830231-0730"
	f := &db.DBFinding{ID: 1, TrafficBindings: []db.FindingTrafficBinding{binding}}
	out := inlineStepPackets(report, f, InlineOptions{Load: fakeLoader(map[string]string{
		"request-28":  "req28",
		"response-28": "resp28",
	})})

	want := "- **证据来源**：已绑定真实流量（证据ID 28 / 流量ID 1796830231-0730 / 用途：辅助证据）"
	if !strings.Contains(out, want) {
		t.Fatalf("无冒号的装饰证据来源应规范化:\n%s", out)
	}
	if strings.Contains(out, "**证据来源（") {
		t.Fatalf("旧括号式证据来源不应残留:\n%s", out)
	}
	if strings.Contains(out, "响应体节选") || strings.Contains(out, "agent-excerpt") {
		t.Fatalf("证据来源后的 AI 正文应删除:\n%s", out)
	}
}

func TestInlineStepPacketsTruncatesAndHandlesBinary(t *testing.T) {
	report := "## 复现步骤\n\n### 步骤 1：大响应\n\n- **证据来源**：binding 7。\n"
	f := &db.DBFinding{ID: 1, TrafficBindings: []db.FindingTrafficBinding{testBinding(7, "GET", "/big")}}
	big := strings.Repeat("A", 100)
	out := inlineStepPackets(report, f, InlineOptions{MaxBytes: 32, Load: func(_ *db.DBFinding, b *db.FindingTrafficBinding, side string) PacketData {
		if side == "request" {
			return PacketData{Body: []byte(binaryBody()), Total: int64(len(binaryBody()))}
		}
		return PacketData{Body: []byte(big), Total: int64(len(big))}
	}})
	if !strings.Contains(out, "（报文已截断，原大小 100 字节") {
		t.Fatalf("缺少截断提示:\n%s", out)
	}
	if strings.Contains(out, strings.Repeat("A", 33)) {
		t.Fatalf("响应体超过上限未被截断:\n%s", out)
	}
	if !strings.Contains(out, "（二进制内容，共 4 字节，未内嵌") {
		t.Fatalf("缺少二进制提示:\n%s", out)
	}
}

func TestInlineStepPacketsUsesDecoratedEvidenceAndKeepsScreenshotCaption(t *testing.T) {
	report := "## 复现步骤\n\n" +
		"### 步骤 1：重复验证\n\n" +
		"- **实际结果**：与 binding 26 完全相同，本次引用 binding 27。\n" +
		"- **证据来源（已绑定真实流量 binding 27 / traffic_id `x`，role=verification）**：\n\n" +
		"  响应体摘要。\n\n" +
		"- **浏览器直接访问同一 URL 的页面回显**（真实浏览器窗口截图，含地址栏）：\n\n" +
		"  ![步骤 1 截图](findings/screenshots/finding-1-step-1.png)\n\n" +
		"- **解析出的字段**：只保留结论。\n"
	f := &db.DBFinding{
		ID: 1,
		TrafficBindings: []db.FindingTrafficBinding{
			testBinding(26, "GET", "/a"),
			testBinding(27, "GET", "/b"),
		},
	}
	out := inlineStepPackets(report, f, InlineOptions{Load: fakeLoader(map[string]string{
		"request-26":  "req26",
		"response-26": "resp26",
		"request-27":  "req27",
		"response-27": "resp27",
	})})

	if strings.Contains(out, "证据ID 26") || strings.Contains(out, "req26") {
		t.Fatalf("其他句子里提到的 binding 26 不应被附加:\n%s", out)
	}
	if !strings.Contains(out, "请求包（证据ID 27）") || !strings.Contains(out, "resp27") {
		t.Fatalf("未识别带括号的证据来源 binding 27:\n%s", out)
	}
	if strings.Contains(out, "响应体摘要") {
		t.Fatalf("证据来源下的说明文字应删除:\n%s", out)
	}
	if !strings.Contains(out, "- **证据来源**：已绑定真实流量（证据ID 27 / 用途：漏洞证明）") {
		t.Fatalf("证据来源行应规范化:\n%s", out)
	}
	reqAt := strings.Index(out, "请求包（证据ID 27）")
	captionAt := strings.Index(out, "- **浏览器直接访问同一 URL 的页面回显**")
	shotAt := strings.Index(out, "![步骤 1 截图]")
	afterAt := strings.Index(out, "- **解析出的字段**")
	if reqAt < 0 || captionAt < reqAt || shotAt < captionAt || afterAt < shotAt {
		t.Fatalf("顺序应为 请求包 → 截图标题 → 截图 → 后续分析: req=%d caption=%d shot=%d after=%d\n%s",
			reqAt, captionAt, shotAt, afterAt, out)
	}
}

func TestInlineStepPacketsReplacesEvidenceBlockBody(t *testing.T) {
	report := "## 复现步骤\n\n" +
		"### 步骤 1：读取\n\n" +
		"- **操作**：匿名请求文件。\n" +
		"- **证据来源**：binding 5。\n\n" +
		"  响应体原文：\n" +
		"  ```text\n" +
		"  hello\n" +
		"  ```\n\n" +
		"- **截图**：\n\n" +
		"  ![步骤 1 截图](findings/screenshots/finding-1-step-1.png)\n\n" +
		"- **结论**：ok。\n"
	f := &db.DBFinding{ID: 1, TrafficBindings: []db.FindingTrafficBinding{testBinding(5, "GET", "/f")}}
	out := inlineStepPackets(report, f, InlineOptions{Load: fakeLoader(map[string]string{
		"request-5":  "req5",
		"response-5": "resp5",
	})})

	detailAt := strings.Index(out, "hello")
	reqAt := strings.Index(out, "请求包（证据ID 5）")
	respAt := strings.Index(out, "响应包（证据ID 5）")
	captionAt := strings.Index(out, "- **截图**")
	shotAt := strings.Index(out, "![步骤 1 截图]")
	afterAt := strings.Index(out, "- **结论**")
	if detailAt >= 0 {
		t.Fatalf("证据块内的正文应随块删除:\n%s", out)
	}
	if reqAt < 0 || respAt < reqAt ||
		captionAt < respAt || shotAt < captionAt || afterAt < shotAt {
		t.Fatalf("顺序应为 证据来源行 → 请求包 → 响应包 → 截图标题 → 截图 → 后续分析: req=%d resp=%d caption=%d shot=%d after=%d\n%s",
			reqAt, respAt, captionAt, shotAt, afterAt, out)
	}
	if strings.Count(out, "\n- **截图**") != 1 {
		t.Fatalf("截图标题重复:\n%s", out)
	}
}

func TestInlineStepPacketsKeepsAgentEvidenceWhenBindingMissing(t *testing.T) {
	report := "## 复现步骤\n\n" +
		"### 步骤 1：验证\n\n" +
		"- **证据来源**：binding 39、40。\n\n" +
		"  响应体原文：\n" +
		"  ```text\n" +
		"  agent-copied\n" +
		"  ```\n"
	f := &db.DBFinding{ID: 1, TrafficBindings: []db.FindingTrafficBinding{testBinding(39, "GET", "/a")}}
	out := inlineStepPackets(report, f, InlineOptions{Load: fakeLoader(map[string]string{
		"request-39":  "req39",
		"response-39": "resp39",
	})})

	if !strings.Contains(out, "agent-copied") || !strings.Contains(out, "响应体原文") {
		t.Fatalf("绑定只命中一部分时不应删除 agent 原文:\n%s", out)
	}
	if !strings.Contains(out, "请求包（证据ID 39）") {
		t.Fatalf("已命中的 #39 仍应附上:\n%s", out)
	}
}

func TestInlineStepPacketsKeepsAgentTranscriptWithoutBindings(t *testing.T) {
	report := "## 复现步骤\n\n" +
		"### 步骤 1：手工复现\n\n" +
		"- **操作**：本步骤没有引用任何已绑定流量。\n\n" +
		"```http\nGET /manual HTTP/1.1\nHost: example.com\n```\n\n" +
		"- **截图**：\n\n" +
		"  ![步骤 1 截图](findings/screenshots/finding-1-step-1.png)\n"
	f := &db.DBFinding{ID: 1, TrafficBindings: []db.FindingTrafficBinding{testBinding(5, "GET", "/f")}}
	out := inlineStepPackets(report, f, InlineOptions{Load: fakeLoader(map[string]string{
		"request-5":  "req5",
		"response-5": "resp5",
	})})

	if !strings.Contains(out, "```http\nGET /manual HTTP/1.1") {
		t.Fatalf("无绑定步骤的 agent 报文应原样保留:\n%s", out)
	}
	if strings.Contains(out, "证据ID 5") {
		t.Fatalf("未声明的绑定不应附加:\n%s", out)
	}
}

func TestInlineStepPacketsDropsDanglingTranscriptCaption(t *testing.T) {
	report := "## 复现步骤\n\n" +
		"### 步骤 1：验证\n\n" +
		"- **证据来源**：binding 38。\n" +
		"- **实际结果**：见下方报文。\n\n" +
		"真实响应（binding 38，节选）：\n\n" +
		"```http\nHTTP/1.1 200 OK\n```\n\n" +
		"- **截图**：\n\n" +
		"  ![步骤 1 截图](findings/screenshots/finding-1-step-1.png)\n"
	f := &db.DBFinding{ID: 1, TrafficBindings: []db.FindingTrafficBinding{testBinding(38, "GET", "/a")}}
	out := inlineStepPackets(report, f, InlineOptions{Load: fakeLoader(map[string]string{
		"request-38":  "req38",
		"response-38": "resp38",
	})})

	if strings.Contains(out, "真实响应（binding 38") {
		t.Fatalf("悬空的报文引导语应删除:\n%s", out)
	}
	if got := strings.Count(out, "HTTP/1.1 200 OK"); got != 1 {
		t.Fatalf("响应头应只保留绑定快照的一份，实际 %d 次:\n%s", got, out)
	}
}

func TestInlineStepPacketsDropsBareFenceAfterTranscriptCaption(t *testing.T) {
	report := "## 复现步骤\n\n" +
		"### 步骤 1：验证\n\n" +
		"- **证据来源**：binding 41。\n\n" +
		"真实响应体片段（binding 41，共 46397 字节，此处为开头）：\n" +
		"```\n" +
		"agent-excerpt\n" +
		"```\n\n" +
		"已确证泄露的字段：\n\n" +
		"| 类别 | 值 |\n|---|---|\n| 表名 | content_news |\n"
	f := &db.DBFinding{ID: 1, TrafficBindings: []db.FindingTrafficBinding{testBinding(41, "GET", "/category")}}
	out := inlineStepPackets(report, f, InlineOptions{Load: fakeLoader(map[string]string{
		"request-41":  "req41",
		"response-41": "resp41",
	})})

	if strings.Contains(out, "真实响应体片段") || strings.Contains(out, "agent-excerpt") {
		t.Fatalf("裸围栏的 agent 报文片段应随引导语删除:\n%s", out)
	}
	if !strings.Contains(out, "resp41") {
		t.Fatalf("绑定响应应保留:\n%s", out)
	}
	if strings.Contains(out, "已确证泄露的字段") {
		t.Fatalf("证据来源分组下的派生说明应删除:\n%s", out)
	}
}

func TestInlineStepPacketsDropsEvidenceResidualBeforeScreenshot(t *testing.T) {
	report := "## 复现步骤\n\n" +
		"### 步骤 1：验证\n\n" +
		"- **证据来源**：binding 42。\n\n" +
		"浏览器型 UA 的匿名请求：\n\n" +
		"> gzip 压缩后的长度与正文一致。\n\n" +
		"- **截图**：\n\n" +
		"![步骤 1 截图](findings/screenshots/finding-1-step-1.png)\n\n" +
		"- **结论**：匿名访问成功。\n"
	f := &db.DBFinding{ID: 1, TrafficBindings: []db.FindingTrafficBinding{testBinding(42, "GET", "/admin")}}
	out := inlineStepPackets(report, f, InlineOptions{Load: fakeLoader(map[string]string{
		"request-42":  "req42",
		"response-42": "resp42",
	})})

	for _, gone := range []string{"浏览器型 UA", "gzip 压缩后的长度"} {
		if strings.Contains(out, gone) {
			t.Fatalf("证据来源与截图之间的说明应删除 %q:\n%s", gone, out)
		}
	}
	evAt := strings.Index(out, "- **证据来源**：")
	respAt := strings.Index(out, "响应包（证据ID 42）")
	captionAt := strings.Index(out, "- **截图**")
	shotAt := strings.Index(out, "![步骤 1 截图]")
	afterAt := strings.Index(out, "- **结论**")
	if evAt < 0 || respAt < evAt || captionAt < respAt || shotAt < captionAt || afterAt < shotAt {
		t.Fatalf("顺序应为 证据来源 → 响应包 → 截图 → 结论:\n%s", out)
	}
}

func TestInlineStepPacketsWithoutEvidenceFallsBackToScreenshot(t *testing.T) {
	report := "## 复现步骤\n\n" +
		"### 步骤 1：无证据来源字段\n\n" +
		"- **操作**：本步骤使用 binding 6 验证。\n\n" +
		"![步骤 1 截图](findings/screenshots/finding-1-step-1.png)\n\n" +
		"补充说明。\n"
	f := &db.DBFinding{ID: 1, TrafficBindings: []db.FindingTrafficBinding{testBinding(6, "GET", "/g")}}
	out := inlineStepPackets(report, f, InlineOptions{Load: fakeLoader(map[string]string{
		"request-6":  "req6",
		"response-6": "resp6",
	})})

	reqAt := strings.Index(out, "请求包（证据ID 6）")
	shotAt := strings.Index(out, "![步骤 1 截图]")
	afterAt := strings.Index(out, "补充说明")
	if reqAt < 0 || shotAt < reqAt || afterAt < shotAt {
		t.Fatalf("无证据来源时应回退到截图前插入: req=%d shot=%d after=%d\n%s", reqAt, shotAt, afterAt, out)
	}
}

func TestLocalizeEvidenceTerms(t *testing.T) {
	in := "所有报文见 binding 38/39（traffic_id x，role=proof），响应正文见 binding 40 原文。"
	out := localizeEvidenceTerms(in)
	for _, gone := range []string{"binding", "traffic_id", "role="} {
		if strings.Contains(out, gone) {
			t.Fatalf("英文术语 %q 未翻译:\n%s", gone, out)
		}
	}
	for _, want := range []string{"证据ID 38/39", "流量ID", "用途：漏洞证明", "证据ID 40"} {
		if !strings.Contains(out, want) {
			t.Fatalf("缺少中文术语 %q:\n%s", want, out)
		}
	}
}

func binaryBody() string { return "\x00\xff\xfe\xfd" }

func TestStripWordExcludedSectionsDropsAnalystChapters(t *testing.T) {
	md := "# 标题\n\n## 受影响范围\n\n- 全站\n\n## 复现步骤\n\n### 步骤 1：验证\n\n- **操作**：访问。\n\n## 证据\n\n```\nraw\n```\n\n## PoC\n\npoc code\n\n## 根因分析\n\n根因。\n\n## 修复建议\n\n修复。\n\n## 备注\n\n内部备注。\n"
	out := stripWordExcludedSections(md)
	for _, gone := range []string{"## 受影响范围", "- 全站", "## 证据", "raw", "## PoC", "poc code", "## 备注", "内部备注"} {
		if strings.Contains(out, gone) {
			t.Fatalf("Word 报告不应包含 %q:\n%s", gone, out)
		}
	}
	for _, keep := range []string{"## 复现步骤", "### 步骤 1：验证", "- **操作**：访问。", "## 根因分析", "根因。", "## 修复建议", "修复。"} {
		if !strings.Contains(out, keep) {
			t.Fatalf("Word 报告丢失 %q:\n%s", keep, out)
		}
	}
}

func TestStripWordExcludedSectionsIgnoresFencedHeadings(t *testing.T) {
	md := "## 复现步骤\n\n### 步骤 1：读取\n\n```http\nGET / HTTP/1.1\n\n## 证据\n```\n\n## 备注\n\n删。\n"
	out := stripWordExcludedSections(md)
	if !strings.Contains(out, "## 证据") {
		t.Fatalf("代码块里的 ## 证据 不应被当作章节删除:\n%s", out)
	}
	if strings.Contains(out, "## 备注") || strings.Contains(out, "删。") {
		t.Fatalf("真实 ## 备注 章节应删除:\n%s", out)
	}
}

func TestNormalizeScreenshotCaptions(t *testing.T) {
	md := "## 复现步骤\n\n### 步骤 1：回显\n\n- **浏览器直接访问同一 URL 的页面回显**（真实浏览器窗口截图，含地址栏）：\n\n![shot](findings/screenshots/a.png)\n\n" +
		"### 步骤 2：裸图\n\n![shot2](findings/screenshots/b.png)\n\n" +
		"### 步骤 3：已有标题\n\n- **截图**：保持。\n\n![shot3](findings/screenshots/c.png)\n"
	out := normalizeScreenshotCaptions(md)
	if !strings.Contains(out, "- **截图**：浏览器直接访问同一 URL 的页面回显") {
		t.Fatalf("自定义截图标题未规范化:\n%s", out)
	}
	step2 := sectionBetween(out, "### 步骤 2", "### 步骤 3")
	if !strings.Contains(step2, "- **截图**：\n![shot2]") {
		t.Fatalf("裸图未补截图标题:\n%s", step2)
	}
	step3 := sectionBetween(out, "### 步骤 3", "EOF")
	if !strings.Contains(step3, "- **截图**：保持。") || strings.Contains(step3, "- **截图**：\n\n- **截图**") {
		t.Fatalf("已有截图标题被改动:\n%s", step3)
	}
}

func TestDefaultResponseCapIsShorterThanRequest(t *testing.T) {
	md := "## 复现步骤\n\n### 步骤 1：大响应\n\n- **证据来源**：binding 11。\n"
	f := &db.DBFinding{ID: 1, TrafficBindings: []db.FindingTrafficBinding{testBinding(11, "GET", "/big")}}
	big := strings.Repeat("A", DefaultResponseBytes+100)
	out := inlineStepPackets(md, f, InlineOptions{Load: func(_ *db.DBFinding, b *db.FindingTrafficBinding, side string) PacketData {
		return PacketData{Body: []byte(big), Total: int64(len(big))}
	}})
	if strings.Count(out, "（报文已截断，原大小") != 1 {
		t.Fatalf("应只截断响应包:\n%s", out)
	}
	if !strings.Contains(out, big) {
		t.Fatalf("请求包不应被截断:\n%s", out)
	}
	respStart := strings.Index(out, "响应包（证据ID 11）")
	if respStart < 0 {
		t.Fatalf("缺少响应包:\n%s", out)
	}
	if strings.Contains(out[respStart:], strings.Repeat("A", DefaultResponseBytes+1)) {
		t.Fatalf("响应包超过新上限未被截断:\n%s", out)
	}
}

func TestFindingsMarkdownForDocxDropsInternalSectionsKeepsSteps(t *testing.T) {
	md := "## 受影响范围\n\n- 全站\n\n## 复现步骤\n\n### 步骤 1：验证\n\n- **操作**：访问。\n- **证据来源**：binding 9。\n\n- **截图**：\n\n![步骤 1](findings/screenshots/finding-1-step-1.png)\n\n" +
		"## 证据\n\n```\nraw\n```\n\n## PoC\n\npoc\n\n## 根因分析\n\n根因。\n\n## 修复建议\n\n修。\n\n## 备注\n\n内部。\n"
	f := &db.DBFinding{
		ID:       1,
		Severity: "high",
		Name:     "测试",
		Report:   md,
		TrafficBindings: []db.FindingTrafficBinding{
			testBinding(9, "GET", "/x"),
		},
	}
	out := FindingsMarkdownForDocxWith([]*db.DBFinding{f}, time.Now(), InlineOptions{Load: fakeLoader(map[string]string{
		"request-9":  "req9",
		"response-9": "resp9",
	})})
	for _, gone := range []string{"受影响范围", "## 证据", "## PoC", "## 备注", "内部。"} {
		if strings.Contains(out, gone) {
			t.Fatalf("Word 报告不应包含 %q:\n%s", gone, out)
		}
	}
	for _, keep := range []string{"## 复现步骤", "### 步骤 1：验证", "- **操作**：访问。", "- **证据来源**：已绑定真实流量（证据ID 9 / 用途：漏洞证明）", "请求包（证据ID 9）", "req9", "resp9", "- **截图**：", "## 根因分析", "## 修复建议"} {
		if !strings.Contains(out, keep) {
			t.Fatalf("Word 报告丢失 %q:\n%s", keep, out)
		}
	}
	if strings.Contains(out, "- **流量**：") {
		t.Fatalf("Word 报告不应再输出「流量」分组标题:\n%s", out)
	}
}

func sectionBetween(s, start, end string) string {
	i := strings.Index(s, start)
	if i < 0 {
		return ""
	}
	rest := s[i+len(start):]
	if j := strings.Index(rest, end); j >= 0 {
		return rest[:j]
	}
	return rest
}
