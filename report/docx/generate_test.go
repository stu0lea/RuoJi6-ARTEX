package docx

import (
	"archive/zip"
	"bytes"
	"context"
	"image"
	"image/color"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

func TestGenerateProducesDocxWithTemplateArtworkOnly(t *testing.T) {
	findings := []*db.DBFinding{
		{
			ID:              1,
			Name:            "登录接口 SQL 注入",
			VulnClass:       "SQL注入",
			Severity:        "high",
			Status:          "confirmed",
			Summary:         "登录接口存在注入。",
			CreatedAt:       time.Date(2026, 11, 1, 10, 0, 0, 0, time.Local),
			TaskDescription: "某单位门户网站渗透测试",
			Report: "# 登录接口 SQL 注入\n\n## 概述\n\n`username` 参数存在注入。\n\n" +
				"## 复现步骤\n\n1. 访问登录页\n2. 提交 payload\n\n" +
				"## 证据\n\n```http\nPOST /login HTTP/1.1\nHost: example.com\n```\n\n" +
				"## 修复建议\n\n使用参数化查询。\n",
			TrafficBindings: []db.FindingTrafficBinding{{
				ID:        11,
				FindingID: 1,
				Role:      "request",
				Snapshot: db.TrafficEvidenceSnapshot{
					URL:    "http://example.com/login",
					Method: "POST",
					Status: 200,
				},
			}},
			EvidenceVersion: 3,
		},
		{
			ID:              2,
			Name:            "后台未授权访问",
			VulnClass:       "未授权访问",
			Severity:        "critical",
			Status:          "confirmed",
			Summary:         "后台可直接访问。",
			CreatedAt:       time.Date(2026, 11, 2, 10, 0, 0, 0, time.Local),
			TaskDescription: "某单位门户网站渗透测试",
			Report:          "# 后台未授权访问\n\n## 概述\n\n后台页面无需登录。\n\n## 修复建议\n\n增加鉴权。\n",
		},
	}
	out, err := Generate(context.Background(), GenerateOptions{
		TaskDesc: "某单位门户网站渗透测试",
		Date:     "2026年11月12日",
	}, findings, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	files := readZip(t, out)
	doc := string(files["word/document.xml"])
	for _, bad := range []string{"{{", "{%", "}}", "%}"} {
		if strings.Contains(doc, bad) {
			t.Fatalf("模板标签残留: %s", bad)
		}
	}
	for _, want := range []string{
		"某单位门户网站渗透测试",
		"2026年11月12日",
		"登录接口 SQL 注入",
		"后台未授权访问",
		"使用参数化查询",
	} {
		if !strings.Contains(doc, want) {
			t.Fatalf("document missing %q", want)
		}
	}
	if strings.Contains(doc, "POST /login HTTP/1.1") {
		t.Fatal("Word 报告不应包含「证据」章节")
	}
	if strings.Contains(doc, "关联流量证据") {
		t.Fatal("Word 报告不应包含流量证据章节")
	}
	allowed := templateMedia(t)
	for name := range files {
		if strings.HasPrefix(name, "word/media/") && !allowed[name] {
			t.Fatalf("无截图流程不应新增图片: %s", name)
		}
	}
	if !strings.Contains(doc, "<w:drawing>") {
		t.Fatal("公开模板的固定流程图缺失")
	}
}

func templateMedia(t *testing.T) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("assets", "report-template-public.docx"))
	if err != nil {
		t.Fatalf("读取公开模板失败: %v", err)
	}
	out := make(map[string]bool)
	for name := range readZip(t, raw) {
		if strings.HasPrefix(name, "word/media/") {
			out[name] = true
		}
	}
	return out
}

func readZip(t *testing.T, b []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string][]byte, len(zr.File))
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		out[f.Name] = data
	}
	return out
}

func TestGenerateEmptyFindings(t *testing.T) {
	out, err := Generate(context.Background(), GenerateOptions{
		TaskDesc: "空任务",
		Date:     "2026年11月12日",
	}, nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	files := readZip(t, out)
	if files["word/document.xml"] == nil {
		t.Fatal("missing document.xml")
	}
	doc := string(files["word/document.xml"])
	allowed := templateMedia(t)
	for name := range files {
		if strings.HasPrefix(name, "word/media/") && !allowed[name] {
			t.Fatalf("空任务不应新增图片: %s", name)
		}
	}
	if !strings.Contains(doc, "<w:drawing>") {
		t.Fatal("公开模板的固定流程图缺失")
	}
}

func TestGenerateSummaryOnlyFinding(t *testing.T) {
	f := &db.DBFinding{
		ID: 1, Name: "仅摘要漏洞", Severity: "medium", Status: "pending",
		Summary: "这个漏洞只有概述，没有详细报告。", CreatedAt: time.Now(),
		Evidence:        "GET /api/poc?x=1\nHTTP/1.1 200 OK",
		TaskDescription: "测试任务",
	}
	out, err := Generate(context.Background(), GenerateOptions{TaskDesc: "测试任务", Date: "2026年11月12日"}, []*db.DBFinding{f}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	doc := string(readZip(t, out)["word/document.xml"])
	if !strings.Contains(doc, "这个漏洞只有概述，没有详细报告。") {
		t.Fatal("仅摘要漏洞的概述未写入 Word")
	}
	if strings.Contains(doc, "GET /api/poc?x=1") {
		t.Fatal("Word 报告不应包含证据字段")
	}
}

func TestGenerateEmbedsReportScreenshots(t *testing.T) {
	dir := t.TempDir()
	shotDir := filepath.Join(dir, "findings", "screenshots")
	if err := os.MkdirAll(shotDir, 0o755); err != nil {
		t.Fatal(err)
	}
	img := image.NewRGBA(image.Rect(0, 0, 8, 8))
	img.Set(0, 0, color.RGBA{R: 220, G: 32, B: 32, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shotDir, "finding-1-step-1.png"), buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	f := &db.DBFinding{
		ID: 1, Name: "带截图的漏洞", Severity: "high", Status: "confirmed",
		Summary: "复现过程已截图。", CreatedAt: time.Now(), TaskDescription: "截图任务",
		Report: "## 复现步骤\n\n![复现截图](findings/screenshots/finding-1-step-1.png)\n",
	}
	out, err := Generate(context.Background(), GenerateOptions{
		TaskDesc: "截图任务",
		Date:     "2026年12月9日",
	}, []*db.DBFinding{f}, dir)
	if err != nil {
		t.Fatal(err)
	}
	files := readZip(t, out)
	media := 0
	for name := range files {
		if strings.HasPrefix(name, "word/media/") {
			media++
		}
	}
	if media == 0 {
		t.Fatal("详细报告引用的截图未嵌入 Word")
	}
}

func TestGenerateIncludesBoundPacketsBeforeScreenshot(t *testing.T) {
	dir := t.TempDir()
	shotDir := filepath.Join(dir, "findings", "screenshots")
	if err := os.MkdirAll(shotDir, 0o755); err != nil {
		t.Fatal(err)
	}
	img := image.NewRGBA(image.Rect(0, 0, 8, 8))
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shotDir, "finding-1-step-1.png"), buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	f := &db.DBFinding{
		ID: 1, Name: "带流量的漏洞", Severity: "high", Status: "confirmed",
		CreatedAt: time.Now(), TaskDescription: "流量任务",
		Report: "## 复现步骤\n\n### 步骤 1：准备基线请求\n\n" +
			"- **操作**：匿名访问安装锁文件接口。\n" +
			"- **输入**：`curl -sS -i http://example.com/api/install`\n" +
			"- **预期结果**：返回 200。\n" +
			"- **实际结果**：`HTTP 200 / 29 B`。\n" +
			"- **证据来源**：binding 31\n\n" +
			"![步骤 1：基线响应](findings/screenshots/finding-1-step-1.png)\n",
		TrafficBindings: []db.FindingTrafficBinding{{
			ID: 31, FindingID: 1, Role: "baseline",
			Snapshot: db.TrafficEvidenceSnapshot{
				URL:      "http://example.com/api/install",
				Method:   "GET",
				Status:   200,
				ReqHead:  "GET /api/install HTTP/1.1\nHost: example.com",
				RespHead: "HTTP/1.1 200 OK\nContent-Type: text/plain",
			},
		}},
	}
	out, err := Generate(context.Background(), GenerateOptions{
		TaskDesc: "流量任务",
		Date:     "2026年12月10日",
		Inline: report.InlineOptions{Load: func(_ *db.DBFinding, b *db.FindingTrafficBinding, side string) report.PacketData {
			if b.ID != 31 {
				return report.PacketData{}
			}
			if side == "request" {
				return report.PacketData{Body: []byte("a=1"), Total: 3}
			}
			return report.PacketData{Body: []byte("Powered by XiaoCms:1483926166"), Total: 29}
		}},
	}, []*db.DBFinding{f}, dir)
	if err != nil {
		t.Fatal(err)
	}
	files := readZip(t, out)
	doc := string(files["word/document.xml"])
	reqLabel := strings.Index(doc, "请求包（证据ID 31）")
	reqLine := strings.Index(doc, "GET /api/install HTTP/1.1")
	respLabel := strings.Index(doc, "响应包（证据ID 31）")
	respLine := strings.Index(doc, "HTTP/1.1 200 OK")
	drawing := strings.LastIndex(doc, "<w:drawing")
	if reqLabel < 0 || reqLine < 0 || respLabel < 0 || respLine < 0 || drawing < 0 {
		t.Fatalf("Word 缺少请求包、响应包或截图: req=%d reqLine=%d resp=%d respLine=%d drawing=%d",
			reqLabel, reqLine, respLabel, respLine, drawing)
	}
	if !(reqLabel < reqLine && reqLine < respLabel && respLabel < respLine && respLine < drawing) {
		t.Fatalf("Word 顺序应为 请求包 → 响应包 → 截图: req=%d reqLine=%d resp=%d respLine=%d drawing=%d",
			reqLabel, reqLine, respLabel, respLine, drawing)
	}
}
