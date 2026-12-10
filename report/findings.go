package report

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// 发现页「导出」用的渲染:把一批 findings 表行渲染成汇总 Markdown、单条 Markdown、
// 或 CSV。JSON 由 server 层直接用 DTO 序列化,不在此处。

// sortFindingsForExport 按严重等级降序、再按时间倒序排,与汇总报告的分组一致。
func sortFindingsForExport(fs []*db.DBFinding) {
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := sevRank[fs[i].Severity], sevRank[fs[j].Severity]
		if ri != rj {
			return ri < rj // sevRank 越小越严重
		}
		return fs[i].CreatedAt.After(fs[j].CreatedAt)
	})
}

// findingTitle 取漏洞可读标题:名称 → 类别 → 「未分类」。
func findingTitle(f *db.DBFinding) string {
	return nz(f.Name, nz(f.VulnClass, "未分类"))
}

// MarkdownOptions controls which evidence sections a rendered report carries.
type MarkdownOptions struct {
	// IncludeEvidence renders the finding's evidence field as a code block.
	IncludeEvidence bool
	// IncludeTrafficSummary renders the「关联流量证据」chapter.
	IncludeTrafficSummary bool
	// Attachments links evidence/<fid>/<bid>/request.http files (zip exports).
	Attachments bool
	// Inline appends each step's bound packets right after that step.
	Inline InlineOptions
	// ForWord drops analyst-only chapters (证据 / PoC / 备注 / 受影响范围)
	// from the customer-facing Word report. Markdown exports keep them.
	ForWord bool
}

// FindingsMarkdown 把一批 findings 整合成一份汇总报告(摘要 + 按严重等级分组,
// 每条含类别/状态/所属任务/证据/详细报告与流量证据)。
func FindingsMarkdown(fs []*db.DBFinding, generatedAt time.Time) string {
	return findingsMarkdown(fs, generatedAt, MarkdownOptions{
		IncludeEvidence:       true,
		IncludeTrafficSummary: true,
	})
}

// FindingsMarkdownWith renders the findings summary with explicit options.
func FindingsMarkdownWith(fs []*db.DBFinding, generatedAt time.Time, opt MarkdownOptions) string {
	return findingsMarkdown(fs, generatedAt, opt)
}

// FindingsMarkdownForDocx 生成 Word 报告用的 Markdown：正文里的请求/响应报文
// 仍会保留为代码块,但不再附带需要额外导出文件的流量证据章节。
func FindingsMarkdownForDocx(fs []*db.DBFinding, generatedAt time.Time) string {
	return findingsMarkdown(fs, generatedAt, MarkdownOptions{ForWord: true})
}

// FindingsMarkdownForDocxWith renders Word-bound Markdown with per-step packets.
func FindingsMarkdownForDocxWith(fs []*db.DBFinding, generatedAt time.Time, inline InlineOptions) string {
	return findingsMarkdown(fs, generatedAt, MarkdownOptions{Inline: inline, ForWord: true})
}

func findingsMarkdown(fs []*db.DBFinding, generatedAt time.Time, opt MarkdownOptions) string {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var b strings.Builder
	b.WriteString("# 漏洞发现汇总报告\n\n")
	fmt.Fprintf(&b, "- **生成时间**：%s\n", generatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **发现总数**：%d 个\n\n", len(items))

	// 摘要:各严重等级计数。
	counts := map[string]int{}
	for _, f := range items {
		counts[f.Severity]++
	}
	b.WriteString("## 摘要\n\n")
	b.WriteString("| 严重等级 | 数量 |\n| --- | --- |\n")
	for _, s := range []struct{ key, label string }{
		{"critical", "严重"}, {"high", "高危"}, {"medium", "中危"}, {"low", "低危"},
	} {
		fmt.Fprintf(&b, "| %s | %d |\n", s.label, counts[s.key])
	}
	b.WriteString("\n")

	if len(items) == 0 {
		b.WriteString("_无匹配的漏洞。_\n")
		if !opt.IncludeTrafficSummary {
			// Word 解析器用「漏洞明细」标记区分汇总报告与单条报告；
			// 空结果也要保留标记，否则会被当成一条低危漏洞。
			b.WriteString("\n## 漏洞明细\n")
		}
		return b.String()
	}

	b.WriteString("## 漏洞明细\n\n")
	for i, f := range items {
		fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), findingTitle(f))
		if f.VulnClass != "" {
			fmt.Fprintf(&b, "- **类别**：%s\n", f.VulnClass)
		}
		fmt.Fprintf(&b, "- **状态**：%s\n", nz(f.Status, "pending"))
		if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
			fmt.Fprintf(&b, "- **所属任务**：%s\n", desc)
		}
		fmt.Fprintf(&b, "- **发现时间**：%s\n\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
		if s := strings.TrimSpace(f.Summary); s != "" {
			fmt.Fprintf(&b, "%s\n\n", s)
		}
		if rm := strings.TrimSpace(f.Remark); rm != "" && !opt.ForWord {
			fmt.Fprintf(&b, "**备注：**\n\n%s\n\n", rm)
		}
		if e := strings.TrimSpace(f.Evidence); e != "" && opt.IncludeEvidence {
			fmt.Fprintf(&b, "**证据：**\n\n```\n%s\n```\n\n", e)
		}
		rep := exportReportMarkdown(f, opt)
		if rep == "" && !opt.IncludeEvidence {
			// Word 模板的「漏洞描述」来自详细报告；没有详细报告时用概述 +
			// 证据补位，否则 Word 里每条漏洞只剩一段概述，复现过程全部丢失。
			var parts []string
			if summary := strings.TrimSpace(f.Summary); summary != "" {
				parts = append(parts, "## 概述\n\n"+summary)
			}
			if e := strings.TrimSpace(f.Evidence); e != "" && !opt.ForWord {
				parts = append(parts, "## PoC / 证据\n\n```\n"+e+"\n```")
			}
			rep = strings.Join(parts, "\n\n")
		}
		if rep != "" {
			b.WriteString("**详细报告：**\n\n")
			b.WriteString(rep)
			b.WriteString("\n\n")
		}
		if opt.IncludeTrafficSummary {
			b.WriteString(findingTrafficMarkdown(f, opt.Attachments))
		}
		b.WriteString("---\n\n")
	}
	return b.String()
}

// SingleFindingMarkdown 渲染单条漏洞为一份独立 Markdown(用于「一漏洞一文件」打包)。
func SingleFindingMarkdown(f *db.DBFinding, generatedAt time.Time) string {
	return SingleFindingMarkdownWith(f, generatedAt, MarkdownOptions{
		IncludeEvidence:       true,
		IncludeTrafficSummary: true,
		Attachments:           true,
	})
}

// SingleFindingMarkdownWith renders one finding with explicit options.
func SingleFindingMarkdownWith(f *db.DBFinding, generatedAt time.Time, opt MarkdownOptions) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# [%s] %s\n\n", strings.ToUpper(nz(f.Severity, "info")), findingTitle(f))
	if f.VulnClass != "" {
		fmt.Fprintf(&b, "- **类别**：%s\n", f.VulnClass)
	}
	fmt.Fprintf(&b, "- **严重等级**：%s\n", nz(f.Severity, "info"))
	fmt.Fprintf(&b, "- **状态**：%s\n", nz(f.Status, "pending"))
	if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
		fmt.Fprintf(&b, "- **所属任务**：%s\n", desc)
	}
	fmt.Fprintf(&b, "- **发现时间**：%s\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **生成时间**：%s\n\n", generatedAt.Format("2006-01-02 15:04:05"))
	if s := strings.TrimSpace(f.Summary); s != "" {
		fmt.Fprintf(&b, "## 概述\n\n%s\n\n", s)
	}
	if rm := strings.TrimSpace(f.Remark); rm != "" && !opt.ForWord {
		fmt.Fprintf(&b, "## 备注\n\n%s\n\n", rm)
	}
	if e := strings.TrimSpace(f.Evidence); e != "" && !opt.ForWord {
		fmt.Fprintf(&b, "## 证据\n\n```\n%s\n```\n\n", e)
	}
	if rep := exportReportMarkdown(f, opt); rep != "" {
		b.WriteString("## 详细报告\n\n")
		b.WriteString(rep)
		b.WriteString("\n")
	}
	if !opt.ForWord {
		b.WriteString(findingTrafficMarkdown(f, opt.Attachments))
	}
	return b.String()
}

// exportReportMarkdown prepares one finding's report for an export. Word gets
// the customer-facing subset: analyst-only chapters are stripped and every
// screenshot carries the canonical 「截图」 caption. Other formats keep the
// full report and only gain the screenshot caption normalisation.
func exportReportMarkdown(f *db.DBFinding, opt MarkdownOptions) string {
	rep := f.Report
	if opt.ForWord {
		rep = stripWordExcludedSections(rep)
	}
	rep = normalizeScreenshotCaptions(rep)
	return localizeEvidenceTerms(strings.TrimSpace(inlineStepPackets(rep, f, opt.Inline)))
}

var unsafeFilenameChars = regexp.MustCompile(`[^\p{Han}\p{L}\p{N}._-]+`)

// FindingFilename 为「一漏洞一文件」生成安全的 .md 文件名,形如
// `critical_SQL注入_#123.md`。去掉路径分隔符与控制字符,避免 zip 内非法路径。
func FindingFilename(f *db.DBFinding) string {
	sev := nz(f.Severity, "info")
	title := findingTitle(f)
	name := fmt.Sprintf("%s_%s_#%d", sev, title, f.ID)
	name = unsafeFilenameChars.ReplaceAllString(name, "_")
	name = strings.Trim(name, "._")
	if name == "" {
		name = fmt.Sprintf("finding_%d", f.ID)
	}
	// 防御性:再剥一层路径,杜绝 zip slip。
	name = path.Base(name)
	if len(name) > 120 {
		name = string([]rune(name)[:min(120, len([]rune(name)))])
	}
	return name + ".md"
}

// FindingsCSV 把一批 findings 渲染成 CSV(带 UTF-8 BOM,便于 Excel 正确识别中文)。
// 不含大段 report/evidence 全文,只放摘要类字段;需要全文用 Markdown/JSON 导出。
func FindingsCSV(fs []*db.DBFinding) []byte {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF") // UTF-8 BOM
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"ID", "名称", "类别", "严重等级", "状态", "所属任务", "发现时间", "概述", "备注", "流量证据数量", "流量证据ID"})
	for _, f := range items {
		_ = w.Write([]string{
			fmt.Sprintf("%d", f.ID),
			findingTitle(f),
			f.VulnClass,
			nz(f.Severity, "info"),
			nz(f.Status, "pending"),
			f.TaskDescription,
			f.CreatedAt.Format("2006-01-02 15:04:05"),
			strings.TrimSpace(f.Summary),
			strings.TrimSpace(f.Remark),
			fmt.Sprint(len(f.TrafficBindings)), findingTrafficIDs(f),
		})
	}
	w.Flush()
	return buf.Bytes()
}

func findingTrafficIDs(f *db.DBFinding) string {
	ids := make([]string, 0, len(f.TrafficBindings))
	for _, b := range f.TrafficBindings {
		ids = append(ids, fmt.Sprint(b.ID))
	}
	return strings.Join(ids, ",")
}

func findingTrafficMarkdown(f *db.DBFinding, attachments bool) string {
	stale := f.Report != "" && f.EvidenceVersion != f.ReportEvidenceVersion
	if len(f.TrafficBindings) == 0 && !stale {
		return ""
	}
	var out strings.Builder
	out.WriteString("\n## 关联流量证据\n\n")
	fmt.Fprintf(&out, "证据版本：%d；绑定数量：%d。\n\n", f.EvidenceVersion, len(f.TrafficBindings))
	if stale {
		out.WriteString("证据已变更，详细报告待更新。\n\n")
	}
	for i, b := range f.TrafficBindings {
		fmt.Fprintf(&out, "%d. **证据 #%d · %s** — `%s %s`，状态码 %d\n", i+1, b.ID, b.Role, b.Snapshot.Method, strings.ReplaceAll(b.Snapshot.URL, "`", "%60"), b.Snapshot.Status)
		if b.Note != "" {
			fmt.Fprintf(&out, "   %s\n", strings.ReplaceAll(b.Note, "\n", "\n   "))
		}
		if attachments {
			fmt.Fprintf(&out, "   [请求报文](evidence/%d/%d/request.http) · [响应报文](evidence/%d/%d/response.http)\n", f.ID, b.ID, f.ID, b.ID)
		}
	}
	out.WriteString("\n")
	return out.String()
}
