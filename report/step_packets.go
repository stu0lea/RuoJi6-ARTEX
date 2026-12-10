package report

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// DefaultPacketBytes caps how much of one HTTP request body is embedded in a
// report. DefaultResponseBytes is smaller because response bodies (HTML pages,
// JSON dumps) are usually the bulk of a report and bury the reproduction steps.
// Full bodies remain available in the finding detail page's traffic records.
const (
	DefaultPacketBytes   = 32 << 10
	DefaultResponseBytes = 4 << 10
)

// wordExcludedSections are analyst working notes that do not belong in a
// customer-facing Word report. Reports built by the agent may add more prose
// under these headings, so the whole H2 section is dropped, not just the
// heading.
var wordExcludedSections = map[string]bool{
	"受影响范围": true,
	"证据":    true,
	"poc":   true,
	"备注":    true,
}

// PacketData is one captured HTTP side (request or response) prepared for a
// report. Body is already read; Total keeps the on-disk size.
type PacketData struct {
	Body  []byte
	Total int64
	Err   error
}

// PacketLoader reads one side of a bound traffic snapshot. Report code stays
// independent from the evidence store through this callback.
type PacketLoader func(f *db.DBFinding, b *db.FindingTrafficBinding, side string) PacketData

// InlineOptions controls per-step packet embedding. A zero Load disables it.
type InlineOptions struct {
	Load     PacketLoader
	MaxBytes int
}

var (
	reproSectionRe = regexp.MustCompile(`^##\s*(?:复现步骤|测试过程|复现过程)\s*$`)
	stepHeadingRe  = regexp.MustCompile(`^###\s*步骤\s*(\d+)\s*[：:、.．]\s*(.+)$`)
	declaredStepRe = regexp.MustCompile(`本步骤(?:使用|绑定|引用)[^\n]*`)
	// Accept both "**证据来源**：" and the decorated
	// "**证据来源（已绑定真实流量 binding 31 ...）**：" form, with or without
	// a trailing colon (agents also use "**）**，响应体节选"). Without the
	// parenthetical branch the whole step became the source and comparison
	// sentences could attach unrelated packets.
	evidenceSrcRe = regexp.MustCompile(`\*\*证据来源[^*\n]*\*\*[^\n]*`)
	bindingRefRe  = regexp.MustCompile(`(?i)\bbinding\s*#?\s*(\d+(?:\s*[/、,，]\s*#?\d+)*)`)
	// httpLeadInRe matches the one-line caption an agent puts in front of a raw
	// transcript, e.g. "响应报文头：" or "真实响应（binding 38，节选）：". The
	// fence is replaced by the bound snapshot, so the caption would otherwise
	// dangle in front of whatever follows.
	httpLeadInRe  = regexp.MustCompile(`^(?:(?:真实)?请求|(?:真实)?响应)(?:报文|包|头|体|行)?(?:片段|节选)?(?:[（(][^）)]*[）)])?\s*[：:]$`)
	imageLineRe   = regexp.MustCompile(`^\s*!\[[^\]]*\]\([^)\s]+(?:\s+"[^"]*")?\)\s*$`)
	captionLineRe = regexp.MustCompile(`^[-*]\s+\*\*[^\n]*\*\*[^\n]*$`)
)

// inlineStepPackets mirrors the finding page: parse the 复现步骤 section, read
// the binding ids each step declares in 「证据来源」, and append that step's
// captured request/response right after the step body. Steps without bound
// traffic keep their original content untouched.
func inlineStepPackets(md string, f *db.DBFinding, opt InlineOptions) string {
	if opt.Load == nil || f == nil || len(f.TrafficBindings) == 0 || strings.TrimSpace(md) == "" {
		return md
	}
	lines := strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n")

	sec := -1
	inFence, fenceMark := false, ""
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if mark, ok := fenceOpen(t); ok {
			if !inFence {
				inFence, fenceMark = true, mark
			} else if fenceCloses(t, fenceMark) {
				inFence = false
			}
			continue
		}
		if !inFence && reproSectionRe.MatchString(t) {
			sec = i
			break
		}
	}
	if sec < 0 {
		return md
	}

	secEnd := len(lines)
	inFence, fenceMark = false, ""
	for i := sec + 1; i < len(lines); i++ {
		t := strings.TrimSpace(lines[i])
		if mark, ok := fenceOpen(t); ok {
			if !inFence {
				inFence, fenceMark = true, mark
			} else if fenceCloses(t, fenceMark) {
				inFence = false
			}
			continue
		}
		if !inFence && headingLevel(t) == 2 {
			secEnd = i
			break
		}
	}

	type span struct {
		head int
		end  int
	}
	var spans []span
	inFence, fenceMark = false, ""
	for i := sec + 1; i < secEnd; i++ {
		t := strings.TrimSpace(lines[i])
		if mark, ok := fenceOpen(t); ok {
			if !inFence {
				inFence, fenceMark = true, mark
			} else if fenceCloses(t, fenceMark) {
				inFence = false
			}
			continue
		}
		if !inFence && stepHeadingRe.MatchString(t) {
			spans = append(spans, span{head: i})
		}
	}
	if len(spans) == 0 {
		return md
	}
	for i := range spans {
		if i+1 < len(spans) {
			spans[i].end = spans[i+1].head
		} else {
			spans[i].end = secEnd
		}
	}

	byID := make(map[int64]*db.FindingTrafficBinding, len(f.TrafficBindings))
	for i := range f.TrafficBindings {
		byID[f.TrafficBindings[i].ID] = &f.TrafficBindings[i]
	}

	out := make([]string, 0, len(lines)+8*len(spans))
	out = append(out, lines[:spans[0].head]...)
	for _, sp := range spans {
		body := lines[sp.head+1 : sp.end]
		ids := bindingIDsFromText(strings.Join(stripHTTPBlocks(body), "\n"))

		var blocks []string
		matched := 0
		seen := map[int64]bool{}
		for _, id := range ids {
			b, ok := byID[id]
			if !ok || seen[id] {
				continue
			}
			seen[id] = true
			if bl := packetBlocks(f, b, opt); len(bl) > 0 {
				blocks = append(blocks, bl...)
				matched++
			}
		}
		// The agent-written evidence block is only redundant when every binding
		// it declares produced a packet. A partially resolvable step keeps the
		// original prose: a stale binding must never delete the only evidence
		// the report carries, even if that leaves a duplicate transcript.
		allResolved := matched > 0 && matched == len(ids)

		out = append(out, lines[sp.head])
		if matched > 0 {
			// Bound packets are the authoritative transcript, so drop the
			// agent's copy and normalise the section to
			// 正文 → 证据来源 → 请求包 → 响应包 → 截图.
			step := body
			if allResolved {
				step = stripHTTPBlocks(trimEvidenceResidual(step))
				if line := canonicalEvidenceSource(ids, byID); line != "" {
					step = rewriteEvidenceSource(step, line)
				}
			}
			out = append(out, insertAfterEvidence(step, blocks)...)
		} else {
			out = append(out, body...)
		}
	}
	out = append(out, lines[secEnd:]...)
	return strings.Join(out, "\n")
}

// bindingIDsFromText mirrors web/src/components/finding-reproduction-panel.tsx:
// the step's explicit 「本步骤使用/绑定/引用」 line wins, then 「证据来源」,
// then the whole step text. Order is never used to guess bindings.
func bindingIDsFromText(text string) []int64 {
	declared := declaredStepRe.FindAllString(text, -1)
	source := text
	if len(declared) > 0 {
		source = strings.Join(declared, "\n")
	} else if evidence := evidenceSrcRe.FindAllString(text, -1); len(evidence) > 0 {
		source = strings.Join(evidence, "\n")
	}

	var ids []int64
	seen := map[int64]bool{}
	for _, group := range bindingRefRe.FindAllStringSubmatch(source, -1) {
		for _, part := range strings.FieldsFunc(group[1], func(r rune) bool {
			return r == '/' || r == '、' || r == ',' || r == '，'
		}) {
			id, err := strconv.ParseInt(strings.TrimSpace(strings.ReplaceAll(part, "#", "")), 10, 64)
			if err != nil || seen[id] {
				continue
			}
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids
}

// canonicalEvidenceSource renders the 「证据来源」 field from the resolved
// bindings, e.g. "已绑定真实流量（证据ID 30 / 流量ID 1796830249-0775
// / 用途：对照基线）". It replaces the agent-written bracket decoration so the
// report reads the same on the finding page, in Markdown and in Word. Returns
// "" when no binding resolves.
func canonicalEvidenceSource(ids []int64, byID map[int64]*db.FindingTrafficBinding) string {
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		b, ok := byID[id]
		if !ok {
			continue
		}
		part := fmt.Sprintf("证据ID %d", b.ID)
		if tid := strings.TrimSpace(b.Snapshot.SourceTrafficID); tid != "" {
			part += " / 流量ID " + tid
		}
		if role := evidenceRoleLabel(b.Role); role != "" {
			part += " / 用途：" + role
		}
		parts = append(parts, part)
	}
	if len(parts) == 0 {
		return ""
	}
	return "**证据来源**：已绑定真实流量（" + strings.Join(parts, "；") + "）"
}

// evidenceRoleLabel translates the stored role into the report's Chinese
// wording. Unknown roles are kept verbatim rather than dropped.
func evidenceRoleLabel(role string) string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "":
		return ""
	case "baseline":
		return "对照基线"
	case "proof":
		return "漏洞证明"
	case "supporting":
		return "辅助证据"
	case "verification":
		return "复验"
	default:
		return strings.TrimSpace(role)
	}
}

var (
	bindingTermRe   = regexp.MustCompile(`(?i)\bbinding\s*#?\s*(\d+(?:\s*[/、,，]\s*#?\d+)*)`)
	trafficIDTermRe = regexp.MustCompile(`(?i)\btraffic_id\b`)
	roleTermRe      = regexp.MustCompile(`(?i)\brole\s*=\s*([a-z_-]+)`)
)

// localizeEvidenceTerms translates the stored English terms wherever the agent
// also used them in prose, so a report does not mix 「证据ID」 with a stray
// "binding 38" or "role=proof".
func localizeEvidenceTerms(md string) string {
	if md == "" {
		return md
	}
	md = bindingTermRe.ReplaceAllString(md, "证据ID $1")
	md = trafficIDTermRe.ReplaceAllString(md, "流量ID")
	md = roleTermRe.ReplaceAllStringFunc(md, func(m string) string {
		sub := roleTermRe.FindStringSubmatch(m)
		return "用途：" + evidenceRoleLabel(sub[1])
	})
	return md
}

// rewriteEvidenceSource replaces an existing 「证据来源」 field with the
// canonical line, preserving the leading list marker and indentation.
func rewriteEvidenceSource(lines []string, canonical string) []string {
	if canonical == "" {
		return lines
	}
	out := append([]string(nil), lines...)
	for i, line := range out {
		if evidenceSrcRe.MatchString(line) {
			out[i] = evidenceSrcRe.ReplaceAllString(line, canonical)
			break
		}
	}
	return out
}

// stripWordExcludedSections removes H2 chapters that are internal working
// notes. Fenced code blocks are skipped so a captured "## ..." response body
// is never mistaken for a heading.
func stripWordExcludedSections(md string) string {
	if strings.TrimSpace(md) == "" {
		return md
	}
	lines := strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n")
	out := make([]string, 0, len(lines))
	dropping := false
	inFence, fenceMark := false, ""
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if mark, ok := fenceOpen(t); ok {
			if !inFence {
				inFence, fenceMark = true, mark
			} else if fenceCloses(t, fenceMark) {
				inFence = false
			}
			if !dropping {
				out = append(out, line)
			}
			continue
		}
		if !inFence && headingLevel(t) > 0 && headingLevel(t) <= 2 {
			title := strings.ToLower(strings.TrimSpace(strings.TrimLeft(t, "#")))
			if wordExcludedSections[title] {
				dropping = true
				for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
					out = out[:len(out)-1]
				}
				continue
			}
			dropping = false
		}
		if !dropping {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

// normalizeScreenshotCaptions makes every screenshot in the 复现步骤 chapter
// start with the same 「截图」 field. A custom bold caption is kept as the
// caption text, e.g. 「- **浏览器回显**：」 becomes
// 「- **截图**：浏览器回显」; a bare image gets a plain 「- **截图**：」 line.
func normalizeScreenshotCaptions(md string) string {
	if strings.TrimSpace(md) == "" {
		return md
	}
	lines := strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n")
	sec, secEnd := reproSectionBounds(lines)
	if sec < 0 {
		return md
	}

	out := make([]string, 0, len(lines)+4)
	inFence, fenceMark := false, ""
	lastNonBlank := -1
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if i <= sec || i >= secEnd {
			out = append(out, line)
			if i >= secEnd {
				lastNonBlank = -1
			}
			continue
		}
		if mark, ok := fenceOpen(t); ok {
			if !inFence {
				inFence, fenceMark = true, mark
			} else if fenceCloses(t, fenceMark) {
				inFence = false
			}
			out = append(out, line)
			lastNonBlank = len(out) - 1
			continue
		}
		if !inFence && imageLineRe.MatchString(line) {
			if lastNonBlank < 0 {
				out = append(out, "- **截图**：")
				lastNonBlank = len(out) - 1
			} else {
				prev := strings.TrimSpace(out[lastNonBlank])
				if isScreenshotCaption(prev) {
					if !hasCanonicalScreenshotCaption(prev) {
						out[lastNonBlank] = screenshotCaption(prev)
					}
				} else {
					out = append(out, "- **截图**：")
					lastNonBlank = len(out) - 1
				}
			}
			out = append(out, line)
			lastNonBlank = len(out) - 1
			continue
		}
		out = append(out, line)
		if t != "" {
			lastNonBlank = len(out) - 1
		}
	}
	return strings.Join(out, "\n")
}

var boldCaptionRe = regexp.MustCompile(`^[-*]\s+\*\*(.+?)\*\*(.*)$`)

var canonicalScreenshotCaptionRe = regexp.MustCompile(`^[-*]\s+\*\*截图\*\*\s*[：:]`)

func hasCanonicalScreenshotCaption(line string) bool {
	return canonicalScreenshotCaptionRe.MatchString(strings.TrimSpace(line))
}

// screenshotCaption rewrites a custom bold bullet into the canonical
// 「- **截图**：<描述>」 form without discarding the agent's description.
func screenshotCaption(line string) string {
	m := boldCaptionRe.FindStringSubmatch(strings.TrimSpace(line))
	if m == nil {
		return "- **截图**："
	}
	desc := strings.TrimRight(strings.TrimSpace(m[1]+m[2]), "：: ")
	if desc == "" {
		return "- **截图**："
	}
	return "- **截图**：" + desc
}

// reproSectionBounds returns the [start, end) line range of the 复现步骤
// chapter. start is the heading line; end is the next H2 heading or EOF.
func reproSectionBounds(lines []string) (int, int) {
	sec := -1
	inFence, fenceMark := false, ""
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if mark, ok := fenceOpen(t); ok {
			if !inFence {
				inFence, fenceMark = true, mark
			} else if fenceCloses(t, fenceMark) {
				inFence = false
			}
			continue
		}
		if !inFence && reproSectionRe.MatchString(t) {
			sec = i
			break
		}
	}
	if sec < 0 {
		return -1, -1
	}
	end := len(lines)
	inFence, fenceMark = false, ""
	for i := sec + 1; i < len(lines); i++ {
		t := strings.TrimSpace(lines[i])
		if mark, ok := fenceOpen(t); ok {
			if !inFence {
				inFence, fenceMark = true, mark
			} else if fenceCloses(t, fenceMark) {
				inFence = false
			}
			continue
		}
		if !inFence && headingLevel(t) == 2 {
			end = i
			break
		}
	}
	return sec, end
}

func packetBlocks(f *db.DBFinding, b *db.FindingTrafficBinding, opt InlineOptions) []string {
	capBytes := opt.MaxBytes
	var out []string
	for _, side := range []struct{ key, label string }{{"request", "请求"}, {"response", "响应"}} {
		sideCap := capBytes
		if sideCap <= 0 {
			sideCap = DefaultPacketBytes
			if side.key == "response" {
				sideCap = DefaultResponseBytes
			}
		}
		head := b.Snapshot.ReqHead
		if side.key == "response" {
			head = b.Snapshot.RespHead
		}
		head = strings.TrimRight(head, "\r\n")
		label := packetLabel(side.label, b)
		pkt := opt.Load(f, b, side.key)
		if pkt.Err != nil {
			out = append(out, "", label+"暂不可读。")
			continue
		}

		body := pkt.Body
		truncated := false
		if len(body) > sideCap {
			body = body[:runeSafeCut(body, sideCap)]
			truncated = true
		} else if pkt.Total > int64(len(body)) {
			truncated = true
		}

		binary := len(body) > 0 && !validUTF8Prefix(body, truncated)
		if head == "" && len(body) == 0 {
			continue
		}

		out = append(out, "", label, "")
		if binary {
			if head != "" {
				out = append(out, "```http")
				out = append(out, strings.Split(head, "\n")...)
				out = append(out, "```")
				out = append(out, "")
			}
			out = append(out, fmt.Sprintf("（二进制内容，共 %d 字节，未内嵌；完整内容可在漏洞详情页的流量记录中查看）", pkt.Total))
			continue
		}

		content := head
		if len(body) > 0 {
			content = strings.TrimRight(head+"\n\n"+string(body), "\n")
		}
		fence := fenceFor(content)
		out = append(out, fence)
		out = append(out, strings.Split(content, "\n")...)
		out = append(out, fence)
		if truncated {
			out = append(out, "", fmt.Sprintf("（报文已截断，原大小 %d 字节；完整内容可在漏洞详情页的流量记录中查看）", pkt.Total))
		}
	}
	return out
}

// packetLabel names the packet by both locators: the binding ID is the
// evidence/<finding>/<binding>/ directory inside a ZIP export, and the traffic
// ID is the source record in the capture database.
func packetLabel(side string, b *db.FindingTrafficBinding) string {
	if tid := strings.TrimSpace(b.Snapshot.SourceTrafficID); tid != "" {
		return fmt.Sprintf("- **%s包（证据ID %d / 流量ID %s）**：", side, b.ID, tid)
	}
	return fmt.Sprintf("- **%s包（证据ID %d）**：", side, b.ID)
}

// stripHTTPBlocks removes fenced ```http blocks, matching the finding page
// (raw HTTP transcripts are re-rendered from the bound snapshot instead). A
// short caption introducing the fence is removed with it.
func stripHTTPBlocks(lines []string) []string {
	out := make([]string, 0, len(lines))
	for i := 0; i < len(lines); i++ {
		t := strings.TrimSpace(lines[i])
		mark, ok := fenceOpen(t)
		if !ok {
			out = append(out, lines[i])
			continue
		}
		last := len(out) - 1
		for last >= 0 && strings.TrimSpace(out[last]) == "" {
			last--
		}
		hasLeadIn := last >= 0 && httpLeadInRe.MatchString(strings.TrimSpace(out[last]))
		info := strings.TrimSpace(strings.TrimLeft(t, "`~"))
		// A bare fence is also an agent transcript when it directly follows a
		// packet caption such as "真实响应体片段（binding 41...）：".
		if !strings.HasPrefix(strings.ToLower(info), "http") && !hasLeadIn {
			out = append(out, lines[i])
			continue
		}
		if hasLeadIn {
			out = out[:last]
			for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
				out = out[:len(out)-1]
			}
		}
		for i++; i < len(lines); i++ {
			if fenceCloses(strings.TrimSpace(lines[i]), mark) {
				break
			}
		}
	}
	return out
}

// trimEvidenceResidual drops everything between a step's 「证据来源」 line and
// its screenshot. Bound packets re-render from the snapshot, so the agent's
// notes, copied transcripts and derived excerpts are redundant there. Content
// after the screenshot is analysis of the finished step and is kept.
func trimEvidenceResidual(lines []string) []string {
	for i, line := range lines {
		if !evidenceSrcRe.MatchString(line) {
			continue
		}

		shotStart := len(lines)
		for j := i + 1; j < len(lines); j++ {
			if !imageLineRe.MatchString(lines[j]) {
				continue
			}
			shotStart = j
			if k := previousNonBlank(lines, j); k > i && isScreenshotCaption(strings.TrimSpace(lines[k])) {
				shotStart = k
			}
			break
		}

		out := make([]string, 0, i+1+len(lines)-shotStart)
		out = append(out, lines[:i+1]...)
		if shotStart < len(lines) {
			out = append(out, "")
			out = append(out, lines[shotStart:]...)
		}
		return out
	}
	return lines
}

// insertAfterEvidence places the bound packets immediately after the step's
// 「证据来源」 block. The block spans the evidence line plus its indented
// details/code fences; packets follow that block, then the screenshot caption
// and image keep their original position. Steps without an evidence line fall
// back to the first-screenshot anchor, and steps without either end with the
// packets.
func insertAfterEvidence(lines, blocks []string) []string {
	start := -1
	for i, line := range lines {
		if evidenceSrcRe.MatchString(line) {
			start = i
			break
		}
	}
	if start < 0 {
		return insertBeforeScreenshot(lines, blocks)
	}

	end := evidenceBlockEnd(lines, start)
	bodyEnd := end
	for bodyEnd > 0 && strings.TrimSpace(lines[bodyEnd-1]) == "" {
		bodyEnd--
	}
	out := append([]string(nil), lines[:bodyEnd]...)
	out = append(out, blocks...)
	if end < len(lines) {
		out = append(out, "")
		out = append(out, lines[end:]...)
	}
	return out
}

// evidenceBlockEnd returns the exclusive end of the evidence-source block.
// Continuation lines are the ones a Markdown list item owns: blank lines that
// are followed by indented content, indented lines, and fenced code blocks.
func evidenceBlockEnd(lines []string, start int) int {
	end := start + 1
	inFence, fenceMark := false, ""
	for i := start + 1; i < len(lines); i++ {
		t := lines[i]
		trimmed := strings.TrimSpace(t)
		if inFence {
			end = i + 1
			if fenceCloses(trimmed, fenceMark) {
				inFence = false
			}
			continue
		}
		if mark, ok := fenceOpen(trimmed); ok {
			inFence, fenceMark = true, mark
			end = i + 1
			continue
		}
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(t, "  ") || strings.HasPrefix(t, "\t") {
			end = i + 1
			continue
		}
		break
	}
	return end
}

// insertBeforeScreenshot places the bound packets immediately before the
// step's first screenshot. A short bold caption such as "- **截图**：" stays
// attached to its image. Used when a step has no 「证据来源」 line; steps
// without a screenshot end with the packets.
func insertBeforeScreenshot(lines, blocks []string) []string {
	img := -1
	for i, line := range lines {
		if imageLineRe.MatchString(line) {
			img = i
			break
		}
	}

	start := len(lines)
	if img >= 0 {
		start = img
		if j := previousNonBlank(lines, img); j >= 0 && isScreenshotCaption(strings.TrimSpace(lines[j])) {
			start = j
		}
	}

	bodyEnd := start
	for bodyEnd > 0 && strings.TrimSpace(lines[bodyEnd-1]) == "" {
		bodyEnd--
	}
	out := append([]string(nil), lines[:bodyEnd]...)
	out = append(out, blocks...)
	if start < len(lines) {
		out = append(out, "")
		out = append(out, lines[start:]...)
	}
	return out
}

func previousNonBlank(lines []string, before int) int {
	for i := before - 1; i >= 0; i-- {
		if strings.TrimSpace(lines[i]) != "" {
			return i
		}
	}
	return -1
}

func isScreenshotCaption(t string) bool {
	if !captionLineRe.MatchString(t) {
		return false
	}
	for _, field := range []string{"证据来源", "操作", "输入", "预期结果", "实际结果", "结论"} {
		if strings.Contains(t, field) {
			return false
		}
	}
	return true
}

func fenceOpen(t string) (string, bool) {
	if len(t) < 3 {
		return "", false
	}
	c := t[0]
	if c != '`' && c != '~' {
		return "", false
	}
	n := 0
	for n < len(t) && t[n] == c {
		n++
	}
	if n < 3 {
		return "", false
	}
	return strings.Repeat(string(c), n), true
}

func fenceCloses(t, mark string) bool {
	if mark == "" || !strings.HasPrefix(t, mark) {
		return false
	}
	return strings.TrimSpace(strings.TrimPrefix(t, mark)) == ""
}

func headingLevel(t string) int {
	n := 0
	for n < len(t) && t[n] == '#' {
		n++
	}
	if n == 0 || n > 6 {
		return 0
	}
	if n < len(t) && t[n] != ' ' && t[n] != '\t' {
		return 0
	}
	return n
}

func fenceFor(content string) string {
	fence := "```"
	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), fence) {
			fence += "`"
		}
	}
	return fence
}

func runeSafeCut(b []byte, n int) int {
	if n >= len(b) {
		return len(b)
	}
	for n > 0 && !utf8.RuneStart(b[n]) {
		n--
	}
	return n
}

// validUTF8Prefix tolerates a multi-byte rune cut at the read boundary.
func validUTF8Prefix(b []byte, truncated bool) bool {
	if utf8.Valid(b) {
		return true
	}
	if !truncated {
		return false
	}
	for i := 1; i <= 3 && i < len(b); i++ {
		if utf8.Valid(b[:len(b)-i]) {
			return true
		}
	}
	return false
}
