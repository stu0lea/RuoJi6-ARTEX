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
	// "**证据来源（已绑定真实流量 binding 31 ...）**：" form. Without the
	// parenthetical branch the whole step became the source and comparison
	// sentences could attach unrelated packets.
	evidenceSrcRe = regexp.MustCompile(`\*\*证据来源[^*\n]*\*\*[：:][^\n]*`)
	bindingRefRe  = regexp.MustCompile(`(?i)\bbinding\s*#?\s*(\d+(?:\s*[/、,，]\s*#?\d+)*)`)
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

		out = append(out, lines[sp.head])
		if matched > 0 {
			// The page hides raw ```http blocks inside steps because the bound
			// packets below are the authoritative transcript. Insert them right
			// after the 「证据来源」 block so every step reads
			// 正文 → 证据来源 → 请求包 → 响应包 → 截图, even when the evidence
			// block itself carries indented details or code fences.
			out = append(out, insertAfterEvidence(stripHTTPBlocks(body), blocks)...)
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
		label := fmt.Sprintf("- **%s包（证据 #%d）**：", side.label, b.ID)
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

// stripHTTPBlocks removes fenced ```http blocks, matching the finding page
// (raw HTTP transcripts are re-rendered from the bound snapshot instead).
func stripHTTPBlocks(lines []string) []string {
	out := make([]string, 0, len(lines))
	for i := 0; i < len(lines); i++ {
		t := strings.TrimSpace(lines[i])
		mark, ok := fenceOpen(t)
		if !ok {
			out = append(out, lines[i])
			continue
		}
		info := strings.TrimSpace(strings.TrimLeft(t, "`~"))
		if !strings.HasPrefix(strings.ToLower(info), "http") {
			out = append(out, lines[i])
			continue
		}
		for i++; i < len(lines); i++ {
			if fenceCloses(strings.TrimSpace(lines[i]), mark) {
				break
			}
		}
	}
	return out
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
