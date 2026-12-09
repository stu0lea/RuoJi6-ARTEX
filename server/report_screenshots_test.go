package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTestScreenshot(t *testing.T, dir, name, content string) {
	t.Helper()
	path := filepath.Join(dir, "findings", "screenshots", name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestMissingReportScreenshotRefsReportsOnlyMissingFiles(t *testing.T) {
	dir := t.TempDir()
	writeTestScreenshot(t, dir, "finding-19-evidence-20261209T172204Z-a1b2c3d4.png", "admin")

	md := "## 复现步骤\n\n" +
		"### 步骤 3：核对管理员数据\n\n![管理员](findings/screenshots/finding-19-evidence-20261209T172204Z-a1b2c3d4.png)\n\n" +
		"### 步骤 5：横向确认\n\n![栏目](findings/screenshots/finding-19-evidence-20261209T172153Z-deadbeef.png)\n"

	missing := missingReportScreenshotRefs(dir, md)
	if len(missing) != 1 || missing[0] != "findings/screenshots/finding-19-evidence-20261209T172153Z-deadbeef.png" {
		t.Fatalf("missing = %v", missing)
	}
}

func TestMissingReportScreenshotRefsNeverRenamesOrMovesFiles(t *testing.T) {
	dir := t.TempDir()
	writeTestScreenshot(t, dir, "finding-17-step-1.png", "new")
	writeTestScreenshot(t, dir, "finding-17-step-3.png", "existing")
	md := "### 步骤 3：核对\n\n![步骤 1 截图](findings/screenshots/finding-17-step-1.png)\n"

	missing := missingReportScreenshotRefs(dir, md)
	if len(missing) != 0 {
		t.Fatalf("unexpected missing refs: %v", missing)
	}
	for _, name := range []string{"finding-17-step-1.png", "finding-17-step-3.png"} {
		if _, err := os.Stat(filepath.Join(dir, "findings", "screenshots", name)); err != nil {
			t.Fatalf("%s was moved or renamed: %v", name, err)
		}
	}
	existing, err := os.ReadFile(filepath.Join(dir, "findings", "screenshots", "finding-17-step-3.png"))
	if err != nil || string(existing) != "existing" {
		t.Fatalf("existing screenshot was overwritten: %q err=%v", existing, err)
	}
}

func TestUniqueReportScreenshotPathKeepsFindingPrefixAndIsUnique(t *testing.T) {
	first, ok := uniqueReportScreenshotPath("findings/screenshots/finding-19-step-1.png")
	if !ok {
		t.Fatal("expected finding screenshot to be rewritten")
	}
	second, ok := uniqueReportScreenshotPath("findings/screenshots/finding-19-step-1.png")
	if !ok {
		t.Fatal("expected second finding screenshot to be rewritten")
	}
	if first == second {
		t.Fatalf("repeated capture reused path %q", first)
	}
	for _, got := range []string{first, second} {
		if !strings.HasPrefix(filepath.ToSlash(got), "findings/screenshots/finding-19-evidence-") {
			t.Fatalf("unexpected evidence path: %q", got)
		}
		if strings.Contains(got, "step-") {
			t.Fatalf("evidence path still carries step semantics: %q", got)
		}
	}
}

func TestUniqueReportScreenshotPathLeavesOrdinaryScreenshotsAlone(t *testing.T) {
	original := "findings/screenshots/page-20261209.png"
	got, ok := uniqueReportScreenshotPath(original)
	if ok || got != original {
		t.Fatalf("ordinary screenshot was rewritten: %q ok=%v", got, ok)
	}
}

func TestDisplayOutputPath(t *testing.T) {
	c := &stdioMCPClient{containerWorkDir: "/workspace"}
	if got := c.displayOutputPath("/workspace/findings/screenshots/a.png"); got != "findings/screenshots/a.png" {
		t.Fatalf("displayOutputPath absolute = %q", got)
	}
	if got := c.displayOutputPath("findings/screenshots/a.png"); got != "findings/screenshots/a.png" {
		t.Fatalf("displayOutputPath relative = %q", got)
	}
}

func TestRepairReporterPromptContractPreservesCustomText(t *testing.T) {
	old := "自定义前文\n- 把截图保存到 findings/screenshots/，命名 finding-<finding_id>-step-<n>.png；用于报告。\n自定义后文"
	got, changed := repairReporterPromptContract(old)
	if !changed {
		t.Fatal("expected legacy reporter prompt to be migrated")
	}
	if strings.Contains(got, "finding-<finding_id>-step-<n>.png") {
		t.Fatalf("legacy step filename survived: %s", got)
	}
	if !strings.Contains(got, "自定义前文") || !strings.Contains(got, "自定义后文") {
		t.Fatalf("custom prompt text was lost: %s", got)
	}
	if !strings.Contains(got, "finding-<finding_id>-evidence.png") ||
		!strings.Contains(got, "本步骤使用 binding") {
		t.Fatalf("new contracts were not added: %s", got)
	}

	again, changedAgain := repairReporterPromptContract(got)
	if changedAgain || again != got {
		t.Fatal("migration should be idempotent")
	}
}
