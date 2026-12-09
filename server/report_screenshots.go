package server

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// reportScreenshotRefRe matches Markdown image links that point at report
// screenshots. The report writer owns both the image filename and the step it
// appears under; the server must never infer a step from a filename or move an
// image between steps. This validator only reports missing files so a broken
// link is visible in logs before export.
var reportScreenshotRefRe = regexp.MustCompile(`!\[[^\]]*\]\(([^)\s]+\.(?i:png|jpe?g|gif|webp))\)`)

func missingReportScreenshotRefs(taskDir, markdown string) []string {
	if taskDir == "" || markdown == "" {
		return nil
	}
	seen := map[string]bool{}
	var missing []string
	for _, match := range reportScreenshotRefRe.FindAllStringSubmatch(markdown, -1) {
		raw := strings.TrimSpace(match[1])
		if raw == "" || strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") || filepath.IsAbs(raw) {
			continue
		}
		rel := filepath.Clean(strings.TrimPrefix(raw, "/"))
		const prefix = "findings" + string(os.PathSeparator) + "screenshots" + string(os.PathSeparator)
		if !strings.HasPrefix(rel, prefix) || strings.Contains(rel, ".."+string(os.PathSeparator)) {
			continue
		}
		if seen[rel] {
			continue
		}
		seen[rel] = true
		if info, err := os.Stat(filepath.Join(taskDir, rel)); err != nil || info.IsDir() {
			missing = append(missing, filepath.ToSlash(rel))
		}
	}
	return missing
}
