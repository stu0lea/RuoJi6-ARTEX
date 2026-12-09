package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/internal/sandbox"
	"github.com/Autumn-27/artex/internal/toolguard"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/mcp"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type stdioRPCRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type stdioRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *stdioRPCError  `json:"error"`
}

type stdioRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *stdioRPCError) Error() string {
	return fmt.Sprintf("mcp rpc error %d: %s", e.Code, e.Message)
}

type stdioRemoteTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// tailBuffer keeps the last limit bytes written to it so child-process stderr
// can surface actionable diagnostics without unbounded memory growth.
type tailBuffer struct {
	mu    sync.Mutex
	limit int
	buf   []byte
}

func newTailBuffer(limit int) *tailBuffer {
	return &tailBuffer{limit: limit}
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(p) >= t.limit {
		t.buf = append(t.buf[:0], p[len(p)-t.limit:]...)
		return len(p), nil
	}
	if excess := len(t.buf) + len(p) - t.limit; excess > 0 {
		copy(t.buf, t.buf[excess:])
		t.buf = t.buf[:len(t.buf)-excess]
	}
	t.buf = append(t.buf, p...)
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.TrimSpace(string(t.buf))
}

// stdioMCPClient speaks JSON-RPC 2.0 over newline-delimited stdio to a child
// MCP server spawned in an explicit working directory (so file-writing tools
// such as Playwright's browser_take_screenshot resolve relative paths inside
// the active agent session/workspace rather than the server binary's CWD).
type stdioMCPClient struct {
	server      string
	w           io.Writer
	mu          sync.Mutex
	nextID      int
	pending     map[int]chan stdioRPCResponse
	closeCh     chan struct{}
	once        sync.Once
	cmd         *exec.Cmd
	stream      *sandbox.StreamSession
	stdin       io.Closer
	stderr      *tailBuffer
	releaseSlot func()
	closeOnce   sync.Once

	mgr              *sandbox.Manager
	target           sandbox.Target
	containerWorkDir string
	nativeShot       bool
	mcpPIDFile       string
}

const maxSandboxBrowserMCPPerTarget = 2

var (
	sandboxBrowserSlotsMu sync.Mutex
	sandboxBrowserSlots   = map[string]chan struct{}{}
)

func acquireSandboxBrowserSlot(ctx context.Context, targetKey string) (func(), error) {
	sandboxBrowserSlotsMu.Lock()
	ch, ok := sandboxBrowserSlots[targetKey]
	if !ok {
		ch = make(chan struct{}, maxSandboxBrowserMCPPerTarget)
		sandboxBrowserSlots[targetKey] = ch
	}
	sandboxBrowserSlotsMu.Unlock()
	select {
	case ch <- struct{}{}:
		var once sync.Once
		return func() {
			once.Do(func() { <-ch })
		}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func newStdioMCPClient(ctx context.Context, server, workDir, command string, env map[string]string, args ...string) (*stdioMCPClient, error) {
	if mgr := sandbox.Default(); mgr != nil && mgr.Enabled() {
		if target, ok := sandbox.TargetFrom(ctx); ok {
			return newSandboxStdioMCPClient(ctx, mgr, target, server, workDir, command, env, args...)
		}
	}
	cmd := exec.Command(command, args...)
	if strings.TrimSpace(workDir) != "" {
		cmd.Dir = workDir
	}
	var extraEnv []string
	if tmpDir := strings.TrimSpace(agent.RunInfoFrom(ctx).TmpDir); tmpDir != "" {
		extraEnv = append(extraEnv, toolguard.TempEnvForDir(tmpDir)...)
	} else if strings.TrimSpace(workDir) != "" {
		extraEnv = toolguard.EnsureTempEnv(workDir, nil)
	}
	for k, v := range env {
		extraEnv = append(extraEnv, k+"="+v)
	}
	if len(extraEnv) > 0 {
		cmd.Env = toolguard.MergeEnv(os.Environ(), extraEnv)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr := newTailBuffer(4096)
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	c := &stdioMCPClient{
		server:  server,
		w:       stdin,
		pending: map[int]chan stdioRPCResponse{},
		closeCh: make(chan struct{}),
		cmd:     cmd,
		stdin:   stdin,
		stderr:  stderr,
	}
	go c.readLoop(stdout)
	if err := c.initialize(ctx); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

func newSandboxStdioMCPClient(ctx context.Context, mgr *sandbox.Manager, target sandbox.Target, server, workDir, command string, env map[string]string, args ...string) (*stdioMCPClient, error) {
	containerWorkDir := sandbox.ContainerWorkDir
	if strings.TrimSpace(workDir) != "" {
		containerWorkDir = sandbox.HostToContainerPath(mgr.Config().LocalRootFor(target), workDir)
	}
	// Probe once before acquiring a browser slot. The helper only succeeds when
	// the sandbox image provides Xvfb, xdotool and ImageMagick and the virtual
	// display is ready; older images keep the existing headless behavior.
	nativeShot := false
	if server == browserMCPName && target.Scope == sandbox.ScopeTask {
		nativeShot = sandboxWindowShotSupported(ctx, mgr, target)
	}

	var releaseSlot func()
	if server == browserMCPName && target.Scope == sandbox.ScopeTask {
		rel, err := acquireSandboxBrowserSlot(ctx, target.Key())
		if err != nil {
			return nil, fmt.Errorf("wait browser sandbox slot for %s: %w", target.Key(), err)
		}
		releaseSlot = rel
	}
	sandboxProxyURL := ""
	if mgr != nil {
		sandboxProxyURL = stripURLCredentials(mgr.Config().ProxyURL)
	}
	adaptedArgs := adaptSandboxMCPArgs(args, sandboxProxyURL, nativeShot)
	envSlice := applyBrowserMCPEnv(server, buildSandboxMCPEnv(mgr, env))
	pidFile := ""
	if nativeShot {
		envSlice = setEnvEntry(envSlice, "DISPLAY", sandbox.ContainerDisplay)
	}
	cmd := append([]string{command}, adaptedArgs...)
	if nativeShot {
		// Record the MCP process PID so the window-capture helper can find this
		// client's Chromium window even when two reporters share one sandbox.
		pidFile = fmt.Sprintf("/tmp/.artex-browser-mcp-%d.pid", time.Now().UnixNano())
		cmd = append([]string{
			"sh", "-c",
			`pidfile="$1"; shift; echo "$$" > "$pidfile"; exec "$@"`,
			"artex-mcp", pidFile, command,
		}, adaptedArgs...)
	}
	stream, err := mgr.ExecStream(ctx, target, sandbox.ExecSpec{
		Cmd:     cmd,
		WorkDir: containerWorkDir,
		Env:     envSlice,
	})
	if err != nil {
		if releaseSlot != nil {
			releaseSlot()
		}
		return nil, err
	}
	stderr := newTailBuffer(4096)
	go func() { _, _ = io.Copy(stderr, stream.Stderr) }()
	c := &stdioMCPClient{
		server:           server,
		w:                stream.Stdin,
		pending:          map[int]chan stdioRPCResponse{},
		closeCh:          make(chan struct{}),
		stream:           stream,
		stdin:            stream.Stdin,
		stderr:           stderr,
		releaseSlot:      releaseSlot,
		mgr:              mgr,
		target:           target,
		containerWorkDir: containerWorkDir,
		nativeShot:       nativeShot,
		mcpPIDFile:       pidFile,
	}
	go c.readLoop(stream.Stdout)
	if err := c.initialize(ctx); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// adaptSandboxMCPArgs rewrites loopback --proxy-server flags (such as
// http://127.0.0.1:8788 persisted for local mode by syncBrowserMCPProxy) to the
// sandbox-reachable recording proxy URL (e.g. http://172.30.0.2:8788).
// Chromium rejects inline credentials in --proxy-server, so sandboxProxyURL must
// be credential-free; Layer-1 container source IP provides attribution.
//
// When headed is true the sandbox runs Chromium on its virtual X display, so
// any persisted --headless flag is dropped. The MCP database row stays
// headless-safe for local mode and older sandbox images.
func adaptSandboxMCPArgs(args []string, sandboxProxyURL string, headed bool) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if headed && (arg == "--headless" || strings.HasPrefix(arg, "--headless=")) {
			continue
		}
		if arg == "--proxy-server" && i+1 < len(args) {
			val := args[i+1]
			i++
			if isLoopbackProxyTarget(val) {
				if sandboxProxyURL != "" {
					out = append(out, "--proxy-server", sandboxProxyURL)
				}
				continue
			}
			out = append(out, "--proxy-server", val)
			continue
		}
		if strings.HasPrefix(arg, "--proxy-server=") {
			val := strings.TrimPrefix(arg, "--proxy-server=")
			if isLoopbackProxyTarget(val) {
				if sandboxProxyURL != "" {
					out = append(out, "--proxy-server="+sandboxProxyURL)
				}
				continue
			}
			out = append(out, arg)
			continue
		}
		out = append(out, arg)
	}
	return out
}

// sandboxWindowShotSupported reports whether the target image can capture a
// real Chromium window. The helper waits for Xvfb to come up, so a successful
// probe also means the display is ready before Playwright starts.
func sandboxWindowShotSupported(ctx context.Context, mgr *sandbox.Manager, target sandbox.Target) bool {
	if mgr == nil || !target.Valid() {
		return false
	}
	probeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	res := mgr.Exec(probeCtx, target, sandbox.ExecSpec{
		Cmd:     []string{"/usr/local/bin/artex-browser-window-shot", "--self-test"},
		WorkDir: sandbox.ContainerWorkDir,
		Env:     []string{"DISPLAY=" + sandbox.ContainerDisplay},
		Timeout: 15 * time.Second,
	})
	return res.Err == nil && res.ExitCode == 0
}

func setEnvEntry(env []string, key, value string) []string {
	prefix := key + "="
	out := env[:0]
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			continue
		}
		out = append(out, kv)
	}
	return append(out, prefix+value)
}

// applyBrowserMCPEnv makes Chromium use Simplified Chinese for its own UI and
// built-in pages. --lang only reaches the browser process; Linux locale
// variables are what make renderer and utility children such as the JSON
// viewer use zh-CN resources too. Other MCP servers keep their configured env.
func applyBrowserMCPEnv(server string, env []string) []string {
	if server != browserMCPName {
		return env
	}
	env = setEnvEntry(env, "LANG", "zh_CN.UTF-8")
	env = setEnvEntry(env, "LANGUAGE", "zh_CN:zh")
	return setEnvEntry(env, "LC_ALL", "zh_CN.UTF-8")
}

func isLoopbackProxyTarget(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	h := strings.ToLower(strings.Trim(strings.TrimSpace(u.Hostname()), "[]"))
	if h == "localhost" || h == "0.0.0.0" || h == "::" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
		return true
	}
	return false
}

func stripURLCredentials(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.User = nil
	return u.String()
}

// buildSandboxMCPEnv merges MCP-configured env vars with sandbox proxy/CA env
// vars so host-side CA paths (like /app/data/traffic/_ca/mitmproxy-ca-cert.pem)
// never clobber the in-container mounted CA path (/etc/artex/ca.crt).
func buildSandboxMCPEnv(mgr *sandbox.Manager, userEnv map[string]string) []string {
	merged := make(map[string]string, len(userEnv)+12)
	hostCA := ""
	if mgr != nil {
		hostCA = strings.TrimSpace(mgr.Config().CACertPath)
	}
	for k, v := range userEnv {
		if isHostCAPathOverride(k, v, hostCA) {
			continue
		}
		merged[k] = v
	}
	if mgr != nil {
		for _, kv := range mgr.ProxyEnv(true) {
			if k, v, ok := strings.Cut(kv, "="); ok {
				merged[k] = v
			}
		}
	}
	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+merged[k])
	}
	return out
}

func isHostCAPathOverride(key, val, hostCA string) bool {
	switch key {
	case "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO":
		v := strings.TrimSpace(val)
		if v == "" {
			return true
		}
		if hostCA != "" && v == hostCA {
			return true
		}
		// Persisted control-plane paths do not exist inside sandbox containers.
		if strings.HasPrefix(v, "/app/data/") || strings.Contains(v, "mitmproxy-ca-cert.pem") {
			return true
		}
	}
	return false
}

func (c *stdioMCPClient) readLoop(r io.Reader) {
	br := bufio.NewReaderSize(r, 64*1024)
	for {
		line, err := br.ReadBytes('\n')
		line = bytes.TrimSpace(line)
		if len(line) > 0 {
			var resp stdioRPCResponse
			if json.Unmarshal(line, &resp) == nil && resp.ID != 0 {
				c.mu.Lock()
				ch := c.pending[resp.ID]
				delete(c.pending, resp.ID)
				c.mu.Unlock()
				if ch != nil {
					ch <- resp
				}
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				break
			}
			break
		}
	}
	c.once.Do(func() { close(c.closeCh) })
}

func (c *stdioMCPClient) writeLocked(v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = c.w.Write(data)
	return err
}

func (c *stdioMCPClient) notify(method string, params any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writeLocked(stdioRPCRequest{JSONRPC: "2.0", Method: method, Params: params})
}

func (c *stdioMCPClient) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.mu.Lock()
	c.nextID++
	id := c.nextID
	ch := make(chan stdioRPCResponse, 1)
	c.pending[id] = ch
	err := c.writeLocked(stdioRPCRequest{JSONRPC: "2.0", ID: id, Method: method, Params: params})
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.closeCh:
		if msg := c.stderr.String(); msg != "" {
			return nil, fmt.Errorf("mcp: connection closed (%s)", msg)
		}
		return nil, fmt.Errorf("mcp: connection closed")
	case resp := <-ch:
		if resp.Error != nil {
			return nil, resp.Error
		}
		return resp.Result, nil
	}
}

func (c *stdioMCPClient) initialize(ctx context.Context) error {
	_, err := c.call(ctx, "initialize", map[string]any{
		"protocolVersion": "2024-11-05",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "norma", "version": "0.2"},
	})
	if err != nil {
		return err
	}
	return c.notify("notifications/initialized", map[string]any{})
}

func (c *stdioMCPClient) Tools(ctx context.Context) ([]actool.CoreTool, error) {
	raw, err := c.call(ctx, "tools/list", map[string]any{})
	if err != nil {
		return nil, err
	}
	var res struct {
		Tools []stdioRemoteTool `json:"tools"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, err
	}
	out := make([]actool.CoreTool, 0, len(res.Tools))
	for _, rt := range res.Tools {
		out = append(out, c.wrap(rt))
	}
	return out, nil
}

func (c *stdioMCPClient) wrap(rt stdioRemoteTool) actool.CoreTool {
	schema := rt.InputSchema
	if schema == nil {
		schema = map[string]any{"type": "object"}
	}
	full := mcp.ToolName(c.server, rt.Name)
	return actool.Build(actool.Spec{
		Name:        full,
		Description: rt.Description,
		Schema:      schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.AskUser("call MCP tool " + full + "?")
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var args any
			if len(in) > 0 {
				_ = json.Unmarshal(in, &args)
			}
			argsMap, _ := args.(map[string]any)
			savedScreenshot := ""
			if strings.EqualFold(rt.Name, "browser_take_screenshot") {
				if unique, ok := uniqueReportScreenshotPath(mcpStringArg(argsMap, "filename")); ok {
					argsMap["filename"] = unique
					args = argsMap
					savedScreenshot = c.displayOutputPath(unique)
				}
			}
			if c.windowShotActive() {
				if argsMap != nil &&
					strings.EqualFold(rt.Name, "browser_take_screenshot") &&
					mcpStringArg(argsMap, "filename") != "" &&
					mcpStringArg(argsMap, "element") == "" &&
					mcpStringArg(argsMap, "ref") == "" {
					return c.callWindowScreenshot(ctx, rt.Name, args, argsMap, tc, savedScreenshot)
				}
			}
			raw, err := c.call(ctx, "tools/call", map[string]any{"name": rt.Name, "arguments": args})
			if err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			res, err := c.parseToolResult(raw, tc)
			if err == nil && !res.IsError && savedScreenshot != "" {
				res.Content = append(res.Content, llm.TextBlock(actool.Capture(tc, screenshotPathNote(savedScreenshot))))
			}
			return res, err
		},
	})
}

func (c *stdioMCPClient) windowShotActive() bool {
	return c != nil && c.nativeShot && c.mgr != nil && c.target.Valid() &&
		c.server == browserMCPName && c.mcpPIDFile != ""
}

// windowShotWindowSize keeps report images at one stable size. Override with
// ARTEX_SHOT_WINDOW_SIZE (e.g. "1280x800"); a non-numeric value such as "off"
// leaves the window as Playwright sized it.
func windowShotWindowSize() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_SHOT_WINDOW_SIZE")); v != "" {
		return v
	}
	return "1440x900"
}

func (c *stdioMCPClient) parseToolResult(raw json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var res struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return actool.Errorf("Error: bad MCP response: " + err.Error()), nil
	}
	var text string
	for _, blk := range res.Content {
		text += blk.Text
	}
	return actool.Result{Content: []llm.ContentBlock{llm.TextBlock(actool.Capture(tc, text))}, IsError: res.IsError}, nil
}

// callWindowScreenshot lets Playwright save its normal viewport screenshot
// first (which also waits for fonts and layout), then overwrites that file with
// an X11 capture of the same Chromium window. The result keeps Playwright's
// success semantics while report images gain the real address bar.
func (c *stdioMCPClient) callWindowScreenshot(ctx context.Context, name string, args any, argsMap map[string]any, tc *actool.ToolContext, savedScreenshot string) (actool.Result, error) {
	isJSON, jsonPretty := c.jsonViewerState(ctx)
	raw, err := c.call(ctx, "tools/call", map[string]any{"name": name, "arguments": args})
	if err != nil {
		return actool.Errorf("Error: " + err.Error()), nil
	}
	res, parseErr := c.parseToolResult(raw, tc)
	if parseErr != nil || res.IsError {
		return res, parseErr
	}

	outPath := c.resolveContainerOutputPath(mcpStringArg(argsMap, "filename"))
	env := []string{
		"DISPLAY=" + sandbox.ContainerDisplay,
		"ARTEX_SHOT_WINDOW_SIZE=" + windowShotWindowSize(),
	}
	// Chromium's JSON viewer keeps its Pretty-print toggle in a closed shadow
	// root, so only real pointer input can flip it. The helper clicks it inside
	// the X11 window right before the capture; skip when the document is
	// already expanded so a re-shoot never toggles it back to one line.
	if isJSON && !jsonPretty {
		env = append(env, "ARTEX_SHOT_PRETTY_JSON=1")
	}
	capture := c.mgr.Exec(ctx, c.target, sandbox.ExecSpec{
		Cmd:     []string{"/usr/local/bin/artex-browser-window-shot", outPath, c.mcpPIDFile},
		WorkDir: c.containerWorkDir,
		Env:     env,
		Timeout: 30 * time.Second,
	})
	note := "\n[artex] Replaced the page-only image with a real Chromium window capture (browser chrome and address bar included)."
	if isJSON && !jsonPretty {
		note += " Enabled the browser's native JSON Pretty-print before the capture."
	}
	if savedScreenshot != "" {
		note += screenshotPathNote(savedScreenshot)
	}
	if capture.Err != nil || capture.ExitCode != 0 {
		detail := strings.TrimSpace(capture.Output)
		if detail == "" {
			detail = "unknown error"
		}
		note = "\n[artex] Real browser-window capture failed; the page-only screenshot was kept: " + detail
		if savedScreenshot != "" {
			note += screenshotPathNote(savedScreenshot)
		}
	}
	res.Content = append(res.Content, llm.TextBlock(actool.Capture(tc, note)))
	return res, nil
}

var reportScreenshotNameRe = regexp.MustCompile(`(?i)^(finding-[0-9]+)-`)

// uniqueReportScreenshotPath replaces a report screenshot filename with a
// stable, unique evidence name. Report agents take screenshots before the final
// step outline is known; encoding the step in the filename makes later renumber
// or retake collide and silently overwrite the wrong image. The returned path
// is the exact path the agent must use in Markdown.
func uniqueReportScreenshotPath(requested string) (string, bool) {
	requested = strings.TrimSpace(requested)
	if requested == "" {
		return "", false
	}
	clean := path.Clean(requested)
	base := path.Base(clean)
	match := reportScreenshotNameRe.FindStringSubmatch(base)
	if match == nil {
		return requested, false
	}
	ext := strings.ToLower(path.Ext(base))
	if ext == "" {
		ext = ".png"
	}
	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		// crypto/rand failure is exceptional; the nanosecond timestamp plus the
		// requested basename still avoids reusing the agent-provided name.
		n := time.Now().UnixNano()
		suffix = [4]byte{byte(n), byte(n >> 8), byte(n >> 16), byte(n >> 24)}
	}
	name := fmt.Sprintf("%s-evidence-%s-%x%s", match[1], time.Now().UTC().Format("20060102T150405Z"), suffix, ext)
	return path.Join(path.Dir(clean), name), true
}

func screenshotPathNote(saved string) string {
	return "\n[artex] Saved screenshot as: " + saved + "\nUse this exact workspace-relative path in the report. Do not rename it and do not reuse it for another capture."
}

// displayOutputPath turns an absolute container path into the workspace-relative
// path the report must contain, so a screenshot saved by an absolute filename
// still yields a portable Markdown link.
func (c *stdioMCPClient) displayOutputPath(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || !strings.HasPrefix(value, "/") {
		return value
	}
	base := c.containerWorkDir
	if base == "" {
		base = sandbox.ContainerWorkDir
	}
	base = path.Clean(base)
	clean := path.Clean(value)
	if clean == base {
		return "."
	}
	if strings.HasPrefix(clean, base+"/") {
		return strings.TrimPrefix(clean, base+"/")
	}
	return clean
}

// jsonViewerState asks the page whether it is a JSON document and, if so,
// whether Chromium's viewer already shows it expanded. Failures are treated as
// "not JSON" so screenshots keep working exactly as before.
func (c *stdioMCPClient) jsonViewerState(ctx context.Context) (isJSON, pretty bool) {
	const probe = `() => {
		if (document.contentType !== "application/json") return "other";
		const pre = document.querySelector("pre");
		const text = (pre ? pre.textContent : (document.body ? document.body.innerText : "")) || "";
		return text.trim().split("\n").length > 1 ? "pretty" : "compact";
	}`
	raw, err := c.call(ctx, "tools/call", map[string]any{
		"name":      "browser_evaluate",
		"arguments": map[string]any{"function": probe},
	})
	if err != nil {
		return false, false
	}
	var res struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if json.Unmarshal(raw, &res) != nil {
		return false, false
	}
	var text string
	for _, blk := range res.Content {
		text += blk.Text
	}
	state, ok := mcpResultString(text)
	if !ok {
		return false, false
	}
	switch state {
	case "pretty":
		return true, true
	case "compact":
		return true, false
	}
	return false, false
}

// mcpResultString decodes the value of the "### Result" section in a
// Playwright MCP text response. The trailing "### Ran Playwright code" section
// repeats the evaluated source, so only the Result section is authoritative.
func mcpResultString(text string) (string, bool) {
	const marker = "### Result"
	i := strings.Index(text, marker)
	if i < 0 {
		return "", false
	}
	body := text[i+len(marker):]
	if j := strings.Index(body, "\n### "); j >= 0 {
		body = body[:j]
	}
	var value string
	if json.Unmarshal([]byte(strings.TrimSpace(body)), &value) != nil {
		return "", false
	}
	return value, true
}

func (c *stdioMCPClient) resolveContainerOutputPath(name string) string {
	name = strings.TrimSpace(name)
	if strings.HasPrefix(name, "/") {
		return path.Clean(name)
	}
	base := c.containerWorkDir
	if base == "" {
		base = sandbox.ContainerWorkDir
	}
	return path.Join(base, name)
}

func mcpStringArg(args map[string]any, key string) string {
	if args == nil {
		return ""
	}
	v, ok := args[key]
	if !ok {
		return ""
	}
	s, _ := v.(string)
	return strings.TrimSpace(s)
}

func (c *stdioMCPClient) Close() error {
	c.closeOnce.Do(func() {
		if c.stdin != nil {
			_ = c.stdin.Close()
		}
		if c.stream != nil {
			_ = c.stream.Close()
		}
		if c.cmd != nil && c.cmd.Process != nil {
			_ = c.cmd.Process.Kill()
			_ = c.cmd.Wait()
		}
		if c.releaseSlot != nil {
			c.releaseSlot()
		}
	})
	return nil
}
