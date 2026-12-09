// Package oob owns the per-task interactsh client sessions used for out-of-band
// (OAST) callbacks. Each task registers its own session, and every callback is
// persisted so results survive a process restart.
package oob

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/miekg/dns"
	ishclient "github.com/projectdiscovery/interactsh/pkg/client"
	ishopts "github.com/projectdiscovery/interactsh/pkg/options"
	ishserver "github.com/projectdiscovery/interactsh/pkg/server"
	"gopkg.in/yaml.v3"
)

const (
	// DefaultPollInterval is how often interactsh asks the server for callbacks.
	DefaultPollInterval = 5 * time.Second
	// DefaultMaxTokensPerTask is the default callback URL limit for one task.
	DefaultMaxTokensPerTask = 500
	// MaxTokensPerTaskLimit is the largest configurable per-task limit.
	MaxTokensPerTaskLimit = 1000
	// EmptyPollNudgeAt is the first nudge to stop waiting on a silent token.
	EmptyPollNudgeAt = 3
	// EmptyPollStopAt is the hard threshold where the agent should pivot.
	EmptyPollStopAt = 5

	maxRawPartLen     = 16 * 1024
	maxBodyLen        = 8 * 1024
	maxQueryLen       = 2 * 1024
	maxHeaderValueLen = 1024
	maxFullIDLen      = 1024
	maxHeaderCount    = 100
	emptyPollStateCap = 1024
)

// ErrDisabled is returned when the global OOB switch is off.
var ErrDisabled = errors.New("带外回调未开启")

// Config is the runtime interactsh configuration.
type Config struct {
	Enabled   bool
	ServerURL string
	Token     string
	// MaxTokensPerTask bounds callback URLs generated inside one task.
	MaxTokensPerTask int
	// HTTPPort, when set, is the port used in generated http:// callback URLs.
	// 0 keeps the legacy behaviour of reusing the control endpoint's port.
	HTTPPort int
}

// ConnectionCheck is one independently testable OAST network path.
type ConnectionCheck struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	OK       bool   `json:"ok"`
	Detail   string `json:"detail"`
}

// ConnectionTestResult reports every required port instead of stopping at the
// first failure, so a deployment with only DNS or HTTP broken is still visible.
type ConnectionTestResult struct {
	OK     bool              `json:"ok"`
	Error  string            `json:"error,omitempty"`
	Checks []ConnectionCheck `json:"checks"`
}

func (c Config) normalized() Config {
	if normalized, err := NormalizeServerURL(c.ServerURL); err == nil {
		c.ServerURL = normalized
	} else {
		c.ServerURL = strings.TrimRight(strings.TrimSpace(c.ServerURL), "/")
	}
	c.Token = strings.TrimSpace(c.Token)
	if c.MaxTokensPerTask <= 0 {
		c.MaxTokensPerTask = DefaultMaxTokensPerTask
	}
	if c.MaxTokensPerTask > MaxTokensPerTaskLimit {
		c.MaxTokensPerTask = MaxTokensPerTaskLimit
	}
	if c.HTTPPort < 0 || c.HTTPPort > 65535 {
		c.HTTPPort = 0
	}
	return c
}

// NormalizeServerURL accepts a bare host or an HTTP(S) base URL and returns the
// canonical form used by the interactsh client. An empty value means "not
// configured"; callers decide whether that is allowed for the current action.
func NormalizeServerURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("interactsh 服务器地址无效: %w", err)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("interactsh 服务器地址只支持 http 或 https")
	}
	if u.Hostname() == "" {
		return "", errors.New("interactsh 服务器地址缺少主机名")
	}
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimRight(u.Path, "/")
	if u.RawPath != "" {
		u.RawPath = strings.TrimRight(u.RawPath, "/")
	}
	return u.String(), nil
}

// Store is the persistence surface the manager needs. db.DB implements it.
type Store interface {
	LoadOOBSession(taskID int64) (*db.OOBSession, error)
	SaveOOBSession(taskID int64, serverURL, sessionYAML string) error
	AddOOBToken(taskID int64, token, url, note string) error
	OOBTokenCount(taskID int64) (int, error)
	ListOOBTokens(taskID int64) ([]string, error)
	InsertOOBInteraction(taskID int64, it *db.OOBInteraction) error
	UnreadOOBInteractions(taskID int64, token string, limit int) ([]*db.OOBInteraction, error)
	MarkOOBInteractionsDelivered(taskID int64, ids []int64) error
}

// Token is one generated callback endpoint.
type Token struct {
	Token  string `json:"token"`
	URL    string `json:"url"`
	Host   string `json:"host"`
	Note   string `json:"note,omitempty"`
	Server string `json:"server"`
}

type taskState struct {
	mu        sync.Mutex
	client    *ishclient.Client
	serverURL string
	authToken string
}

// Manager lazily creates and caches one interactsh client per task.
type Manager struct {
	mu           sync.RWMutex
	cfg          Config
	store        Store
	states       map[int64]*taskState
	pollInterval time.Duration

	emptyPollMu sync.Mutex
	emptyPolls  map[string]int
}

func NewManager(store Store, cfg Config) *Manager {
	return &Manager{
		cfg:          cfg.normalized(),
		store:        store,
		states:       map[int64]*taskState{},
		pollInterval: DefaultPollInterval,
		emptyPolls:   map[string]int{},
	}
}

func (m *Manager) Config() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg
}

// SetConfig applies a new configuration. Changing the server or credentials
// closes every existing client; old sessions are kept in the database so they can
// be resumed if the user switches back.
func (m *Manager) SetConfig(cfg Config) {
	cfg = cfg.normalized()
	m.mu.Lock()
	if m.cfg == cfg {
		m.mu.Unlock()
		return
	}
	restartClients := m.cfg.Enabled != cfg.Enabled ||
		m.cfg.ServerURL != cfg.ServerURL ||
		m.cfg.Token != cfg.Token
	var old map[int64]*taskState
	if restartClients {
		old = m.states
		m.states = map[int64]*taskState{}
	}
	m.cfg = cfg
	m.mu.Unlock()
	log.Printf("[oob] 配置已更新: 启用=%t 服务端=%q 每任务上限=%d",
		cfg.Enabled, cfg.ServerURL, cfg.MaxTokensPerTask)
	for _, st := range old {
		go st.close()
	}
}

func (m *Manager) state(taskID int64) *taskState {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.states[taskID]
	if st == nil {
		st = &taskState{}
		m.states[taskID] = st
	}
	return st
}

func (st *taskState) close() {
	st.mu.Lock()
	c := st.client
	st.client = nil
	st.mu.Unlock()
	if c == nil {
		return
	}
	if err := c.StopPolling(); err != nil && !strings.Contains(err.Error(), "not polling") {
		log.Printf("[oob] 停止轮询失败: %v", err)
	}
	if err := c.Close(); err != nil {
		log.Printf("[oob] 关闭客户端失败: %v", err)
	}
}

func (m *Manager) ensureClient(taskID int64) (*ishclient.Client, Config, error) {
	cfg := m.Config()
	if !cfg.Enabled {
		return nil, cfg, ErrDisabled
	}
	if cfg.ServerURL == "" {
		return nil, cfg, errors.New("请先在系统设置中配置 interactsh 服务器地址")
	}
	st := m.state(taskID)
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.client != nil && st.serverURL == cfg.ServerURL && st.authToken == cfg.Token {
		return st.client, cfg, nil
	}
	if st.client != nil {
		old := st.client
		st.client = nil
		if err := old.StopPolling(); err == nil {
			_ = old.Close()
		}
	}
	c, err := m.newClient(taskID, cfg)
	if err != nil {
		return nil, cfg, err
	}
	if err := c.StartPolling(m.pollInterval, func(in *ishserver.Interaction) {
		m.handleInteraction(taskID, in)
	}); err != nil {
		_ = c.Close()
		return nil, cfg, fmt.Errorf("启动回调轮询失败: %w", err)
	}
	st.client = c
	st.serverURL = cfg.ServerURL
	st.authToken = cfg.Token
	log.Printf("[oob] 任务 %d 已连接 interactsh: %s", taskID, cfg.ServerURL)
	return c, cfg, nil
}

func (m *Manager) newClient(taskID int64, cfg Config) (*ishclient.Client, error) {
	if sess, err := m.store.LoadOOBSession(taskID); err != nil {
		return nil, fmt.Errorf("读取 OOB 会话失败: %w", err)
	} else if sess != nil && strings.TrimRight(sess.ServerURL, "/") == cfg.ServerURL {
		var si ishopts.SessionInfo
		if err := yaml.Unmarshal([]byte(sess.SessionYAML), &si); err == nil &&
			si.CorrelationID != "" && strings.TrimSpace(si.Token) == cfg.Token {
			c, err := ishclient.New(&ishclient.Options{
				ServerURL:           cfg.ServerURL,
				Token:               cfg.Token,
				DisableHTTPFallback: true,
				SessionInfo:         &si,
				KeepAliveInterval:   time.Minute,
			})
			if err == nil {
				m.persistSession(taskID, c)
				log.Printf("[oob] 任务 %d 复用已保存的 interactsh 会话", taskID)
				return c, nil
			}
			log.Printf("[oob] 任务 %d 恢复会话失败，将重新注册: %v", taskID, err)
		}
	}
	c, err := ishclient.New(&ishclient.Options{
		ServerURL:           cfg.ServerURL,
		Token:               cfg.Token,
		DisableHTTPFallback: true,
		KeepAliveInterval:   time.Minute,
	})
	if err != nil {
		return nil, fmt.Errorf("连接 interactsh 服务器失败: %w", err)
	}
	log.Printf("[oob] 任务 %d 注册新的 interactsh 会话成功", taskID)
	m.persistSession(taskID, c)
	return c, nil
}

func (m *Manager) persistSession(taskID int64, c *ishclient.Client) {
	f, err := os.CreateTemp("", "artex-oob-*.yaml")
	if err != nil {
		log.Printf("[oob] 任务 %d 创建会话临时文件失败: %v", taskID, err)
		return
	}
	path := f.Name()
	_ = f.Close()
	defer os.Remove(path)
	if err := c.SaveSessionTo(path); err != nil {
		log.Printf("[oob] 任务 %d 保存会话失败: %v", taskID, err)
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		log.Printf("[oob] 任务 %d 读取会话失败: %v", taskID, err)
		return
	}
	var si ishopts.SessionInfo
	if err := yaml.Unmarshal(data, &si); err != nil || si.ServerURL == "" {
		log.Printf("[oob] 任务 %d 解析会话失败: %v", taskID, err)
		return
	}
	if err := m.store.SaveOOBSession(taskID, strings.TrimRight(si.ServerURL, "/"), string(data)); err != nil {
		log.Printf("[oob] 任务 %d 持久化会话失败: %v", taskID, err)
	}
}

// Generate registers (if needed) and returns a fresh callback endpoint for the
// task. The token is the leftmost DNS label and is what oob_poll filters on.
func (m *Manager) Generate(taskID int64, note string) (*Token, error) {
	if taskID <= 0 {
		return nil, errors.New("OOB 工具只能在任务内使用")
	}
	c, cfg, err := m.ensureClient(taskID)
	if err != nil {
		return nil, err
	}
	n, err := m.store.OOBTokenCount(taskID)
	if err != nil {
		return nil, err
	}
	if n >= cfg.MaxTokensPerTask {
		return nil, fmt.Errorf("本任务已生成 %d 个回调地址，达到上限 %d；请复用已有地址", n, cfg.MaxTokensPerTask)
	}
	host := c.URL()
	if host == "" {
		return nil, errors.New("生成回调地址失败（客户端已关闭）")
	}
	token := tokenFromHost(host)
	if token == "" {
		return nil, errors.New("解析回调地址失败")
	}
	// interactsh appends the control endpoint's port to the callback host, so the
	// port has to be rebuilt: http callbacks use the dedicated HTTP port (a
	// mainland-blocked domain cannot serve them on 80), and only fall back to the
	// control endpoint when no HTTP port is configured.
	cbHost := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		cbHost = h
	}
	cbScheme := "http"
	cbPort := ""
	if cfg.HTTPPort > 0 {
		if cfg.HTTPPort != 80 {
			cbPort = ":" + strconv.Itoa(cfg.HTTPPort)
		}
	} else if strings.HasPrefix(cfg.ServerURL, "https://") {
		cbScheme = "https"
		if u, err := url.Parse(cfg.ServerURL); err == nil && u.Port() != "" && u.Port() != "443" {
			cbPort = ":" + u.Port()
		}
	}
	fullHost := cbHost + cbPort
	cbURL := cbScheme + "://" + fullHost
	if err := m.store.AddOOBToken(taskID, token, cbURL, strings.TrimSpace(note)); err != nil {
		return nil, fmt.Errorf("记录回调地址失败: %w", err)
	}
	log.Printf("[oob] 任务 %d 生成回调地址（token %s，备注 %q）",
		taskID, maskToken(token), strings.TrimSpace(note))
	return &Token{Token: token, URL: cbURL, Host: fullHost, Note: strings.TrimSpace(note), Server: cfg.ServerURL}, nil
}

// TokenOwned reports whether token was generated by this task.
func (m *Manager) TokenOwned(taskID int64, token string) (bool, error) {
	token = normalizeTokenArg(token)
	tokens, err := m.store.ListOOBTokens(taskID)
	if err != nil {
		return false, err
	}
	for _, t := range tokens {
		if strings.EqualFold(strings.TrimSpace(t), token) {
			return true, nil
		}
	}
	return false, nil
}

// Poll returns unread callbacks for one token and marks them delivered.
func (m *Manager) Poll(taskID int64, token string, limit int) ([]*db.OOBInteraction, error) {
	token = normalizeTokenArg(token)
	if token == "" {
		return nil, errors.New("token 不能为空")
	}
	cfg := m.Config()
	if !cfg.Enabled {
		return nil, ErrDisabled
	}
	if cfg.ServerURL == "" {
		return nil, errors.New("请先在系统设置中配置 interactsh 服务器地址")
	}
	owned, err := m.TokenOwned(taskID, token)
	if err != nil {
		return nil, err
	}
	if !owned {
		return nil, errors.New("token 不属于当前任务")
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 50 {
		limit = 50
	}
	list, err := m.store.UnreadOOBInteractions(taskID, token, limit)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		m.recordEmptyPoll(taskID, token)
		return nil, nil
	}
	m.resetEmptyPoll(taskID, token)
	ids := make([]int64, 0, len(list))
	for _, it := range list {
		ids = append(ids, it.ID)
	}
	if err := m.store.MarkOOBInteractionsDelivered(taskID, ids); err != nil {
		return nil, err
	}
	log.Printf("[oob] 任务 %d 交付 %d 条回调（token %s）", taskID, len(list), maskToken(token))
	return list, nil
}

// EmptyPollCount reports consecutive oob_poll calls that returned no new
// interactions for one task token. It is advisory state for steering the agent
// away from repeatedly polling a callback the target cannot reach.
func (m *Manager) EmptyPollCount(taskID int64, token string) int {
	key := emptyPollKey(taskID, normalizeTokenArg(token))
	m.emptyPollMu.Lock()
	defer m.emptyPollMu.Unlock()
	return m.emptyPolls[key]
}

func (m *Manager) recordEmptyPoll(taskID int64, token string) {
	key := emptyPollKey(taskID, token)
	m.emptyPollMu.Lock()
	defer m.emptyPollMu.Unlock()
	if len(m.emptyPolls) >= emptyPollStateCap {
		m.emptyPolls = map[string]int{}
	}
	m.emptyPolls[key]++
}

func (m *Manager) resetEmptyPoll(taskID int64, token string) {
	key := emptyPollKey(taskID, token)
	m.emptyPollMu.Lock()
	defer m.emptyPollMu.Unlock()
	delete(m.emptyPolls, key)
}

func emptyPollKey(taskID int64, token string) string {
	return fmt.Sprintf("%d\x00%s", taskID, strings.ToLower(strings.TrimSpace(token)))
}

func (m *Manager) handleInteraction(taskID int64, in *ishserver.Interaction) {
	if in == nil {
		return
	}
	tokens, err := m.store.ListOOBTokens(taskID)
	if err != nil {
		log.Printf("[oob] 读取任务 %d 的 token 失败: %v", taskID, err)
		return
	}
	token := matchToken(tokens, in)
	if token == "" {
		return
	}
	it := convertInteraction(taskID, token, in)
	if err := m.store.InsertOOBInteraction(taskID, it); err != nil {
		log.Printf("[oob] 保存任务 %d 的回调失败: %v", taskID, err)
		return
	}
}

// Close stops every poller. It is synchronous so the database can be closed
// safely afterwards.
func (m *Manager) Close() {
	m.mu.Lock()
	states := m.states
	m.states = map[int64]*taskState{}
	m.mu.Unlock()
	var wg sync.WaitGroup
	for _, st := range states {
		wg.Add(1)
		go func(st *taskState) {
			defer wg.Done()
			st.close()
		}(st)
	}
	wg.Wait()
}

// TestConnection registers a throwaway session and immediately deregisters it.
func TestConnection(serverURL, token string) error {
	serverURL, err := NormalizeServerURL(serverURL)
	if err != nil {
		return err
	}
	cfg := Config{Enabled: true, ServerURL: serverURL, Token: token}.normalized()
	if cfg.ServerURL == "" {
		return errors.New("请填写 interactsh 服务器地址")
	}
	c, err := ishclient.New(&ishclient.Options{
		ServerURL:           cfg.ServerURL,
		Token:               cfg.Token,
		DisableHTTPFallback: true,
	})
	if err != nil {
		return err
	}
	callbackHost := c.URL()
	_ = c.Close()
	if callbackHost == "" {
		return errors.New("服务器未返回可用回调域名")
	}
	return nil
}

// TestAllConnections verifies the HTTPS control endpoint, the HTTP callback
// listener, and both DNS transports. Registration runs first because its
// returned hostname is the most accurate callback name for the HTTP check.
func TestAllConnections(serverURL, token string, httpPort int) ConnectionTestResult {
	serverURL, err := NormalizeServerURL(serverURL)
	if err != nil {
		return ConnectionTestResult{Error: err.Error()}
	}
	cfg := Config{Enabled: true, ServerURL: serverURL, Token: token}.normalized()
	if cfg.ServerURL == "" {
		return ConnectionTestResult{Error: "请填写 interactsh 服务器地址"}
	}
	if httpPort < 0 || httpPort > 65535 {
		return ConnectionTestResult{Error: "HTTP 回调端口必须在 0-65535 之间"}
	}

	u, err := url.Parse(cfg.ServerURL)
	if err != nil {
		return ConnectionTestResult{Error: "interactsh 服务器地址无效: " + err.Error()}
	}
	controlHost := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	controlPort := 443
	if u.Scheme == "http" {
		controlPort = 80
	}
	if rawPort := u.Port(); rawPort != "" {
		controlPort, err = strconv.Atoi(rawPort)
		if err != nil {
			return ConnectionTestResult{Error: "interactsh 控制端口无效: " + rawPort}
		}
	}

	callbackScheme := u.Scheme
	callbackPort := controlPort
	callbackName := strings.ToUpper(callbackScheme) + " 回调端口"
	if httpPort > 0 {
		callbackScheme = "http"
		callbackPort = httpPort
		callbackName = "HTTP 回调端口"
	}

	checks := []ConnectionCheck{
		{Name: strings.ToUpper(u.Scheme) + " 控制端口", Protocol: "tcp", Port: controlPort},
		{Name: callbackName, Protocol: "tcp", Port: callbackPort},
		{Name: "DNS TCP", Protocol: "tcp", Port: 53},
		{Name: "DNS UDP", Protocol: "udp", Port: 53},
	}

	callbackHost := ""
	c, err := ishclient.New(&ishclient.Options{
		ServerURL:           cfg.ServerURL,
		Token:               cfg.Token,
		DisableHTTPFallback: true,
	})
	if err != nil {
		checks[0].Detail = shortCheckError(err)
	} else {
		callbackHost = normalizeCallbackHost(c.URL())
		if callbackHost == "" {
			checks[0].Detail = "注册成功，但服务器未返回可用回调域名"
		} else {
			checks[0].OK = true
			checks[0].Detail = "注册成功，回调域名 " + callbackHost
		}
		_ = c.Close()
	}

	requestHost := callbackHost
	baseDomain := callbackBaseDomain(controlHost, requestHost)
	if requestHost == "" {
		requestHost = controlHost
	}

	resolveCtx, resolveCancel := context.WithTimeout(context.Background(), 6*time.Second)
	serverIP, resolveErr := resolveOOBHost(resolveCtx, controlHost)
	resolveCancel()

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		detail, checkErr := testHTTPListener(callbackScheme, controlHost, callbackPort, requestHost)
		checks[1].Detail = detail
		checks[1].OK = checkErr == nil
	}()
	go func() {
		defer wg.Done()
		if resolveErr != nil {
			checks[2].Detail = "无法解析 " + controlHost + ": " + shortCheckError(resolveErr)
			return
		}
		if baseDomain == "" {
			checks[2].Detail = "无法确定 DNS 回调域名"
			return
		}
		detail, checkErr := testDNSListener(serverIP, baseDomain, "tcp")
		checks[2].Detail = detail
		checks[2].OK = checkErr == nil
	}()
	go func() {
		defer wg.Done()
		if resolveErr != nil {
			checks[3].Detail = "无法解析 " + controlHost + ": " + shortCheckError(resolveErr)
			return
		}
		if baseDomain == "" {
			checks[3].Detail = "无法确定 DNS 回调域名"
			return
		}
		detail, checkErr := testDNSListener(serverIP, baseDomain, "udp")
		checks[3].Detail = detail
		checks[3].OK = checkErr == nil
	}()
	wg.Wait()

	result := ConnectionTestResult{OK: true, Checks: checks}
	var failures []string
	for _, check := range checks {
		if check.OK {
			continue
		}
		result.OK = false
		detail := strings.TrimSpace(check.Detail)
		if detail == "" {
			detail = "未通过"
		}
		failures = append(failures, check.Name+": "+detail)
	}
	result.Error = strings.Join(failures, "；")
	return result
}

func normalizeCallbackHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if net.ParseIP(host) != nil {
		return ""
	}
	return host
}

func callbackBaseDomain(controlHost, callbackHost string) string {
	if controlHost != "" && net.ParseIP(controlHost) == nil {
		return controlHost
	}
	if i := strings.IndexByte(callbackHost, '.'); i >= 0 && i+1 < len(callbackHost) {
		return callbackHost[i+1:]
	}
	return ""
}

func resolveOOBHost(ctx context.Context, host string) (string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return "", err
	}
	for _, addr := range addrs {
		if v4 := addr.IP.To4(); v4 != nil {
			return v4.String(), nil
		}
	}
	if len(addrs) > 0 {
		return addrs[0].IP.String(), nil
	}
	return "", errors.New("没有可用地址")
}

func testHTTPListener(scheme, host string, port int, requestHost string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	target := (&url.URL{
		Scheme: scheme,
		Host:   net.JoinHostPort(host, strconv.Itoa(port)),
		Path:   "/",
	}).String()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "", err
	}
	req.Host = requestHost
	client := &http.Client{
		Timeout:   6 * time.Second,
		Transport: &http.Transport{Proxy: nil},
	}
	resp, err := client.Do(req)
	if err != nil {
		return shortCheckError(err), err
	}
	_ = resp.Body.Close()
	detail := "HTTP " + resp.Status
	if version := resp.Header.Get("X-Interactsh-Version"); version != "" {
		detail += "（Interactsh " + version + "）"
	}
	return detail, nil
}

func testDNSListener(serverIP, baseDomain, network string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	qname := fmt.Sprintf("artex-%d.%s.", time.Now().UnixNano(), strings.TrimSuffix(baseDomain, "."))
	msg := new(dns.Msg)
	msg.SetQuestion(qname, dns.TypeA)
	client := &dns.Client{Net: network, Timeout: 5 * time.Second}
	resp, _, err := client.ExchangeContext(ctx, msg, net.JoinHostPort(serverIP, "53"))
	if err != nil {
		return shortCheckError(err), err
	}
	if resp.Rcode != dns.RcodeSuccess {
		err = fmt.Errorf("DNS 返回 %s", dns.RcodeToString[resp.Rcode])
		return err.Error(), err
	}
	for _, rr := range resp.Answer {
		switch record := rr.(type) {
		case *dns.A:
			return "解析成功，A " + record.A.String(), nil
		case *dns.AAAA:
			return "解析成功，AAAA " + record.AAAA.String(), nil
		case *dns.CNAME:
			return "解析成功，CNAME " + record.Target, nil
		}
	}
	err = errors.New("DNS 响应没有回调记录")
	return err.Error(), err
}

func shortCheckError(err error) string {
	if err == nil {
		return ""
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "连接超时"
	}
	message := strings.TrimSpace(err.Error())
	if len(message) > 240 {
		message = message[:240] + "..."
	}
	return message
}

func tokenFromHost(host string) string {
	host = strings.TrimSpace(strings.ToLower(host))
	host = strings.TrimPrefix(host, "https://")
	host = strings.TrimPrefix(host, "http://")
	if i := strings.IndexByte(host, '/'); i >= 0 {
		host = host[:i]
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if i := strings.IndexByte(host, '.'); i > 0 {
		return host[:i]
	}
	return host
}

func normalizeTokenArg(token string) string {
	token = strings.TrimSpace(strings.ToLower(token))
	if strings.Contains(token, ".") {
		return tokenFromHost(token)
	}
	return token
}

// maskToken keeps enough of the token to correlate log lines without writing
// the full callback secret to server_logs.
func maskToken(token string) string {
	token = strings.TrimSpace(token)
	if token == "" {
		return "-"
	}
	if len(token) <= 8 {
		return token[:1] + "***"
	}
	return token[:8] + "..."
}

func matchToken(tokens []string, in *ishserver.Interaction) string {
	if len(tokens) == 0 || in == nil {
		return ""
	}
	haystack := strings.ToLower(strings.Join([]string{in.UniqueID, in.FullId, in.SMTPFrom}, " "))
	for _, token := range tokens {
		t := strings.ToLower(strings.TrimSpace(token))
		if t != "" && strings.Contains(haystack, t) {
			return token
		}
	}
	return ""
}

type rawTranscript struct {
	RawRequest  string `json:"raw_request,omitempty"`
	RawResponse string `json:"raw_response,omitempty"`
	QType       string `json:"q_type,omitempty"`
	SMTPFrom    string `json:"smtp_from,omitempty"`
}

func convertInteraction(taskID int64, token string, in *ishserver.Interaction) *db.OOBInteraction {
	method, path, query, headers, body := parseHTTP(in.RawRequest)
	fullID := strings.TrimSpace(in.FullId)
	if fullID == "" {
		fullID = strings.TrimSpace(in.UniqueID)
	}
	raw, _ := json.Marshal(rawTranscript{
		RawRequest:  truncate(in.RawRequest, maxRawPartLen),
		RawResponse: truncate(in.RawResponse, maxRawPartLen),
		QType:       in.QType,
		SMTPFrom:    truncate(in.SMTPFrom, maxHeaderValueLen),
	})
	return &db.OOBInteraction{
		TaskID:        taskID,
		Token:         token,
		FullID:        truncate(strings.ToLower(fullID), maxFullIDLen),
		Protocol:      in.Protocol,
		RemoteAddress: truncate(in.RemoteAddress, 256),
		Method:        method,
		Path:          truncate(path, 1024),
		Query:         truncate(query, maxQueryLen),
		Headers:       headers,
		Body:          body,
		Raw:           string(raw),
		OccurredAt:    in.Timestamp,
		DedupeKey:     dedupeKey(taskID, token, in),
	}
}

func dedupeKey(taskID int64, token string, in *ishserver.Interaction) string {
	h := sha256.New()
	fmt.Fprintf(h, "%d\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s",
		taskID, token, in.Protocol, in.RemoteAddress,
		in.Timestamp.UTC().Format(time.RFC3339Nano), in.QType, in.SMTPFrom,
		in.FullId, in.RawRequest, in.RawResponse)
	return hex.EncodeToString(h.Sum(nil))
}

func parseHTTP(raw string) (method, path, query string, headers map[string]string, body string) {
	headers = map[string]string{}
	if raw == "" {
		return
	}
	head, rest := splitOnce(raw, "\r\n\r\n")
	if head == raw {
		head, rest = splitOnce(raw, "\n\n")
	}
	lines := strings.Split(head, "\n")
	first := strings.TrimSpace(strings.TrimSuffix(lines[0], "\r"))
	parts := strings.Fields(first)
	if len(parts) >= 2 {
		method = parts[0]
		target := parts[1]
		if u, err := url.Parse(target); err == nil {
			path = u.Path
			query = u.RawQuery
		} else if i := strings.IndexByte(target, '?'); i >= 0 {
			path, query = target[:i], target[i+1:]
		} else {
			path = target
		}
	}
	for i, line := range lines[1:] {
		if i >= maxHeaderCount {
			break
		}
		line = strings.TrimSuffix(line, "\r")
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		headers[k] = truncate(strings.TrimSpace(v), maxHeaderValueLen)
	}
	body = truncate(rest, maxBodyLen)
	return
}

func splitOnce(s, sep string) (string, string) {
	if i := strings.Index(s, sep); i >= 0 {
		return s[:i], s[i+len(sep):]
	}
	return s, ""
}

func truncate(s string, n int) string {
	s = strings.ReplaceAll(s, "\x00", "")
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return strings.ToValidUTF8(s, "\uFFFD")
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strings.ToValidUTF8(s[:cut], "\uFFFD") + "\n[truncated]"
}
