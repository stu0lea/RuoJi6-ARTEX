package server

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	interactshDefaultImage = "projectdiscovery/interactsh-server:v1.4.1"
	interactshDefaultDir   = "artex-interactsh"
	interactshComposeName  = "docker-compose.interactsh.yml"
	interactshEnvName      = ".env.interactsh"
	interactshMaxBody      = 1 << 20
	interactshDefaultHTTPS = 65443
	interactshDefaultHTTP  = 8090
)

// interactshComposeYAML must stay byte-for-byte identical (after CRLF
// normalization) to docker-compose.interactsh.yml so the web deployer and the
// manual deployment path cannot drift apart.
const interactshComposeYAML = `# Interactsh 服务端（独立部署，与主 docker-compose.yml 互不影响）。
#
# 用法：
#   cp .env.interactsh.example .env.interactsh
#   # 编辑 .env.interactsh：域名、公网 IP、Token
#   docker compose -f docker-compose.interactsh.yml --env-file .env.interactsh up -d
#   docker compose -f docker-compose.interactsh.yml --env-file .env.interactsh logs -f
#   docker compose -f docker-compose.interactsh.yml --env-file .env.interactsh down
#
# 部署前提：域名的 NS 记录已委派到本服务器，且公网放行 TCP/UDP 53、
# INTERACTSH_HTTP_PORT（默认 8090，映射到容器 80）和 INTERACTSH_HTTPS_PORT
# （默认 65443；域名未备案时 443 会被拦截，改用非标端口）。
services:
  interactsh:
    image: ${INTERACTSH_IMAGE:-projectdiscovery/interactsh-server:v1.4.1}
    container_name: artex-interactsh
    command:
      - "-domain"
      - "${INTERACTSH_DOMAIN:?请先在 .env.interactsh 设置 INTERACTSH_DOMAIN}"
      - "-ip"
      - "${INTERACTSH_PUBLIC_IP:?请先在 .env.interactsh 设置 INTERACTSH_PUBLIC_IP}"
      - "-token"
      - "${INTERACTSH_TOKEN:?请先在 .env.interactsh 设置 INTERACTSH_TOKEN}"
      - "-listen-ip"
      - "0.0.0.0"
      - "-skip-acme=${INTERACTSH_SKIP_ACME:-false}"
      - "-https-port=${INTERACTSH_HTTPS_PORT:-65443}"
      - "-disk"
      - "-disk-path"
      - "/data"
      - "-disable-update-check"
    ports:
      - "${INTERACTSH_BIND_IP:-0.0.0.0}:53:53/udp"
      - "${INTERACTSH_BIND_IP:-0.0.0.0}:53:53/tcp"
      - "${INTERACTSH_BIND_IP:-0.0.0.0}:${INTERACTSH_HTTP_PORT:-8090}:80"
      - "${INTERACTSH_BIND_IP:-0.0.0.0}:${INTERACTSH_HTTPS_PORT:-65443}:${INTERACTSH_HTTPS_PORT:-65443}"
      # 需要邮件类 OAST 时再取消注释（并确认云安全组已放行）：
      # - "${INTERACTSH_BIND_IP:-0.0.0.0}:25:25"
      # - "${INTERACTSH_BIND_IP:-0.0.0.0}:587:587"
      # - "${INTERACTSH_BIND_IP:-0.0.0.0}:465:465"
    volumes:
      - "${INTERACTSH_DATA_DIR:-./data/interactsh}:/data"
      # 复用 ACME 证书，避免容器重建后重复申请。
      - "${INTERACTSH_DATA_DIR:-./data/interactsh}/certmagic:/root/.local/share/certmagic"
    restart: unless-stopped
    logging:
      driver: json-file
      options:
        max-size: "20m"
        max-file: "3"
`

var (
	interactshUserRE   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	interactshHostRE   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)
	interactshDomainRE = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	interactshTokenRE  = regexp.MustCompile(`^[A-Za-z0-9._~-]{8,128}$`)
	interactshDirRE    = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,128}$`)
	interactshImageRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,200}$`)

	// A deployment runs many remote commands and can take minutes; serialize it so
	// one admin session cannot stack concurrent SSH sessions by accident.
	interactshDeployMu sync.Mutex
)

// interactshDeployRequest is the JSON payload for both SSH test and deploy.
// SSH secrets are accepted only for the lifetime of the request and are never
// written to the settings table.
type interactshDeployRequest struct {
	SSHHost            string `json:"ssh_host"`
	SSHPort            int    `json:"ssh_port"`
	SSHUser            string `json:"ssh_user"`
	SSHPassword        string `json:"ssh_password"`
	SSHPrivateKey      string `json:"ssh_private_key"`
	SSHPassphrase      string `json:"ssh_passphrase"`
	SSHAuthMode        string `json:"ssh_auth_mode"`
	HostKeyFingerprint string `json:"host_key_fingerprint"`

	Domain    string `json:"domain"`
	PublicIP  string `json:"public_ip"`
	Token     string `json:"token"`
	RemoteDir string `json:"remote_dir"`
	Image     string `json:"image"`
	BindIP    string `json:"bind_ip"`
	SkipACME  bool   `json:"skip_acme"`
	// HTTPSPort changes the HTTPS listener; domains without an ICP filing are
	// blocked on 443 by mainland providers, so a non-standard port is used.
	HTTPSPort int `json:"https_port"`
	// HTTPPort is the public port mapped to the container's plain HTTP listener.
	HTTPPort int `json:"http_port"`
}

// interactshDeployParams is the non-secret subset of the deploy form that is
// persisted in the settings table. SSH credentials are deliberately excluded:
// they live only for the request that uses them.
type interactshDeployParams struct {
	SSHHost     string `json:"ssh_host"`
	SSHPort     int    `json:"ssh_port"`
	SSHUser     string `json:"ssh_user"`
	SSHAuthMode string `json:"ssh_auth_mode"`
	Domain      string `json:"domain"`
	PublicIP    string `json:"public_ip"`
	RemoteDir   string `json:"remote_dir"`
	Image       string `json:"image"`
	BindIP      string `json:"bind_ip"`
	SkipACME    bool   `json:"skip_acme"`
	HTTPSPort   int    `json:"https_port"`
	HTTPPort    int    `json:"http_port"`
}

func defaultInteractshDeployParams() interactshDeployParams {
	return interactshDeployParams{
		SSHPort:     22,
		SSHAuthMode: "password",
		RemoteDir:   interactshDefaultDir,
		BindIP:      "0.0.0.0",
		HTTPSPort:   interactshDefaultHTTPS,
		HTTPPort:    interactshDefaultHTTP,
	}
}

func (p *interactshDeployParams) normalize() {
	p.SSHHost = strings.TrimSpace(p.SSHHost)
	p.SSHUser = strings.TrimSpace(p.SSHUser)
	p.Domain = strings.TrimSpace(p.Domain)
	p.PublicIP = strings.TrimSpace(p.PublicIP)
	p.RemoteDir = strings.TrimSpace(p.RemoteDir)
	p.Image = strings.TrimSpace(p.Image)
	p.BindIP = strings.TrimSpace(p.BindIP)
	if p.SSHPort < 1 || p.SSHPort > 65535 {
		p.SSHPort = 22
	}
	if p.SSHAuthMode != "password" && p.SSHAuthMode != "key" {
		p.SSHAuthMode = "password"
	}
	if p.RemoteDir == "" {
		p.RemoteDir = interactshDefaultDir
	}
	if p.BindIP == "" {
		p.BindIP = "0.0.0.0"
	}
	if p.HTTPSPort < 1 || p.HTTPSPort > 65535 {
		p.HTTPSPort = interactshDefaultHTTPS
	}
	if p.HTTPPort < 1 || p.HTTPPort > 65535 {
		p.HTTPPort = interactshDefaultHTTP
	}
}

func (p *interactshDeployParams) validate() error {
	if len(p.SSHHost) > 253 {
		return errors.New("SSH 地址过长")
	}
	if len(p.SSHUser) > 64 {
		return errors.New("SSH 用户名过长")
	}
	if len(p.Domain) > 253 {
		return errors.New("域名过长")
	}
	if len(p.PublicIP) > 64 {
		return errors.New("公网 IP 过长")
	}
	if len(p.RemoteDir) > 128 {
		return errors.New("远程目录过长")
	}
	if len(p.Image) > 200 {
		return errors.New("镜像名称过长")
	}
	if len(p.BindIP) > 64 {
		return errors.New("绑定 IP 过长")
	}
	return nil
}

func (p interactshDeployParams) fromRequest(req *interactshDeployRequest) interactshDeployParams {
	p.SSHHost = req.SSHHost
	p.SSHPort = req.SSHPort
	p.SSHUser = req.SSHUser
	p.SSHAuthMode = req.SSHAuthMode
	p.Domain = req.Domain
	p.PublicIP = req.PublicIP
	p.RemoteDir = req.RemoteDir
	p.Image = req.Image
	p.BindIP = req.BindIP
	p.SkipACME = req.SkipACME
	p.HTTPSPort = req.HTTPSPort
	p.HTTPPort = req.HTTPPort
	p.normalize()
	return p
}

func (r *interactshDeployRequest) normalize(requireDeploy bool) error {
	host, err := normalizeInteractshSSHHost(r.SSHHost)
	if err != nil {
		return err
	}
	r.SSHHost = host
	if r.SSHPort == 0 {
		r.SSHPort = 22
	}
	if r.SSHPort < 1 || r.SSHPort > 65535 {
		return errors.New("SSH 端口必须在 1-65535 之间")
	}
	r.SSHUser = strings.TrimSpace(r.SSHUser)
	if !interactshUserRE.MatchString(r.SSHUser) {
		return errors.New("SSH 用户名只能包含字母、数字、点、下划线和短横线")
	}
	if r.SSHPassword == "" && strings.TrimSpace(r.SSHPrivateKey) == "" {
		return errors.New("请填写 SSH 密码或私钥")
	}
	if !requireDeploy {
		return nil
	}

	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Domain), "."))
	if len(domain) > 253 || !interactshDomainRE.MatchString(domain) {
		return errors.New("域名格式不正确，请填写已委派的完整域名，例如 oast.example.com")
	}
	r.Domain = domain

	ip := net.ParseIP(strings.TrimSpace(r.PublicIP))
	if ip == nil {
		return errors.New("公网 IP 格式不正确")
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast() {
		return errors.New("请填写服务器的公网 IP")
	}
	r.PublicIP = ip.String()

	token := strings.TrimSpace(r.Token)
	if token == "" {
		token, err = randomInteractshToken()
		if err != nil {
			return fmt.Errorf("生成 Token 失败：%w", err)
		}
	} else if !interactshTokenRE.MatchString(token) {
		return errors.New("Token 只能包含字母、数字和 . _ ~ -，长度 8-128 位")
	}
	r.Token = token

	dir := strings.TrimSpace(r.RemoteDir)
	if dir == "" {
		dir = interactshDefaultDir
	}
	if !interactshDirRE.MatchString(dir) || strings.HasPrefix(dir, "-") || strings.Contains(dir, "..") {
		return errors.New("远装目录只能包含字母、数字、点、下划线、斜杠和短横线，且不能包含 ..")
	}
	dir = path.Clean(dir)
	if dir == "." || dir == "/" || dir == ".." || strings.HasPrefix(dir, "../") {
		return errors.New("远装目录不合法")
	}
	r.RemoteDir = dir

	image := strings.TrimSpace(r.Image)
	if image == "" {
		image = interactshDefaultImage
	}
	if !interactshImageRE.MatchString(image) || strings.Contains(image, "..") {
		return errors.New("镜像名称格式不正确")
	}
	r.Image = image

	bindIP := strings.TrimSpace(r.BindIP)
	if bindIP == "" {
		bindIP = "0.0.0.0"
	}
	parsedBind := net.ParseIP(bindIP)
	if parsedBind == nil {
		return errors.New("绑定 IP 格式不正确")
	}
	r.BindIP = parsedBind.String()

	if r.HTTPSPort == 0 {
		r.HTTPSPort = interactshDefaultHTTPS
	}
	if r.HTTPSPort < 1 || r.HTTPSPort > 65535 {
		return errors.New("HTTPS 端口必须在 1-65535 之间")
	}
	if r.HTTPPort == 0 {
		r.HTTPPort = interactshDefaultHTTP
	}
	if r.HTTPPort < 1 || r.HTTPPort > 65535 {
		return errors.New("HTTP 端口必须在 1-65535 之间")
	}
	return nil
}

func normalizeInteractshSSHHost(raw string) (string, error) {
	host := strings.TrimSpace(raw)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if host == "" || len(host) > 253 {
		return "", errors.New("SSH 地址不能为空")
	}
	if strings.HasPrefix(host, "-") || strings.ContainsAny(host, " \t\r\n/\\") || strings.Contains(host, "..") {
		return "", errors.New("SSH 地址格式不正确")
	}
	if net.ParseIP(host) == nil && !interactshHostRE.MatchString(host) {
		return "", errors.New("SSH 地址格式不正确")
	}
	return host, nil
}

func randomInteractshToken() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func (r *interactshDeployRequest) sshAuthMethods() ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	if strings.TrimSpace(r.SSHPrivateKey) != "" {
		var (
			signer ssh.Signer
			err    error
		)
		if r.SSHPassphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(r.SSHPrivateKey), []byte(r.SSHPassphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(r.SSHPrivateKey))
		}
		if err != nil {
			return nil, fmt.Errorf("私钥解析失败：%w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if r.SSHPassword != "" {
		password := r.SSHPassword
		methods = append(methods, ssh.Password(password))
		// Some hardened servers expose password auth as keyboard-interactive.
		methods = append(methods, ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i := range answers {
				answers[i] = password
			}
			return answers, nil
		}))
	}
	if len(methods) == 0 {
		return nil, errors.New("请填写 SSH 密码或私钥")
	}
	return methods, nil
}

func interactshSSHFingerprint(key ssh.PublicKey) string {
	sum := sha256.Sum256(key.Marshal())
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func dialInteractshSSH(req *interactshDeployRequest, expectedFingerprint string) (*ssh.Client, string, error) {
	auth, err := req.sshAuthMethods()
	if err != nil {
		return nil, "", err
	}
	var actualFingerprint string
	cfg := &ssh.ClientConfig{
		User:    req.SSHUser,
		Auth:    auth,
		Timeout: 15 * time.Second,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			actualFingerprint = interactshSSHFingerprint(key)
			if expectedFingerprint != "" &&
				subtle.ConstantTimeCompare([]byte(actualFingerprint), []byte(expectedFingerprint)) != 1 {
				return fmt.Errorf("主机指纹不匹配：已确认 %s，实际 %s", expectedFingerprint, actualFingerprint)
			}
			return nil
		},
	}
	client, err := ssh.Dial("tcp", net.JoinHostPort(req.SSHHost, strconv.Itoa(req.SSHPort)), cfg)
	if err != nil {
		return nil, actualFingerprint, fmt.Errorf("SSH 连接失败：%w", err)
	}
	return client, actualFingerprint, nil
}

type interactshSSHResult struct {
	output string
	err    error
}

func runInteractshSSHCommand(client *ssh.Client, command string, timeout time.Duration) (string, error) {
	session, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer session.Close()
	done := make(chan interactshSSHResult, 1)
	go func() {
		out, err := session.CombinedOutput(command)
		done <- interactshSSHResult{output: string(out), err: err}
	}()
	select {
	case res := <-done:
		return res.output, res.err
	case <-time.After(timeout):
		_ = session.Close()
		return "", fmt.Errorf("命令执行超时（%s）", timeout)
	}
}

func runInteractshRemoteShell(client *ssh.Client, script string, timeout time.Duration) (string, error) {
	return runInteractshSSHCommand(client, "sh -lc "+shellQuote(script), timeout)
}

func checkInteractshRemoteDocker(client *ssh.Client) (version, compose string, err error) {
	out, err := runInteractshRemoteShell(client, "command -v docker", 15*time.Second)
	if err != nil {
		return "", "", fmt.Errorf("远程服务器未检测到 Docker：%s", interactshSSHOutput(out, err))
	}
	out, err = runInteractshRemoteShell(client, "docker info --format '{{.ServerVersion}}'", 20*time.Second)
	if err != nil {
		return "", "", fmt.Errorf("远程 Docker 不可用：%s", interactshSSHOutput(out, err))
	}
	version = strings.TrimSpace(out)

	if _, err := runInteractshRemoteShell(client, "docker compose version", 20*time.Second); err == nil {
		compose = "docker compose"
	} else if _, err := runInteractshRemoteShell(client, "docker-compose version", 20*time.Second); err == nil {
		compose = "docker-compose"
	} else {
		return version, "", errors.New("远程服务器未安装 Docker Compose")
	}
	return version, compose, nil
}

func writeInteractshRemoteFile(client *ssh.Client, dir, name string, data []byte, mode string) error {
	encoded := base64.StdEncoding.EncodeToString(data)
	script := "cd " + shellQuote(dir) +
		" && umask 077 && printf '%s' " + shellQuote(encoded) +
		" | base64 -d > " + shellQuote(name) +
		" && chmod " + mode + " " + shellQuote(name)
	out, err := runInteractshRemoteShell(client, script, 30*time.Second)
	if err != nil {
		return fmt.Errorf("写入 %s 失败：%s", name, interactshSSHOutput(out, err))
	}
	return nil
}

func interactshEnvFile(req *interactshDeployRequest) []byte {
	skip := "false"
	if req.SkipACME {
		skip = "true"
	}
	httpsPort := req.HTTPSPort
	if httpsPort < 1 || httpsPort > 65535 {
		httpsPort = interactshDefaultHTTPS
	}
	httpPort := req.HTTPPort
	if httpPort < 1 || httpPort > 65535 {
		httpPort = interactshDefaultHTTP
	}
	return []byte(strings.Join([]string{
		"COMPOSE_PROJECT_NAME=artex-interactsh",
		"INTERACTSH_DOMAIN=" + req.Domain,
		"INTERACTSH_PUBLIC_IP=" + req.PublicIP,
		"INTERACTSH_TOKEN=" + req.Token,
		"INTERACTSH_IMAGE=" + req.Image,
		"INTERACTSH_BIND_IP=" + req.BindIP,
		"INTERACTSH_SKIP_ACME=" + skip,
		"INTERACTSH_HTTPS_PORT=" + strconv.Itoa(httpsPort),
		"INTERACTSH_HTTP_PORT=" + strconv.Itoa(httpPort),
		"INTERACTSH_DATA_DIR=./data/interactsh",
		"",
	}, "\n"))
}

func interactshFirstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

func interactshSSHOutput(out string, err error) string {
	out = truncateInteractshOutput(out)
	if out != "" {
		return out
	}
	if err != nil {
		return err.Error()
	}
	return "未知错误"
}

func truncateInteractshOutput(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\x00", ""))
	const max = 8000
	if len(s) > max {
		s = strings.ToValidUTF8(s[:max], "") + "\n[truncated]"
	}
	return s
}

type interactshDeployLog struct {
	lines []string
}

func (l *interactshDeployLog) add(format string, args ...any) {
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *interactshDeployLog) addOutput(label, out string) {
	out = truncateInteractshOutput(out)
	if out != "" {
		l.add("%s：\n%s", label, out)
	}
}

func interactshDeployFail(w http.ResponseWriter, log *interactshDeployLog, err error) {
	log.add("失败：%v", err)
	writeJSON(w, 200, map[string]any{
		"ok":    false,
		"error": err.Error(),
		"logs":  log.lines,
	})
}

func (s *Server) loadInteractshDeployParams() interactshDeployParams {
	params := defaultInteractshDeployParams()
	raw, ok, err := s.m.pg.GetSetting(settingInteractshDeployParams)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return params
	}
	if err := json.Unmarshal([]byte(raw), &params); err != nil {
		return defaultInteractshDeployParams()
	}
	params.normalize()
	return params
}

func (s *Server) saveInteractshDeployParams(params interactshDeployParams) error {
	params.normalize()
	if err := params.validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(params)
	if err != nil {
		return err
	}
	return s.m.pg.SetSetting(settingInteractshDeployParams, string(raw))
}

func (s *Server) getInteractshDeployParams(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"params": s.loadInteractshDeployParams()})
}

func (s *Server) putInteractshDeployParams(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	var params interactshDeployParams
	if err := decode(r, &params); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if err := s.saveInteractshDeployParams(params); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	params.normalize()
	writeJSON(w, 200, map[string]any{"params": params})
}

// testInteractshSSH only authenticates and reports the host fingerprint plus
// Docker readiness; it does not upload or start anything.
func (s *Server) testInteractshSSH(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, interactshMaxBody)
	var req interactshDeployRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if err := req.normalize(false); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	client, fingerprint, err := dialInteractshSSH(&req, "")
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	defer client.Close()

	version, compose, dockerErr := checkInteractshRemoteDocker(client)
	resp := map[string]any{
		"ok":                   true,
		"host_key_fingerprint": fingerprint,
		"docker_ready":         dockerErr == nil,
		"docker_version":       version,
		"compose":              compose,
	}
	if dockerErr != nil {
		resp["docker_error"] = dockerErr.Error()
	}
	writeJSON(w, 200, resp)
}

// deployInteractsh performs a deliberately fixed deployment: validate inputs,
// upload the bundled compose file and env file, run compose up, then verify the
// container reached the running state. There is no endpoint for arbitrary
// remote commands.
func (s *Server) deployInteractsh(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, interactshMaxBody)
	var req interactshDeployRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if err := req.normalize(true); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Best effort: keep the form values for the next visit. Credentials are
	// excluded by interactshDeployParams.
	_ = s.saveInteractshDeployParams(interactshDeployParams{}.fromRequest(&req))
	expectedFingerprint := strings.TrimSpace(req.HostKeyFingerprint)
	if expectedFingerprint == "" {
		writeErr(w, 400, "请先测试 SSH 连接并确认主机指纹")
		return
	}
	if !interactshDeployMu.TryLock() {
		writeErr(w, 409, "已有 OAST 部署任务正在执行，请稍后再试")
		return
	}
	defer interactshDeployMu.Unlock()

	log := &interactshDeployLog{}
	log.add("连接 %s@%s:%d ...", req.SSHUser, req.SSHHost, req.SSHPort)
	client, fingerprint, err := dialInteractshSSH(&req, expectedFingerprint)
	if err != nil {
		interactshDeployFail(w, log, err)
		return
	}
	defer client.Close()
	log.add("SSH 连接成功，主机指纹 %s", fingerprint)

	version, composeCmd, err := checkInteractshRemoteDocker(client)
	if err != nil {
		interactshDeployFail(w, log, err)
		return
	}
	log.add("远程 Docker %s，使用 %s", version, composeCmd)

	if out, err := runInteractshRemoteShell(client, "mkdir -p "+shellQuote(req.RemoteDir), 20*time.Second); err != nil {
		interactshDeployFail(w, log, fmt.Errorf("创建目录失败：%s", interactshSSHOutput(out, err)))
		return
	}
	if err := writeInteractshRemoteFile(client, req.RemoteDir, interactshComposeName, []byte(interactshComposeYAML), "644"); err != nil {
		interactshDeployFail(w, log, err)
		return
	}
	if err := writeInteractshRemoteFile(client, req.RemoteDir, interactshEnvName, interactshEnvFile(&req), "600"); err != nil {
		interactshDeployFail(w, log, err)
		return
	}
	log.add("已写入 %s 与 %s（Token 文件权限 600）", interactshComposeName, interactshEnvName)

	composePrefix := "cd " + shellQuote(req.RemoteDir) + " && " + composeCmd +
		" -f " + shellQuote(interactshComposeName) + " --env-file " + shellQuote(interactshEnvName)
	out, err := runInteractshRemoteShell(client, composePrefix+" up -d", 3*time.Minute)
	log.addOutput("docker compose up", out)
	if err != nil {
		interactshDeployFail(w, log, fmt.Errorf("启动容器失败：%s", interactshSSHOutput(out, err)))
		return
	}

	// A bad NS delegation, occupied port, or Docker permission problem usually
	// turns into restarting/exited within a few seconds.
	time.Sleep(4 * time.Second)
	containerOut, err := runInteractshRemoteShell(client, composePrefix+" ps -q interactsh", 20*time.Second)
	containerID := interactshFirstLine(containerOut)
	status := "unknown"
	if err == nil && containerID != "" {
		if st, inspectErr := runInteractshRemoteShell(client, "docker inspect -f '{{.State.Status}}' "+shellQuote(containerID), 20*time.Second); inspectErr == nil {
			status = strings.TrimSpace(st)
		}
	}
	log.add("容器状态：%s", status)

	logsCmd := composePrefix + " logs --tail=80"
	if status != "running" {
		logsOut, _ := runInteractshRemoteShell(client, logsCmd, 30*time.Second)
		log.addOutput("最近日志", logsOut)
		interactshDeployFail(w, log, fmt.Errorf("容器未处于 running 状态（当前 %s）", status))
		return
	}

	logsOut, _ := runInteractshRemoteShell(client, logsCmd, 30*time.Second)
	log.addOutput("最近日志", logsOut)

	serverURL := interactshControlURL(&req)
	log.add("部署完成：%s", serverURL)
	if !req.SkipACME {
		log.add("首次 ACME 签发可能还需要几十秒；若容器随后重启，请检查域名 NS 委派和 53 端口。")
	}
	// Back-fill the client config server-side so the deployed server is usable
	// even if the browser never saves the returned values.
	enabled, _, _ := s.m.Interactsh()
	if err := s.m.SetInteractsh(enabled, serverURL, &req.Token, &req.HTTPPort, nil); err != nil {
		log.add("自动回填 OAST 配置失败：%v", err)
	} else {
		log.add("已回填 OAST 配置：%s，HTTP 回调端口 %d", serverURL, req.HTTPPort)
	}
	writeJSON(w, 200, map[string]any{
		"ok":                   true,
		"server_url":           serverURL,
		"token":                req.Token,
		"http_port":            req.HTTPPort,
		"host_key_fingerprint": fingerprint,
		"compose":              composeCmd,
		"logs":                 log.lines,
	})
}

// interactshControlURL builds the client-facing control endpoint. Only the
// scheme's default port may be omitted: 443 for https, 80 for http.
func interactshControlURL(req *interactshDeployRequest) string {
	scheme, port, defaultPort := "https", req.HTTPSPort, 443
	if req.SkipACME {
		scheme, port, defaultPort = "http", req.HTTPPort, 80
	}
	url := scheme + "://" + req.Domain
	if port != 0 && port != defaultPort {
		url += ":" + strconv.Itoa(port)
	}
	return url
}
