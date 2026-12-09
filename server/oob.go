package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/oob"
	actool "github.com/Autumn-27/norma/tool"
)

// oobTools exposes the task-scoped interactsh client to agents. The task id is
// taken from the run context so a worker cannot read another task's callbacks.
func (s *Server) oobTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolOOBGenerate(),
		s.toolOOBPoll(),
	}
}

func (s *Server) toolOOBGenerate() actool.CoreTool {
	return wrTool("oob_generate",
		"生成一个带外回调地址(interactsh)，用于验证盲 SSRF、XXE、命令注入、SQL 注入、模板注入等无回显漏洞。"+
			"返回的 url 就是可注入的地址；token 用于稍后用 oob_poll 查询该地址收到的回调。note 可写用途便于区分。"+
			"回调只能证明有系统访问该地址，还必须与目标注入请求、唯一 token 和时间顺序对应后才能作为漏洞证据。",
		objSchema(map[string]any{
			"note": strParam("可选：这条回调地址的用途，例如 ssrf-admin、xxe-avatar"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if s.m.oob == nil {
				return actool.Errorf("带外回调未配置"), nil
			}
			var args struct {
				Note string `json:"note"`
			}
			if len(in) > 0 {
				if err := json.Unmarshal(in, &args); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			taskID := agent.RunInfoFrom(ctx).TaskID
			tok, err := s.m.oob.Generate(taskID, args.Note)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"token":  tok.Token,
				"url":    tok.URL,
				"host":   tok.Host,
				"note":   tok.Note,
				"server": tok.Server,
				"next":   "把 url 注入目标；触发后等待数秒再调用 oob_poll(token) 查看回调。",
			})
		})
}

func (s *Server) toolOOBPoll() actool.CoreTool {
	return roTool("oob_poll",
		"查询某条 oob_generate 地址收到的带外回调(HTTP/DNS/SMTP)，返回请求方法、路径、查询参数、请求头和请求体。"+
			"回调按到达顺序返回，同一回调只返回一次；没有回调时返回空列表。"+
			"连续空轮询会给出转向提示：3 次时考虑出口被过滤，5 次后停止轮询并改用带内验证。",
		objSchema(map[string]any{
			"token": strParam("oob_generate 返回的 token"),
			"limit": map[string]any{"type": "integer", "description": "可选：本次最多返回多少条，默认 20，最大 50"},
		}, "token"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if s.m.oob == nil {
				return actool.Errorf("带外回调未配置"), nil
			}
			var args struct {
				Token string `json:"token"`
				Limit int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			taskID := agent.RunInfoFrom(ctx).TaskID
			list, err := s.m.oob.Poll(taskID, args.Token, args.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := map[string]any{
				"token":         args.Token,
				"count":         len(list),
				"interactions":  list,
				"evidence_note": "单条回连只证明有系统访问；需与目标注入请求、唯一 token 和时间顺序对应，不能仅凭回调直接认定漏洞。",
			}
			if len(list) == 0 {
				empty := s.m.oob.EmptyPollCount(taskID, args.Token)
				out["consecutive_empty_polls"] = empty
				if guidance := oobEmptyPollGuidance(empty); guidance != "" {
					out["guidance"] = guidance
				}
			}
			return jsonResult(out)
		})
}

func oobEmptyPollGuidance(empty int) string {
	switch {
	case empty >= oob.EmptyPollStopAt:
		return "已连续空轮询 5 次，停止轮询该 token。目标大概率无法访问回调服务或出口被过滤；改用带内验证、差分计时，或放弃这条盲打线索。"
	case empty >= oob.EmptyPollNudgeAt:
		return "已连续空轮询 3 次，回调出口可能被过滤。如果刚注入 payload，可短暂等待后再查一次；否则停止等待并改用带内验证。"
	default:
		return ""
	}
}

// listOOBInteractions exposes callback records independently from diagnostic
// logs. The system OAST page shows this business history across all tasks.
func (s *Server) listOOBInteractions(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}})
		return
	}
	limit := atoiDefault(r.URL.Query().Get("limit"), 200)
	items, err := s.m.pg.ListOOBInteractions(limit)
	if err != nil {
		writeErr(w, 500, "db: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// testInteractsh registers a throwaway session so the settings page can verify
// the server URL and credentials before enabling the tools. An empty token falls
// back to the stored one, matching the "leave blank to keep" form behavior.
func (s *Server) testInteractsh(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Server   string `json:"interactsh_server"`
		Token    string `json:"interactsh_token"`
		HTTPPort *int   `json:"interactsh_http_port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeErr(w, 400, err.Error())
		return
	}
	_, storedServer, storedToken := s.m.Interactsh()
	serverURL := strings.TrimSpace(req.Server)
	if serverURL == "" {
		serverURL = storedServer
	}
	token := strings.TrimSpace(req.Token)
	if token == "" {
		token = storedToken
	}
	httpPort := s.m.OOBHTTPPort()
	if req.HTTPPort != nil {
		httpPort = *req.HTTPPort
	}
	if serverURL == "" {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "请填写 interactsh 服务器地址"})
		return
	}
	done := make(chan oob.ConnectionTestResult, 1)
	go func() { done <- oob.TestAllConnections(serverURL, token, httpPort) }()
	select {
	case result := <-done:
		writeJSON(w, 200, result)
	case <-time.After(25 * time.Second):
		writeJSON(w, 200, map[string]any{"ok": false, "error": "连接测试超时（25 秒），请检查服务器地址、端口与网络"})
	}
}
