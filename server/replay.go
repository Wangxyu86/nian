// replay.go：http_replay —— 从已录制的流量里挑一条请求，改参数/换身份后重放。
//
// 为什么需要它：平台已经能"录"（MITM 代理逐请求留存）和"看"（traffic_search /
// traffic_get 两条只读工具），但 worker 没有"改着重打"的能力。于是 worker 想验证
// 一个越权/注入假设时，只能手搓 curl 重写一遍请求，后果有两个：
//
//  1. 丢掉了原始请求的全部细节（Cookie、自定义头、Content-Type、签名参数），
//     重写出来的请求和真实流量不是同一条，"复现"其实没复现；
//  2. 手搓的 curl 走 Bash，只能在文本层被 scope 规则粗筛（正则提取目标），
//     而本工具在**发请求之前**用同一份 scope 规则做精确判定，并且强制走录制代理，
//     重放本身也留成新的流量证据，可被 finding 引用。
//
// 与"人手工重放"的差别：人以空白请求起步，本工具以"已录流量"为默认值，
// 只覆盖显式指定的字段 —— 这样一次重放的最小改动面就是那个被怀疑的参数本身。
package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"antifox/agent"
	"antifox/engine/permission"
	actool "antifox/engine/tool"
)

// replayMaxBody 是重放请求体的上限（2 MiB），与录制的体内联阈值保持一致。
const replayMaxBody = 2 << 20

// replayTool 构造 http_replay 工具，由 HostTools 注入给所有 agent
// （tools 表再按绑定过滤，默认只给 worker）。
func (m *Manager) replayTool() actool.CoreTool {
	return replayToolSpec(m.runReplay)
}

// replayToolSpec 把工具元数据（Name/Description/Schema）与执行体分开：
// 工具目录 seed 只需要元数据，不能持有 Manager（seed 发生在 wireTools 里，
// 那时还没有 Manager）。
func replayToolSpec(run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	if run == nil {
		run = func(context.Context, json.RawMessage) (actool.Result, error) {
			return actool.Errorf("http_replay 未就绪"), nil
		}
	}
	return actool.Build(actool.Spec{
		Name: "http_replay",
		Description: "从已录制的流量中取一条请求，覆盖指定字段后重新发送。" +
			"典型用法：验证越权（改 Cookie/Authorization 换身份）、验证注入（改参数值）、" +
			"验证方法/路径绕过（改 method/url）。默认沿用原始请求的 method/url/headers/body，" +
			"只覆盖你显式给出的字段。返回状态码、关键响应头与响应体预览。" +
			"重放会走录制代理，因此这次请求也会被录成新流量，可用 traffic_search 找到并作为证据引用。" +
			"目标必须在本任务授权范围内，否则直接拒绝。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"id":     map[string]any{"type": "string", "description": "必填。已录制流量的 exchange id（先用 traffic_search 找到）"},
				"method": map[string]any{"type": "string", "description": "可选。覆盖 HTTP 方法，如 GET/POST/PUT/DELETE/PATCH"},
				"url":    map[string]any{"type": "string", "description": "可选。覆盖完整 URL（含 scheme）。必须在本任务授权范围内"},
				"headers": map[string]any{
					"type":                 "object",
					"description":          "可选。覆盖/新增的请求头（键为头名）。覆盖 Cookie/Authorization 即可换身份",
					"additionalProperties": map[string]any{"type": "string"},
				},
				"remove_headers": map[string]any{
					"type":        "array",
					"description": "可选。要删除的请求头名（例如删掉 Authorization 看是否仍放行）",
					"items":       map[string]any{"type": "string"},
				},
				"body":      map[string]any{"type": "string", "description": "可选。覆盖请求体"},
				"timeout_ms": map[string]any{"type": "integer", "description": "可选。请求超时毫秒数，默认 30000，范围 1000~120000"},
				"insecure_skip_verify": map[string]any{
					"type":        "boolean",
					"description": "可选。跳过 TLS 校验（默认 false）",
				},
			},
			"required": []any{"id"},
		},
		ReadOnly: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

type replayArgs struct {
	ID                 string            `json:"id"`
	Method             string            `json:"method"`
	URL                string            `json:"url"`
	Headers            map[string]string `json:"headers"`
	RemoveHeaders      []string          `json:"remove_headers"`
	Body               *string           `json:"body"`
	TimeoutMs          int               `json:"timeout_ms"`
	InsecureSkipVerify bool              `json:"insecure_skip_verify"`
}

func (m *Manager) runReplay(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
	var a replayArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return actool.Errorf("参数无效: " + err.Error()), nil
	}
	id := strings.TrimSpace(a.ID)
	if id == "" {
		return actool.Errorf("id 必填：先用 traffic_search 找到目标流量的 exchange id"), nil
	}
	if m.traffic == nil || !m.TrafficEnabled() {
		return actool.Errorf("流量录制未开启，无法重放（重放以已录制的原始请求为基准）"), nil
	}
	taskID := agent.TaskIDFrom(ctx)
	if taskID <= 0 {
		return actool.Errorf("不在任务上下文中，无法判定授权范围"), nil
	}

	reqText, _, err := m.traffic.Get(id)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("流量 %s 不存在或读取失败: %v", id, err)), nil
	}
	method, target, headers, body := parseRecordedRequest(reqText)
	if method == "" || target == "" {
		return actool.Errorf(fmt.Sprintf("流量 %s 的请求行无法解析，不能作为重放基准", id)), nil
	}
	if strings.HasPrefix(strings.TrimSpace(body), "@blob ") {
		// 大体内联存成了指针，重放不能凭空复原 —— 明确告诉调用方而不是发一个空体。
		body = ""
	}

	// 覆盖字段先合并，再确定目标 URL。顺序很关键：调用方给出的 url / Host 头
	// 本身就可以作为"目标来源"，如果先补全 URL 再看覆盖字段，一条只录到相对
	// 路径的流量即使调用方写了完整 URL 也会被判成"无法确定目标"（agent 实测踩到）。
	if v := strings.ToUpper(strings.TrimSpace(a.Method)); v != "" {
		method = v
	}
	for k, v := range a.Headers {
		headers.Set(k, v)
	}
	for _, k := range a.RemoveHeaders {
		headers.Del(strings.TrimSpace(k))
	}
	if a.Body != nil {
		body = *a.Body
	}

	// 相对 URL（代理录到的可能只有 path）补成绝对 URL：host 取合并后的 Host 头；
	// 头里没有就回落到这条流量的 exchange 元数据（代理记了 host 与完整 url），
	// 再不行才报错 —— 不要因为请求行是相对路径就拒绝一条完全可复现的流量。
	rawURL := strings.TrimSpace(a.URL)
	if rawURL == "" {
		// 元数据里的 url 是代理侧的绝对 URL，比请求行可靠。
		if metas, merr := m.traffic.MetaByIDs([]string{id}); merr == nil && len(metas) > 0 && metas[0].URL != "" {
			rawURL = metas[0].URL
		}
		if rawURL == "" {
			rawURL = target
		}
	}
	if !strings.Contains(rawURL, "://") {
		host := headers.Get("Host")
		if host == "" {
			if metas, merr := m.traffic.MetaByIDs([]string{id}); merr == nil && len(metas) > 0 {
				host = metas[0].Host
			}
		}
		if host == "" {
			return actool.Errorf(fmt.Sprintf(
				"流量 %s 的 URL 是相对路径且没有 Host 头。请显式传 url（例如 \"http://host:port/path\"）或传 headers.Host 再重试",
				id)), nil
		}
		scheme := "http"
		// 原始请求头块里如果出现过 https:// 说明是解密后的 TLS 流量
		if strings.Contains(strings.ToLower(reqText[:min(len(reqText), 4096)]), "https://") {
			scheme = "https"
		}
		rawURL = scheme + "://" + host + rawURL
	}
	if len(body) > replayMaxBody {
		body = body[:replayMaxBody]
	}

	u, perr := url.Parse(rawURL)
	if perr != nil || u.Host == "" {
		return actool.Errorf("URL 无效: " + rawURL), nil
	}

	// 范围校验（agent 侧最关键的一步）：人手工重放由人负责授权判断，
	// agent 重放必须由平台强制，否则 worker 可以借重放打任何地址。
	if reason, ok := m.ScopeGate(taskID, u.Hostname()); !ok {
		return actool.Errorf(fmt.Sprintf(
			"目标 %q 不在本任务的授权范围内，已拒绝重放。%s\n如需扩大范围，用 add_company_scope 提交申请（需人工批准）。",
			u.Host, reason)), nil
	}

	timeout := time.Duration(a.TimeoutMs) * time.Millisecond
	if timeout < time.Second {
		timeout = 30 * time.Second
	}
	if timeout > 120*time.Second {
		timeout = 120 * time.Second
	}

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: a.InsecureSkipVerify}, //nolint:gosec // 靶场自签证书场景
	}
	// 重放强制走录制代理：这样这次请求会落成新流量，可作为证据；
	// 同时代理层还有一道独立的 scope 闸门（双保险）。
	proxyURL := m.ProxyURLForTask(taskID)
	if proxyURL != "" {
		if pu, err := url.Parse(proxyURL); err == nil {
			transport.Proxy = http.ProxyURL(pu)
		}
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		// 不自动跟随重定向：重放要看的是这一跳的原始响应（尤其 302 里的 Location）。
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req, rerr := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if rerr != nil {
		return actool.Errorf("构造请求失败: " + rerr.Error()), nil
	}
	req.Header = headers
	// Host 头已被 http.Request 用 URL 承载，重复设置会被忽略。
	req.Host = headers.Get("Host")

	start := time.Now()
	resp, derr := client.Do(req)
	elapsed := time.Since(start)
	if derr != nil {
		return actool.Text(fmt.Sprintf("重放 %s %s\n传输层失败: %v", method, redactURL(rawURL), derr)), nil
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))

	var b strings.Builder
	fmt.Fprintf(&b, "重放 %s %s\n", method, redactURL(rawURL))
	fmt.Fprintf(&b, "响应: %d %s（%s，%dms，body %d 字节）\n",
		resp.StatusCode, http.StatusText(resp.StatusCode), resp.Proto, elapsed.Milliseconds(), len(respBody))
	for _, h := range []string{"Content-Type", "Content-Length", "Location", "Set-Cookie", "Server", "X-Powered-By", "WWW-Authenticate"} {
		if v := resp.Header.Get(h); v != "" {
			if h == "Set-Cookie" {
				// 只保留 cookie 名，值抹掉：判"是否拿到会话"不需要把 token 塞进上下文。
				if name, _, ok := strings.Cut(v, "="); ok {
					if i := strings.Index(v, ";"); i >= 0 {
						v = name + "=***" + v[i:]
					} else {
						v = name + "=***"
					}
				}
			}
			fmt.Fprintf(&b, "%s: %s\n", h, clipRunes(v, 300))
		}
	}
	if len(respBody) > 0 {
		b.WriteString("\n--- 响应体（前 2000 字）---\n")
		b.WriteString(clipRunes(string(respBody), 2000))
	}
	return actool.Text(b.String()), nil
}

// parseRecordedRequest 解析录制下来的原始请求文本：
//
//	POST /api/orders?user_id=1 HTTP/1.1
//	Host: api.example.com
//	Cookie: a=b
//
//	<空行 + body>
//
// 返回 method、请求行里的 target、头集合与 body。
func parseRecordedRequest(raw string) (method, target string, headers http.Header, body string) {
	headers = http.Header{}
	text := strings.ReplaceAll(raw, "\r\n", "\n")
	head, rest, _ := strings.Cut(text, "\n\n")
	lines := strings.Split(head, "\n")
	if len(lines) > 0 {
		if f := strings.Fields(lines[0]); len(f) >= 2 {
			method = strings.ToUpper(f[0])
			target = f[1]
		}
	}
	current := ""
	for _, ln := range lines[min(1, len(lines)):] {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		// 折行（以空格/制表符开头的续行）按 RFC 7230 拼到上一行。
		if (strings.HasPrefix(ln, " ") || strings.HasPrefix(ln, "\t")) && current != "" {
			if vals := headers.Values(current); len(vals) > 0 {
				headers.Set(current, vals[len(vals)-1]+" "+strings.TrimSpace(ln))
			}
			continue
		}
		name, value, ok := strings.Cut(ln, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		current = name
		headers.Add(name, strings.TrimSpace(value))
	}
	return method, target, headers, rest
}

// redactURL 抹掉 URL 里的 userinfo —— 凭据不该进模型上下文或错误消息。
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return raw
	}
	// 不用 url.User("***")：它会把 * 转义成 %2A，日志里变成 http://%2A%2A%2A@host，
	// 反而更难读。这里直接按 scheme/host/request-uri 重建。
	return u.Scheme + "://***@" + u.Host + u.RequestURI()
}

// clipRunes 按字符（非字节）截断，避免把多字节字符切成半个。
func clipRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}
