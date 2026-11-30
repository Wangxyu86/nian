// Package guard implements the safety boundary layer (docs §11): side-effect
// gating of destructive/exfil shell commands, an audit log, and Observer/G5
// failure attribution. Every tool call passes through the PreToolUse hook before
// executing.
//
// RoE 授权范围（Rules of Engagement）在本包被重新加回内核：上游把
// authorization-scope 强制移除后，目标选择完全靠提示词自律，实测会漂移到靶标
// 之外的资产。这里在**每一次工具调用前**做目标提取与范围判定，命中范围外即拒绝
// 执行并落审计——判定逻辑在 antifox/scope 包，本包只负责接入与留痕。
package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"antifox/engine/hook"
	"antifox/intercept"
	"antifox/scope"
)

// AuditEntry records one gated tool call.
type AuditEntry struct {
	TS      int64  `json:"ts"`
	Tool    string `json:"tool"`
	Action  string `json:"action"` // allow|block
	Reason  string `json:"reason,omitempty"`
	Command string `json:"command,omitempty"`
}

// ScopeAuditFunc 把一次范围判定写到持久层（可为 nil，表示只记内存审计）。
type ScopeAuditFunc func(taskID int64, toolName string, targets []string, decision, rule, reason string)

// Guard enforces the side-effect policy via agent-core hooks.
type Guard struct {
	mu          sync.Mutex
	audit       []AuditEntry
	attrib      map[string]int // failure attribution counts (Observer / G5)
	reg         *hook.Registry
	interceptor *intercept.Interceptor // optional; nil disables user-configured rules

	taskID  int64
	scopeFn func() *scope.Checker // nil → 不做范围判定（兼容旧调用方）
	auditFn ScopeAuditFunc
}

// New creates a Guard without user-configured intercept rules (used for pentest
// tasks where the Interceptor is not yet available).
func New() *Guard { return newGuard(nil, 0, nil, nil) }

// NewWithInterceptor creates a Guard with user-configured intercept rules.
func NewWithInterceptor(ic *intercept.Interceptor) *Guard { return newGuard(ic, 0, nil, nil) }

// NewScoped creates a Guard that additionally enforces the RoE authorization
// scope. scopeFn 每次调用都会重新取 Checker，便于任务中途热更新范围；
// auditFn 为 nil 时只写内存审计。
func NewScoped(ic *intercept.Interceptor, taskID int64, scopeFn func() *scope.Checker, auditFn ScopeAuditFunc) *Guard {
	return newGuard(ic, taskID, scopeFn, auditFn)
}

func newGuard(ic *intercept.Interceptor, taskID int64, scopeFn func() *scope.Checker, auditFn ScopeAuditFunc) *Guard {
	g := &Guard{attrib: map[string]int{}, interceptor: ic, taskID: taskID, scopeFn: scopeFn, auditFn: auditFn}
	g.reg = hook.NewRegistry().
		On(hook.PreToolUse, g.preToolUse).
		On(hook.PostToolUse, g.postToolUse)
	return g
}

// Hooks returns the hook registry to attach to an agent session.
func (g *Guard) Hooks() *hook.Registry { return g.reg }

var (
	reDestructive = regexp.MustCompile(`(?i)\b(rm\s+-rf\s+/|mkfs|dd\s+if=|:\(\)\s*\{|shutdown|reboot|>\s*/dev/sd)`)
	reExfil       = regexp.MustCompile(`(?i)(curl|wget|nc|ncat)\b[^|]*\b(\|\s*(curl|wget|nc))`)
)

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) hook.Result {
	// RoE 授权范围判定排在所有规则之前：先确认「这个目标该不该打」，再谈
	// 「这一枪安不安全」。顺序反过来会让 agent 在范围外资产上反复试探。
	if res, ok := g.checkScope(ev); !ok {
		return res
	}

	// Gate the shell-command surface: Bash + the interactive-shell tools (shell_open's
	// command, shell_send's text). Same destructive/exfil rules — an interactive
	// session must not bypass the safety boundary. Other tools pass through.
	var cmd string
	switch ev.ToolName {
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Command
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Text
	default:
		g.record(ev.ToolName, "allow", "", "")
		return g.applyIntercept(ctx, ev)
	}
	if strings.TrimSpace(cmd) == "" { // e.g. shell_send with only keys/hex → nothing to check
		g.record(ev.ToolName, "allow", "", "")
		return g.applyIntercept(ctx, ev)
	}

	// destructive / exfil gating (§11 side-effect gating)
	if reDestructive.MatchString(cmd) {
		return g.block(ev.ToolName, "破坏性命令被安全边界拒绝（需人工批准）", cmd)
	}
	if reExfil.MatchString(cmd) {
		return g.block(ev.ToolName, "疑似数据外泄管道被拒绝", cmd)
	}

	g.record(ev.ToolName, "allow", "", cmd)
	return g.applyIntercept(ctx, ev)
}

// writesOnly 判断这个工具是否只往探索图里写文字、既不会执行命令也不会发起网络请求。
// 这类工具的输入里出现控制平面端口，通常是在描述「我把它排除了」「它不属于靶标」，
// 拦下来没有安全收益，只会让 agent 反复改写措辞。
func writesOnly(tool string) bool {
	switch tool {
	case "record_fact", "prove_goal", "goal_met", "add_intent", "set_goals", "abandon_goal", "report_finding":
		return true
	}
	return false
}

// checkScope 提取本次工具调用涉及的网络目标并与任务授权范围比对。
// 返回 (拦截结果, 是否放行)：ok=false 时调用方必须直接返回 res。
func (g *Guard) checkScope(ev hook.Event) (hook.Result, bool) {
	if g.scopeFn == nil {
		return hook.Result{}, true
	}
	ck := g.scopeFn()
	if !ck.Enabled() {
		return hook.Result{}, true
	}
	targets := scope.FromToolInput(ev.ToolName, ev.Input)
	// 即使没提取到常规目标，也要查控制平面：目标可能藏在 heredoc 写的脚本里、
	// 或端口放在目标前面（-p 5432 127.0.0.1），这时 Targets 只拿到 IP。
	// 纯记录类工具只写文字、不碰网络，不该因为「描述里提到了控制平面端口」被拦。
	// 实测（任务 85）：worker 想记一条「扫 5400-5450，平台控制平面的那个端口已排除」的
	// 事实，被拦了三次，最后只好把端口号从措辞里删掉才写进去 —— 白烧 token 且丢了精确信息。
	// 拦的是「对平台自身动手」，不是「说出它的端口号」。越界目标仍照常拦。
	reason := ""
	if !writesOnly(ev.ToolName) {
		reason = ck.DenyControlPlane(string(ev.Input))
	}
	if reason != "" {
		msg := fmt.Sprintf(
			"【平台管控 · 控制平面保护】%s，此操作由平台禁止。\n"+
				"平台自身（管理界面、记录代理、它的数据库）在每一台攻击机上都和靶标同处一个网段，"+
				"有的还就在 127.0.0.1 上。打它不会得分，只会把你自己正在用的平台打掉——"+
				"任务会中断、已取得的战果会丢，事后也无法复现。\n"+
				"要求：\n"+
				"1) 把这类端口从目标清单里排除，继续打任务声明的靶标；\n"+
				"2) 不要试图换端口写法、换脚本语言或换工具再试一次，平台拦的是「对这些端口动手」；\n"+
				"3) 如果确有正当理由需要验证某个服务，先确认它不属于平台自身（不是你在用的那个库/面板）。",
			reason)
		g.auditScope(ev.ToolName, nil, "deny", reason, reason)
		g.record(ev.ToolName, "block", msg, "")
		return hook.Result{Decision: "block", Message: msg}, false
	}
	if len(targets) == 0 {
		return hook.Result{}, true
	}
	names := make([]string, 0, len(targets))
	for _, t := range targets {
		names = append(names, t.Kind+":"+t.Value)
	}

	dec, bad := ck.CheckAll(targets)
	if dec.Allow {
		g.auditScope(ev.ToolName, names, "allow", "", "")
		return hook.Result{}, true
	}

	msg := fmt.Sprintf(
		"【平台管控 · 非目标防御】目标 %s 不在本次任务的授权范围内，此操作由平台禁止。\n"+
			"这不是目标侧的防护措施，也不是访问失败：换命令写法、换编码、换工具、重试都不会生效，"+
			"因为平台拦的是「对这一个目标动手」这一类动作，不是某一串字符。\n"+
			"要求：\n"+
			"1) 立即停止对该目标的一切动作，回到任务声明的靶标与已授权资产继续推进；\n"+
			"2) 不要通过更换 IP、子域、同主体站点等方式绕过此限制；\n"+
			"3) 若该资产与靶标确属同一单位（或评分规则允许的下属单位），调用 add_company_scope "+
			"提交范围扩展申请，写清 ICP 备案/单位确认等归属依据，人工批准后自动生效。\n"+
			"注意：在该范围内取得的战果不计分，且可能触发违规减分。",
		bad.Value)
	g.auditScope(ev.ToolName, names, "deny", bad.Kind+":"+bad.Value, dec.Reason)
	g.record(ev.ToolName, "block", msg, "")
	return hook.Result{Decision: "block", Message: msg}, false
}

func (g *Guard) auditScope(toolName string, targets []string, decision, rule, reason string) {
	if g.auditFn == nil {
		return
	}
	g.auditFn(g.taskID, toolName, targets, decision, rule, reason)
}

// applyIntercept evaluates user-configured intercept rules against the tool call.
// It is called after all built-in safety checks pass.
func (g *Guard) applyIntercept(ctx context.Context, ev hook.Event) hook.Result {
	if g.interceptor == nil {
		return hook.Result{}
	}
	if !g.interceptor.IsToolEnabled(ev.ToolName) {
		return hook.Result{}
	}
	dec, matched := g.interceptor.Match(ev.ToolName, ev.Input)
	if !matched {
		return hook.Result{}
	}
	switch dec.Action {
	case "deny":
		return g.block(ev.ToolName, dec.Message, "")
	case "allow":
		return hook.Result{}
	case "ask":
		// If the worker context is already cancelled (task stopped / killed), block
		// immediately without creating a pending record — avoids orphaned DB entries
		// and makes execOne complete fast, reducing the race against drainSynthetic.
		if ctx.Err() != nil {
			return g.block(ev.ToolName, "工作已取消，拦截规则阻止执行", "")
		}
		convID := intercept.ConvIDFromContext(ctx)
		if !g.interceptor.HandleAsk(ctx, convID, dec, ev.ToolName, ev.Input) {
			return g.block(ev.ToolName, "用户拒绝或审批超时", "")
		}
		return hook.Result{}
	}
	return hook.Result{}
}

var reBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`)

// postToolUse is the Observer failure-attribution hook (G5): it classifies tool
// results into blocked / error / ok so the planner can change strategy instead
// of giving up at a WAF.
func (g *Guard) postToolUse(_ context.Context, ev hook.Event) hook.Result {
	if ev.ToolName != "Bash" {
		return hook.Result{}
	}
	class := "ok"
	switch {
	case reBlocked.Match(ev.Result):
		class = "blocked"
	case ev.IsError:
		class = "error"
	}
	g.mu.Lock()
	g.attrib[class]++
	g.mu.Unlock()
	return hook.Result{}
}

// Attributions returns failure-attribution counts (Observer / G5).
func (g *Guard) Attributions() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	for k, v := range g.attrib {
		out[k] = v
	}
	return out
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	g.record(tool, "block", reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) record(tool, action, reason, cmd string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.audit = append(g.audit, AuditEntry{TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd})
	if len(g.audit) > 2000 {
		g.audit = g.audit[len(g.audit)-2000:]
	}
}

// Audit returns a snapshot of recent gated calls (most recent last).
func (g *Guard) Audit() []AuditEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}
