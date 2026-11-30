package agent

import (
	"context"
	"log"
	"strings"
	"sync"

	"antifox/engine/agentcore"
	"antifox/engine/harness"
	"antifox/engine/llm"
	"antifox/db"
	"antifox/sidequestion"
)

// 旁路提问（/btw）需要知道「这次跑的是谁的会话」，才能在任务跑到一半时被人
// 问一句「现在打到哪了」而不打断主流程。父会话的身份由调用方（worker /
// planner）用 WithSideParent 挂在 ctx 上，captureRunSession 看到就把模型调用
// 边界包一层快照捕获 —— 没有挂就完全走原路径，零开销。
type sideParentKey struct{}

// WithSideParent 标记本次运行属于哪个父会话（任务主会话 / 某个 intent 的
// worker 会话）。只有挂了它，旁路提问才能在这条会话上提问。
func WithSideParent(ctx context.Context, p sidequestion.Parent) context.Context {
	return context.WithValue(ctx, sideParentKey{}, p)
}

// sidePublisher 由 server 在启动时注入（落库实现）。没有它就只挂父会话身份、
// 不装快照捕获 —— 旁路提问查不到快照时会明确报「还没有可用上下文」，而不是
// 悄悄回答一个凭空编的答案。
var sidePublisher sidequestion.Publisher

// sideModelFor 由 server 注入：给一个任务 id，返回它这次运行用的模型身份。
// 快照必须带上与旁路提问校验时同一个 Identity，否则每次提问都会被判成
// 「模型配置已变化」—— 二开的 agent 只持有 prov 和 model 名，拿不到完整配置，
// 所以这个身份只能由 server 提供。
var sideModelFor func(taskID int64) sidequestion.Model

// SetSidePublisher 装配旁路提问的快照落库回调与模型身份来源。
func SetSidePublisher(p sidequestion.Publisher, modelFor func(taskID int64) sidequestion.Model) {
	sidePublisher = p
	sideModelFor = modelFor
}

// captureRun drives one agent turn-to-completion over Session.Prompt and emits a
// coalesced ActivityRecord per execution step (tool_use / tool_result / text /
// thinking / result). It is shared by every LLM agent in the system (worker,
// planner, …) so their execution is visible instead of a black box — the old
// agentcore.Run discarded every event. The emitted records carry only
// Kind/Tool/ToolUseID/IsError/Summary/Detail; the caller's emit fills in
// IntentID/Worker. Returns the final assistant text + terminal error.
//
// KindText/KindThinking arrive as streaming deltas (one event per fragment); a
// contiguous run is coalesced into a single record so the trace shows whole
// messages, not dozens of fragments.
func captureRun(ctx context.Context, opts agentcore.Options, input string, emit func(db.Activity)) (string, harness.TerminalReason, error) {
	s := agentcore.NewSession(opts)
	defer s.Close() // release the session's background-task manager (temp dir + processes)
	return captureRunSession(ctx, s, input, emit)
}

// sideArmedOnce 只让「快照捕获为什么没装上」的诊断打一次日志 —— 每个 worker
// 每轮都打会刷屏，但完全不记录的话，界面上只会看到「还没有可用上下文」，
// 无从判断是父会话没挂上、还是 publisher 没注入。
var sideArmedOnce sync.Once

// captureRunSession is captureRun over an existing session, so a caller can run
// multiple prompts on the SAME conversation (e.g. a settlement round that reuses
// the worker's accumulated context after the main run hit max_turns).
func captureRunSession(ctx context.Context, s *agentcore.Session, input string, emit func(db.Activity)) (string, harness.TerminalReason, error) {
	// 挂了父会话身份才装快照捕获：旁路提问靠它拿到「主 Agent 最后一次模型
	// 请求的完整上下文」，而不是靠翻数据库猜当时在干什么。
	if p, ok := ctx.Value(sideParentKey{}).(sidequestion.Parent); ok && sidePublisher != nil && sideModelFor != nil {
		var deps harness.QueryDeps
		ctx = sidequestion.WithPublisher(ctx, sidePublisher)
		// provider 必须过一层 Bind：Attach 只负责把「这次请求属于谁」塞进 ctx，
		// 真正把请求内容存成快照的是 Bind 出来的包装层。少了这层，Attach 装上了
		// 也永远不会发布 —— 表现是接了但界面上永远「还没有可用上下文」。
		bound := sidequestion.Bind(s.Provider(), sideModelFor(p.TaskID))
		ctx, deps = sidequestion.Attach(ctx, p, s.Deps(), bound)
		s.SetDeps(deps)
	} else if sidePublisher == nil || sideModelFor == nil {
		// 只在这种真正装配失败的情况下记一条：没有 publisher/modelFor 意味着
		// 服务端根本没把旁路能力挂上来，所有提问都会是「还没有可用上下文」。
		// 「ctx 里没有父会话」是正常情况（set_goals 这类内部小调用本来就不需要
		// 旁路），记下来只会误导排查。
		sideArmedOnce.Do(func() {
			log.Printf("[btw] 旁路快照捕获未装配：hasPublisher=%v hasModel=%v（服务端没挂上，提问会报「还没有可用上下文」）",
				sidePublisher != nil, sideModelFor != nil)
		})
	}
	var reason harness.TerminalReason
	rec := func(r db.Activity) {
		if emit != nil {
			emit(r)
		}
	}
	toolNames := map[string]string{} // tool_use id -> name, to label results

	var tbuf strings.Builder
	var tkind string
	flush := func() {
		if tbuf.Len() == 0 {
			return
		}
		s := strings.TrimSpace(tbuf.String())
		k := tkind
		tbuf.Reset()
		tkind = ""
		if s != "" {
			rec(db.Activity{Kind: k, Summary: firstLine(s, 200), Detail: s})
		}
	}
	addDelta := func(kind, text string) {
		if text == "" {
			return
		}
		if tkind != "" && tkind != kind {
			flush()
		}
		tkind = kind
		tbuf.WriteString(text)
	}

	var finalText string
	var rerr error
	for ev, err := range s.Prompt(ctx, input) {
		if err != nil {
			flush()
			if ctx.Err() != nil { // ctx cancelled = manual stop, not a failure
				rec(db.Activity{Kind: "result", Summary: "（已手动停止本次运行）"})
				return finalText, reason, ctx.Err()
			}
			rec(db.Activity{Kind: "result", IsError: true, Summary: "执行出错: " + err.Error(), Detail: err.Error()})
			return finalText, reason, err
		}
		switch ev.Kind {
		case harness.KindToolUse:
			if ev.ToolUse == nil {
				continue
			}
			flush()
			toolNames[ev.ToolUse.ID] = ev.ToolUse.Name
			in := string(ev.ToolUse.Input)
			rec(db.Activity{Kind: "tool_use", Tool: ev.ToolUse.Name, ToolUseID: ev.ToolUse.ID,
				Summary: ev.ToolUse.Name + " " + firstLine(in, 200), Detail: in})
		case harness.KindToolResult:
			if ev.ToolResult == nil {
				continue
			}
			flush()
			out := blocksText(ev.ToolResult.Content)
			rec(db.Activity{Kind: "tool_result", Tool: toolNames[ev.ToolResult.ToolUseID], ToolUseID: ev.ToolResult.ToolUseID,
				IsError: ev.ToolResult.IsError, Summary: firstLine(out, 200), Detail: out})
		case harness.KindText:
			addDelta("text", ev.Text)
		case harness.KindThinking:
			addDelta("thinking", ev.Text)
		case harness.KindUsage:
			// live cumulative token usage (per model turn). Emitted as a non-rendered
			// "usage" activity carrying only the token fields; the UI uses the latest
			// one for a running session's live token count. Don't flush() here — the
			// buffered final-answer text must stay for the KindResult de-dup.
			if ev.Usage != nil {
				u := *ev.Usage
				rec(db.Activity{Kind: "usage",
					InputTokens: &u.InputTokens, OutputTokens: &u.OutputTokens,
					CacheReadTokens: &u.CacheReadTokens, CacheWriteTokens: &u.CacheWriteTokens})
			}
		case harness.KindResult:
			if ev.Terminal != nil {
				// 先把最终一轮的完整消息补进快照，再收尾：终态之后不会再有模型
				// 请求，但最后一条工具结果是在它之后才落地的，不补进快照就会让
				// 旁路提问看不到「最后做了什么」。中止的流不补（半截消息没有价值）。
				if ev.Terminal.Reason != harness.ReasonAbortedStreaming {
					sidequestion.Finish(ctx, ev.Terminal.Messages)
				}
				finalText = ev.Terminal.Text
				reason = ev.Terminal.Reason
				// the buffered tail text usually equals Terminal.Text (final answer);
				// drop it to avoid a duplicate record, the result row carries it.
				if tkind == "text" && strings.TrimSpace(tbuf.String()) == strings.TrimSpace(ev.Terminal.Text) {
					tbuf.Reset()
					tkind = ""
				}
				flush() // flush any trailing thinking / non-final text
				sum := ev.Terminal.Text
				if sum == "" {
					switch ev.Terminal.Reason {
					case harness.ReasonAbortedTools, harness.ReasonAbortedStreaming:
						// interruption (task paused / worker killed / backend restart /
						// timeout settlement), not a real completion — the intent is
						// re-queued (open) or stopped, so the session icon reflects that.
						// 超时收尾也走这条 interrupted 分支，必须列出来：任务 88 收尾时
						// 三个 worker 的结果都只有「任务暂停 / 终止 / 重启」，看日志的人
						// 会以为是自己点了暂停，而真实原因是到达超时上限。
						sum = "（运行被中断：任务暂停 / 终止 / 重启 / 超时收尾所致；未完成）"
					case harness.ReasonTimeout, harness.ReasonMaxTurns:
						// budget hit → settlement ran (facts/assets were written back);
						// only the trailing text summary is missing, not a failure.
						sum = "（达运行预算上限，已收尾写回事实；本次无文字总结，终态: " + string(ev.Terminal.Reason) + "）"
					default:
						sum = "（无总结，终态: " + string(ev.Terminal.Reason) + "）"
						// 把底层错误原文带上：模型报错时若只留「终态: model_error」，
						// 事后完全无法判断是限流、超时、还是响应被截断。
						if ev.Terminal.Err != nil {
							sum = "（终态: " + string(ev.Terminal.Reason) + "）错误：" + firstLine(ev.Terminal.Err.Error(), 600)
						}
					}
				}
				u := ev.Terminal.Usage // cumulative token usage for this session
				rec(db.Activity{Kind: "result", IsError: ev.Terminal.Err != nil,
					Summary: firstLine(sum, 400), Detail: sum,
					InputTokens: &u.InputTokens, OutputTokens: &u.OutputTokens,
					CacheReadTokens: &u.CacheReadTokens, CacheWriteTokens: &u.CacheWriteTokens})
				if ev.Terminal.Err != nil {
					rerr = ev.Terminal.Err
				}
			}
		}
	}
	flush() // safety: any unflushed text if the stream ended without KindResult
	return finalText, reason, rerr
}

// blocksText concatenates the text of a tool-result's content blocks.
func blocksText(blocks []llm.ContentBlock) string {
	var b strings.Builder
	for _, bl := range blocks {
		if bl.Type == llm.BlockText && bl.Text != "" {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(bl.Text)
		}
	}
	return b.String()
}

// firstLine returns a single-line, length-capped preview for the summary column.
func firstLine(s string, max int) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > max {
		s = s[:max] + "…"
	}
	return s
}
