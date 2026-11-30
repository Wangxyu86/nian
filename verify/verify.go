// Package verify 是「完成判定」的独立复核层。
//
// 背景：上游把「目标是否达成」完全交给 planner 这个 LLM 自己调 prove_goal 盖章——
// 它既当选手又当裁判。实测后果是两类问题：一是没有证据就宣布达成（为了结束本轮/
// 交差），二是把一条弱证据复用到多个目标上凑完成度。这两类都会让平台在演习里
// 「看起来打完了」，但提交的证据经不起复核、不计分。
//
// 本包的定位是**确定性复核**：只做能用代码判定的事，不做语义理解，也不调用模型。
// 它拦住的是「明显没有证据」的盖章，而不是评判证据质量——后者交给人（审批页/报告）。
// 刻意保持保守：宁可放过一个有争议的证明，也不要把正常推进卡死。
package verify

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"antifox/db"
)

// Graph 是复核所需的只读图视图（由 db.ExplorationStore 满足）。
type Graph interface {
	GetNode(id int64) (*db.Node, error)
	Edges(limit int) ([]db.Edge, error)
}

// Verdict 是复核结论。OK=false 时 Reason 面向模型，必须写清「缺什么、去哪补」，
// 否则模型只会换个说法重试。
type Verdict struct {
	OK     bool
	Reason string
}

func reject(format string, args ...any) Verdict {
	return Verdict{OK: false, Reason: fmt.Sprintf(format, args...)}
}

var ok = Verdict{OK: true}

// privilegeKeywords 出现在目标文本里时，说明该目标要求「拿到权限」，而不是
// 「发现了一个问题」这类事实性结论。此时 fact 不足以证明，必须有 finding——
// finding 是 report_finding 落的漏洞/权限证据，带有复现过程与流量关联。
var privilegeKeywords = []string{
	"权限", "管理员", "getshell", "shell", "root", "system", "登录", "后台",
	"横向", "内网", "域控", "提权", "凭据", "口令", "容器", "数据库", "堡垒机",
}

// negationMarkers 标识「否定/排除分句」。
//
// 目标里常带限定语：「（不做认证或登录尝试）」「禁止登录后台」「不读取本机文件」。
// 这些分句里的权限词恰恰是在说「不要做」，不能当成「要求拿到权限」的证据。
// 实测任务 85：目标是纯端口扫描（「…（不做认证或登录尝试）」），却因「登录」二字
// 被判成权限类，planner 拿扫描事实 prove_goal 被驳回三次，随后模型网关断了，
// 任务空转到超时——一个限定语把正常任务卡死。
var negationMarkers = []string{
	"不做", "不要", "不得", "禁止", "避免", "无需", "不能", "不进行", "不尝试",
	"排除", "不涉及", "不在", "不读取", "不碰", "跳过", "忽略", "免于",
}

// goalClauses 把目标文本切成独立分句。括号也算分隔符：
// 「（不做认证或登录尝试）」必须能独立成句，否则否定词会污染前半句，
// 或者前半句的权限词被否定词误杀。
func goalClauses(text string) []string {
	return strings.FieldsFunc(text, func(r rune) bool {
		switch r {
		case '，', '。', '；', '、', ',', ';', '.', '：', ':', '！', '？', '!', '?',
			'（', '）', '(', ')', '\n', '\r', '\t':
			return true
		}
		return false
	})
}

// privilegeGoal 判断目标是否要求「拿到权限」。匹配前先剔除否定分句，
// 避免「不做登录尝试」被判成「要拿登录权限」。
func privilegeGoal(text string) bool {
	var kept []string
	for _, c := range goalClauses(text) {
		c = strings.TrimSpace(c)
		if c == "" || containsAny(c, negationMarkers) {
			continue
		}
		kept = append(kept, c)
	}
	return containsAny(strings.Join(kept, " "), privilegeKeywords)
}

// summaryKeywords 识别「汇总类目标」—— 目标本身不是要去拿什么，而是要求把已经
// 拿到的东西整理出来（「汇总最终获得的权限范围与凭证信息」）。
//
// 这类目标的证据天然是前面那几条 finding，它不可能凭空产生一条新证据。所以
// 「一条证据只能证明一个目标」和「权限类必须由 finding 证明」两条规则对它都不
// 成立：前者让它永远找不到可用证据，后者因为它文本里带「权限」「凭据」二字而
// 要求它去做一次新的 report_finding —— 两条都指向一个不存在的动作，任务只能空转。
var summaryKeywords = []string{
	"汇总", "总结", "梳理", "整理成", "列举", "列出", "最终获得", "拿到哪些", "说明最终",
}

func isSummaryGoal(text string) bool { return containsAny(text, summaryKeywords) }

// Prove 复核一次 prove_goal(goal_id, evidence_id, reason) 调用。
func Prove(g Graph, goalID, evidenceID int64, reason string) Verdict {
	if g == nil {
		return ok // 没有图视图（部分单测/降级路径）时不拦
	}
	goal, err := g.GetNode(goalID)
	if err != nil {
		return reject("读取目标节点 %d 失败：%v", goalID, err)
	}
	if goal == nil {
		return reject("目标节点 %d 不存在（可能已被删除或不属于本任务）", goalID)
	}
	if goal.Kind != db.KindGoal {
		return reject("节点 %d 的 kind=%s，不是目标节点", goalID, goal.Kind)
	}
	if goal.State == "met" {
		return reject("目标 %d 已经是 met 状态，无需重复证明；如需补强证据用 record_fact 并说明", goalID)
	}

	ev, err := g.GetNode(evidenceID)
	if err != nil {
		return reject("读取证据节点 %d 失败：%v", evidenceID, err)
	}
	if ev == nil {
		return reject("证据节点 %d 不存在：prove_goal 的 evidence_id 必须是本任务里【已经落库】的 fact 或 finding 节点 id，不能是凭空的数字", evidenceID)
	}
	if evidenceID == goalID {
		return reject("证据不能是目标节点自身（%d）", evidenceID)
	}
	if ev.Kind != db.KindFact && ev.Kind != db.KindFinding {
		return reject("节点 %d 的 kind=%s，不能作为证据：只接受 fact（record_fact 产出）或 finding（report_finding 产出）", evidenceID, ev.Kind)
	}

	// 证据正文必须有内容。空壳证据是最常见的「假盖章」形态。
	if n := utf8.RuneCountInString(payloadText(ev.Payload)); n < 12 {
		return reject("证据节点 %d 的正文过短（%d 字）：请先用 record_fact / report_finding 写清发现了什么（现象、路径、返回内容）", evidenceID, n)
	}

	if n := utf8.RuneCountInString(strings.TrimSpace(reason)); n < 8 {
		return reject("reason 过短（%d 字）：请说明「这条证据的哪一部分满足了目标的哪一个条件」", n)
	}

	// 汇总类目标（「汇总我最终拿到了哪些权限和凭证」）天然要引用前面已经证明过的
	// 证据，它不可能凭空产生一条全新的证据。下面两条规则对它都不成立，硬套必然
	// 死锁——实测任务 74 就卡在「汇总最终获得的权限范围与凭证信息」上反复被驳：
	// 「证据节点 1011 已经用于证明目标 999」。
	goalText := payloadText(goal.Payload)
	if !isSummaryGoal(goalText) {
		// 一条证据只能证明一个目标。允许复用会让模型用同一条弱证据刷满所有目标。
		if edges, err := g.Edges(5000); err == nil {
			for _, e := range edges {
				if e.Rel == db.RelProves && e.From == evidenceID && e.To != goalID {
					return reject("证据节点 %d 已经用于证明目标 %d：一条证据只能证明一个目标，请分别取证", evidenceID, e.To)
				}
			}
		}

		// 权限类目标必须由 finding 证明。privilegeGoal 会剔除否定分句，
		// 所以「不做认证或登录尝试」这类限定语不会把纯扫描任务判成权限类。
		if privilegeGoal(goalText) && ev.Kind != db.KindFinding {
			return reject("目标要求的是「拿到权限/访问」，而证据 %d 是 fact（探索结论）。请先用 report_finding 记录可复现的漏洞或权限证据（附复现过程与流量），再用该 finding 证明", evidenceID)
		}
	}

	return ok
}

// GoalMet 复核「直接宣称整体完成」（goal_met）。
//
// 语义上是 prove_goal 的批量版：要求所有目标都已被独立证明。它拦的是「目标一个
// 没证明就直接收官」——这在上游是最常见的假完成。
func GoalMet(g Graph) Verdict {
	if g == nil {
		return ok
	}
	goals, err := listGoals(g)
	if err != nil {
		return reject("读取目标列表失败：%v", err)
	}
	if len(goals) == 0 {
		return reject("本任务还没有目标节点：不能宣称整体完成")
	}
	edges, _ := g.Edges(5000)
	proven := map[int64]bool{}
	for _, e := range edges {
		if e.Rel == db.RelProves {
			proven[e.To] = true
		}
	}
	var open []string
	for _, gl := range goals {
		if gl.State != "met" || !proven[gl.ID] {
			open = append(open, fmt.Sprintf("#%d %s", gl.ID, shorten(payloadText(gl.Payload), 40)))
		}
	}
	if len(open) > 0 {
		return reject("还有 %d 个目标没有证据支撑：%s。请逐个 prove_goal，或说明为什么可以放弃这些目标", len(open), strings.Join(open, "；"))
	}
	return ok
}

// listGoals 通过 Edges 拿不到 kind，故用 GetNode 反查：先从边里收集候选，
// 再由调用方传入的图实现提供 ListByKind 时优先使用（见 GoalMetVia）。
func listGoals(g Graph) ([]*db.Node, error) {
	type lister interface {
		ListByKind(kind string, limit int) ([]*db.Node, error)
	}
	if l, ok := g.(lister); ok {
		return l.ListByKind(db.KindGoal, 200)
	}
	return nil, nil
}

func payloadText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return strings.TrimSpace(string(raw))
	}
	var parts []string
	for _, k := range []string{"summary", "text", "title", "description", "detail", "conclusion", "url", "command"} {
		if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
			parts = append(parts, v)
		}
	}
	if len(parts) == 0 {
		return strings.TrimSpace(string(raw))
	}
	return strings.Join(parts, " ")
}

func containsAny(s string, subs []string) bool {
	low := strings.ToLower(s)
	for _, sub := range subs {
		if strings.Contains(low, strings.ToLower(sub)) {
			return true
		}
	}
	return false
}

func shorten(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n]) + "…"
}
