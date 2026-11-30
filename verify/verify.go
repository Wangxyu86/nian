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
	"regexp"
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
//
// 注意这里**不含单独的「权限」二字**：中文里「打印文件的权限」「查看目录权限」
// 说的是文件属性，把它当成「要拿访问权」会误伤纯取证任务（实测任务 89）。
// 「拿到权限」这类夺取语义改由 privilegeGrantRe 按动词+权限识别。
var privilegeKeywords = []string{
	"管理员", "getshell", "shell", "root", "system", "登录", "后台",
	"横向", "内网", "域控", "提权", "凭据", "口令", "容器", "数据库", "堡垒机",
}

// privilegeGrantRe 识别「夺取权限/访问权」的语义：动词在前、权限词在后。
// 「打印文件的权限」「查看目录的权限」不含夺取动词，不会命中；
// 「获取服务器权限」「拿到管理员权限」「取得访问权」「提权到 root」会命中。
var privilegeGrantRe = regexp.MustCompile(`(拿到|获取|取得|获得|拥有|具有|提升|提权|夺取|控制|绕过).{0,8}(权限|访问权)`)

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

// safePrivilegePhrases 是「看着像权限词、其实说的是操作系统权限位/运行身份」的短语。
//
// 任务 89 的目标是纯取证动作：「用 ls -l 打印该目录与该文件的权限」「用 id 打印当前身份」。
// 中文里「文件权限」「权限位」「当前身份」讲的都是文件属性与进程身份，不是「拿到访问权」，
// 但「权限」「身份」本身在 privilegeKeywords 里，于是一个纯 Bash 验证任务被判定成
// 「要求拿到权限/访问」，planner 拿事实证据 prove_goal 被独立复核驳回。
// 匹配关键词前先把这些短语从分句里删掉，避免同义陷阱。
var safePrivilegePhrases = []string{
	"文件权限", "目录权限", "权限位", "权限列表", "权限设置", "权限属性", "默认权限",
	"打印权限", "查看权限", "权限信息", "当前身份", "运行身份", "执行身份",
	"chmod", "chown", "umask",
}

// stripPhrases 从 s 里删掉 phrases 中出现的每一个子串（不区分出现次数）。
func stripPhrases(s string, phrases []string) string {
	for _, p := range phrases {
		s = strings.ReplaceAll(s, p, "")
	}
	return s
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
// 避免「不做登录尝试」被判成「要拿登录权限」；再删掉「文件权限」「当前身份」
// 这类其实在讲权限位/进程身份的安全短语，避免纯取证任务被误判。
func privilegeGoal(text string) bool {
	var kept []string
	for _, c := range goalClauses(text) {
		c = strings.TrimSpace(c)
		if c == "" || isNegativeClause(c) {
			continue
		}
		c = strings.TrimSpace(stripPhrases(c, safePrivilegePhrases))
		if c == "" {
			continue
		}
		kept = append(kept, c)
	}
	joined := strings.Join(kept, " ")
	return containsAny(joined, privilegeKeywords) || privilegeGrantRe.MatchString(joined)
}

// isNegativeClause 判断一个分句是不是「不做某事」的限定语。
// 除了显式的否定词，还看句首的「不/禁/别/免/勿」——目标里常见的写法是
// 「不登录、不攻击、不碰平台进程」，这些短语不在 negationMarkers 里逐个列举，
// 但句首一个「不」就足以说明整句是否定语义，不该拿来当「要求拿权限」的证据。
func isNegativeClause(c string) bool {
	if containsAny(c, negationMarkers) {
		return true
	}
	for _, p := range []string{"不", "禁", "别", "免", "勿", "无须", "毋"} {
		if strings.HasPrefix(c, p) {
			return true
		}
	}
	return false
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
