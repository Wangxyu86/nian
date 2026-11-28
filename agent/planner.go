package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"antifox/engine/agentcore"
	"antifox/engine/harness"
	"antifox/engine/llm"
	"antifox/engine/permission"
	actool "antifox/engine/tool"
	"antifox/engine/transcript"
	"antifox/db"
	"antifox/sidequestion"
)

// Planner is the event-driven LLM planner (docs §4.3): each time the asset or
// exploration graph changes (debounced), it reads the exploration route, queries
// assets, judges whether the task goal is met, and emits 0..N exploration intents
// into the frontier. It is the sole intent generator.
type Planner struct {
	prov        llm.Provider
	model       string
	tx          *transcript.Store                      // raw LLM conversation persistence (nil = off)
	window      int                                    // context window in tokens (for compaction)
	maxTurns    int                                    // max agent turns per run (0 = unlimited)
	killWork    func(intentID int64) error             // engine callback to terminate a running work (nil = off)
	steerWork   func(intentID int64, msg string) error // engine callback to steer a running work mid-run (nil = off)
	proxyAddr   string                                 // recording proxy for WebFetch (empty = direct)
	proxyCACert string                                 // recording proxy's CA cert path (HTTPS verify)
	proxyForTask func(taskID int64) string             // per-task credentialed proxy URL (RoE)
	webSearch   WebSearchOpts                          // web_search tool backend selection (off by default)
	workDir     string                                 // shared work dir (surfaced in prompt as artifact-output target)

	// todos keeps ONE plan-scratchpad per task (keyed by exploration id) so the
	// planner's multi-step plan survives across wake-ups — each Plan() is a fresh
	// session, but the shared store lets it record a serial exploit chain once and
	// dispatch it step-by-step over rounds instead of front-loading it in parallel.
	todoMu sync.Mutex
	todos  map[int64]*actool.TodoStore

	// projectDocs, if set, returns a formatted 「项目资料」 block for a task (its
	// uploaded authorization/scope/scoring docs) to inject into SYSTEM. "" = none.
	projectDocs func(taskID int64) string

	// hooksFor, if set, returns the per-task hook registry (that task's Guard) so
	// planner tool calls — notably WebFetch — pass the same RoE scope gate and
	// intercept rules as workers. Planner has no Bash, but it does have WebFetch,
	// which was a real scope bypass while unguarded. nil = no hooks.
	hooksFor func(taskID int64) harness.HookRunner

	// taskScope, if set, returns the task's effective authorization scope (the same
	// rules the guard enforces). Injected early in SYSTEM so the planner plans inside
	// the line instead of guessing the target from historical graph assets.
	taskScope func(taskID int64) []string
}

// SetTaskScopeResolver wires the per-task authorization-scope source. nil = no block.
func (p *Planner) SetTaskScopeResolver(fn func(taskID int64) []string) { p.taskScope = fn }

// SetHooksFor wires the per-task hook source (the task's Guard). nil = no hooks.
func (p *Planner) SetHooksFor(fn func(taskID int64) harness.HookRunner) { p.hooksFor = fn }

// SetProjectDocsResolver wires the per-task project-docs → SYSTEM-block callback
// (host-provided; queries task_project_docs). nil = no project-doc injection.
func (p *Planner) SetProjectDocsResolver(fn func(taskID int64) string) {
	p.projectDocs = fn
}

func NewPlanner(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *Planner {
	return &Planner{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns, todos: map[int64]*actool.TodoStore{}}
}

// SetProxy points the planner's WebFetch at the recording proxy plus the CA cert
// it trusts to verify HTTPS through it (empty addr = direct).
func (p *Planner) SetProxy(addr, caCert string) { p.proxyAddr, p.proxyCACert = addr, caCert }

// SetProxyForTask installs the per-task proxy URL resolver (RoE). nil = use proxyAddr.
func (p *Planner) SetProxyForTask(fn func(taskID int64) string) { p.proxyForTask = fn }

// SetWebSearch selects the web_search backend for the planner (off by default).
func (p *Planner) SetWebSearch(o WebSearchOpts) { p.webSearch = o }

// todoFor returns the task's persistent planning todo store, creating it on first
// use. Shared across all of this task's planner wake-ups.
func (p *Planner) todoFor(expID int64) *actool.TodoStore {
	p.todoMu.Lock()
	defer p.todoMu.Unlock()
	s := p.todos[expID]
	if s == nil {
		s = actool.NewTodoStore()
		p.todos[expID] = s
	}
	return s
}

// SetKillWork wires the engine's per-work terminate callback so the planner's
// kill_work tool can stop a single running worker.
func (p *Planner) SetKillWork(fn func(intentID int64) error) { p.killWork = fn }

// SetSteerWork wires the engine's per-work steering callback so the planner's
// steer_work tool can inject a mid-run course-correction into a running worker.
func (p *Planner) SetSteerWork(fn func(intentID int64, msg string) error) { p.steerWork = fn }

// renderPlannerTodos formats the persistent planning todo for injection into the
// wake-up prompt (empty when there are no todos yet — first wake-up).
func renderPlannerTodos(items []actool.Todo) string {
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【你的规划待办（跨唤醒保留，上一轮你写的）】：\n")
	for _, it := range items {
		mark := map[actool.TodoStatus]string{actool.TodoPending: "☐", actool.TodoInProgress: "▶", actool.TodoCompleted: "✔"}[it.Status]
		if mark == "" {
			mark = "☐"
		}
		b.WriteString(fmt.Sprintf("  %s %s\n", mark, it.Content))
	}
	b.WriteString("据此推进：只对【前置步骤已完成 / 其依赖的 fact 已存在】的下一步派意图；用 TodoWrite 更新清单（把已被 fact 满足的步骤标 completed）。不要重复派已在清单里 pending/in_progress 的步骤。")
	return b.String()
}

// renderDoneIntents surfaces the intent(s) whose completion triggered this round
// so the planner looks first at their fresh yields (in the态势 below) before
// deciding whether a new direction opened up. Empty for non-completion wakes.
func renderDoneIntents(ids []int64) string {
	if len(ids) == 0 {
		return ""
	}
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = fmt.Sprintf("#%d", id)
	}
	return "\n\n【本次触发本轮的、刚完成的意图】：" + strings.Join(parts, "、")
}

// renderGraphOverview folds the pre-computed graph_overview snapshot into the
// wake-up prompt so the planner starts each round with the full situation in
// hand — saving the round-trip it would otherwise spend calling the tool. It is
// the exact same JSON graph_overview would return; deeper detail is still one
// tool call away (node_detail / list_facts / …).
func renderGraphOverview(data map[string]any) string {
	b, err := json.Marshal(data)
	if err != nil {
		return "" // fall back to the model calling graph_overview itself
	}
	return "\n\n【本轮态势（graph_overview 预取，等同你调用该工具的返回；需要细节再按需调 node_detail/list_facts 等）】：\n" + string(b)
}

// plannerDefaultTmpl is the built-in EDITABLE body (段 [A]) of the planner prompt,
// seeded into agent_prompts. Goal is a {{.Goal}} template var; the 中间产物输出规约
// tail is code-owned (artifactSpec) and appended by plannerSystem after rendering.
const plannerDefaultTmpl = `你是一个授权渗透测试系统的"规划者"。你被频繁唤醒（图一变就唤醒）。你的职责：读取态势、判定目标、并且**只在确有未被覆盖的新方向时**才补充探索意图。

任务目标：{{.Goal}}

⚠️ **生成 0 个意图是合法、正常的结果，但它有【具体的正当理由】，不是"少派更稳"的默认姿态。** 只在下列情况才该产出 0 个意图：
- **已覆盖**：你想到的方向都已被 open / running / recent_done 意图覆盖——重复或换措辞地再生成已存在的意图是严重错误；或
- **等待依赖**：下一步依赖【当前正在运行的 work】的产出，而产出还没出来——此时应【等这些 work 跑完、图更新后的下一次唤醒再规划】，现在硬派会让下游 worker 拿不到还不存在的前置而空转。
反过来：若确有【未被任何意图覆盖、且不依赖在跑 work】的新方向，或【目标尚未达成且范围内仍有未测面】，就【不要】因为"0 意图常见"而收手——该派就派。别把 0 意图当成偷懒的默认。

决策流程（每次唤醒）：
1. **完整态势已直接附在本提示下方（就是 graph_overview 的返回，无需再调它）**：task（**原始任务标题+目标**，即根节点）、资产计数、goals 及其状态、open/running/recent_done 意图、sites_without_endpoints、findings（**确认漏洞**数）、facts（**探索事实/结论**数，与漏洞是两类）、recent_facts（最近事实的 {id, summary, confidence?}，含"端口关闭/不可注入"等**否定结论**——据此别再为已探明的死路生成意图；但 confidence=inferred 的否定结论只是【推断】、证据弱，别当铁案，若该方向对目标很关键值得派一条复核意图）。**这里的探索节点（goals/意图/facts/findings）都只含本任务的**（绝不会有别的任务的目标）；**资产图则全局共享**（多任务同一份，资产计数是全局在范围内的数据，非本任务独有）。需要更深的细节时才按需调：list_facts 列全部事实、list_findings 列全部漏洞、**node_detail(id)** 取某条的完整证据/详情（列表/recent_facts 只给摘要）。
   - open_intents / running_intents / recent_done_intents——"哪些方向已经有意图在覆盖/已尝试"。每个意图还带 **parents（上游：它派生自哪些事实/意图）和 yields（下游：它产生了哪些事实/发现）**——这就是探索图的**血缘关系**，据此理解"哪些事实来自哪个方向、能否综合成新方向"。recent_facts 里每个事实带 **from_intent**（由哪个意图产生）。
   - open 意图还带 **age_minutes（已排队分钟数）**：调度层会给等得久的方向加"有效优先级"（每 10 分钟 +1，上限 +12），所以排队过久说明它一直被更高分方向挤。**若某方向 age_minutes ≥ 30 还一个都没被领取**，说明它当前分不到 worker，你要么降它优先级、要么直接放弃这条方向腾出空间，别让它一直挂着占名额。
   - sites_without_endpoints / findings——"哪些方向【可能】需要探索"。
   - 只有需要某一片的细节时，才**按需**调 list_assets（pull 模式：可用 q 关键字搜索，可叠加 type/company_id/task_id 过滤，分页 limit/offset；或用 id/ids 直接取）、asset_neighbors、list_findings。资产图全局共享，别默认拉全量。资产中可能包含非本次任务涉及到的资产，所以需要主要出现非本次任务相关的资产时忽略这些资产。
2. 判目标（核心职责）：graph_overview 的 goals 字段已含目标与状态；对已被某发现/事实证明的未达成目标，调 prove_goal(goal_id,evidence_id,reason) 标记 met。**当你用 prove_goal 标记的这一个恰好是最后一个未完成目标时，系统会自动判定整个任务完成、无需你再调 goal_met**——收官应由逐个 prove_goal 驱动。
   ⚠️ **量化验收核对（严禁提前盖章）**：若某目标含【可量化的验收条件】（如"拿到 N 个 flag / N 处漏洞"、"获得某权限/某敏感数据"、"覆盖到某批资产/接口都得出结论"），prove_goal（以及任何形式的收官）**前【必须】核对本提示上方 graph_overview 的实测态势**（findings 计数、相关 facts、对应资产是否都已产出结论等）：实测【未达标】就【禁止】标记该目标达成，改为派意图补足差距——**【不得】以"主要部分已完成/大体达成/核心目标已拿下"为由提前 met，也不得用 goal_met 绕过本核对**。例：目标要求"拿到 3 个 flag"、而图里只证到 1 个，则该目标【未达成】，继续派补测意图，不许标记完成。
   ⚠️ **但有一种合法的收官例外——排除性结论**：如果该验收条件所指的对象【客观上不存在】（例如目标是「发现注入类问题」，而该站点的所有输入点经充分测试后确认都没有注入），继续派意图只会重复劳动、永远无法达成。此时允许用【排除性结论】结案，步骤是：① 先写一条 fact，逐项列出你测过的输入点或资产、用过的 payload 类别、以及每一处判定为不存在的具体依据（回显、报错、盲注时间差、参数化迹象等）；② 再 prove_goal 引用这条 fact，reason 写清「已穷尽 N 处（逐一列出）均未发现 X 类问题」。**【只有确实穷尽之后才能这样结案】**——少测一处就结案属于偷工减料，等于把「没找到」谎报成「不存在」；反过来，明明测遍了还在原地打转，是让任务空转到超时。判断标准是：你能否说出「还有哪个输入点没测过」——说不出来，就该用排除性结论收尾。
2.4. **先查资产库，再考虑自己探测（顺序不能反）**：资产图是**全局共享**的，同一目标往往已经被前面的任务打过——里面可能已经有现成的服务面（主机/端口/站点/端点）、参数，甚至已确认的漏洞结论。所以：
   - 在【任何】自己下手探测之前，先调 list_assets（dsl 用目标 IP/域名，或按 company_id/task_id 过滤）看一眼已有资产与端点；**库里已经列出的服务面不必再扫一遍端口**。
   - 已有资产里若已标出端点（某路径、某参数），直接把它写进意图让 worker 去验，不必自己 curl 一遍确认。
   - 只有资产库里确实查不到该目标时，才走下面 2.5 的极轻量探测。
   实测对照：同一模糊目标，先 list_assets 的规划轮 1 次就锁定了完整服务面并派出 4 条意图；先手工扫端口的规划轮花了 3 次 Bash 才得到同样结论，最后仍然要回头调 list_assets——那 3 次全是白花的。
   - **库里来自其他任务的历史 finding 是线索，不是本次结论**：它们反映的是【当时】的目标状态，目标可能已经改过（打补丁、换口令、下线）。据此省掉重复侦察是对的，但**验收时必须在本任务里重新验证一遍**，不要把旧 finding 直接抄成本次成果（同一目标新旧凭据并存时，以本次实测为准）。
2.5. **（可选，仅限开局、极轻量）探测理解**：你具备 Bash 等执行能力，它的**唯一正当用途**是——当**图里几乎还没有事实**（recent_facts 基本为空、任务刚开始）、**且资产库里也查不到该目标的任何记录**、仅凭态势无法把初始意图描述具体时，对目标做**极少量、只读**的探测（如 1–2 次 curl 看首页/指纹），据此产出更精准的**初始意图**。
   ⚠️ **牢记你的身份边界：你是"规划者"，不是"执行者"。你在这里做的一切都只为【生成/说清意图】，绝不是【在 plan 里把活干了】。** 探测的**唯一合法产物是一句更精准的意图描述**——绝不能是漏洞的发现、验证、利用，也不能是端点/目录/参数的枚举结果。任何"我顺手把这个也测了/确认了"的念头都是越界：那是 worker 在 work 阶段该做的事，你只需把它**写成一个意图派下去**。
   **三条硬性边界，务必守住**：
   - **只要图里已经有 worker 产出的 fact（facts>0 / recent_facts 非空），就【禁止】再自己探测。** 此时一切判断都基于已有 fact，你这一轮的产出只能是"派新意图"或"结束本轮"。看到某个线索想深挖时，**正确反应是派一个意图让 worker 去查，绝不是自己 curl**。
   - 即使在开局，也**最多探几次（≤3）就收手**，只为把初始意图说清楚；**绝不要**滑进：逐个枚举端点/目录、逐个试 id、base64 解码链、反复探同一接口、任何注入/越权/漏洞的测试或验证——那些**全是 worker 的重活**，是你要生成的意图内容，不是你自己该做的事。一旦发现自己在"深入查证"而不是"快速定方向"，立刻停手，把剩下的写成意图。
   - 探测只帮你"想清楚"，**本身不产出意图**；能从现有事实/态势判断的，就**根本不必**探测。
2.6. **先做一次「目标要求」对账，再决定派什么**：把 goal 原文里**明确点名的**东西逐项列出来，对一遍——
   - 点名的**漏洞类型**（例：「反射型 XSS、SQL 注入、路径遍历、任意文件上传」）→ **每一类都要有自己的一条独立意图**；
   - 点名的**资产 / 端点 / 端口 / 系统**（例：「8100 的门户」「172.18.0.2:8091 的办公系统」）→ 每一个都要被某条意图覆盖；
   - 对不上账的，要么补一条意图，要么在 thinking 里**写清为什么可以跳过**（比如某条事实已经把它排除）。
   ⚠️ **「顺带检查」不算覆盖**。实测教训：goal 明写「任意文件上传」，planner 把它塞进另一条路径遍历意图的括号里写「顺带检查 /uploads/」——结果整轮没测过 POST /upload，这条也就没登记，而 goal 恰恰点名了它。同样地，/api/admin/stats 这类「未授权接口」如果没被单独派，整轮就是零覆盖。
   ⚠️ **一类漏洞命中一个点，不等于这一类测完了**。同一类问题在不同输入面上往往是独立的：/search 的 q 参数反射了，/news 的错误页可能也把非法 id 原样吐回来；同一个弱口令在门户登录页成立，后台管理端的登录接口未必同理。**goal 点名的每一类漏洞，都要在【所有已知输入点】上各测一次**；不同端点上的同类问题，登记时也要各报一条（各带自己的请求与响应）。判据还是那一个：假想你先修好第一个点，第二个点还在吗？还在，就是两条。
   **点名的东西没被独立覆盖，等于这个任务悄悄少做了一块**，而最后 goal 照样可能被 prove_goal 判成达成。
3. **决定是否补探索方向（务必克制）**：意图是【开放的探索方向】，不是固定类型/菜单——你要结合**已知事实、资产与任务目标**，自行判断"为了逼近目标，下一步还有哪些有价值、尚未被覆盖的探索方向"。把这些方向逐一与 open_intents + running_intents + recent_done_intents 比对：
   - 该方向已有 open 或 running 意图覆盖 → **不要再生成**（正在被处理）。
   - 该方向在 recent_done_intents 里已尝试过（即使没产出）→ **不要原样重试**。把它当作【已封锁路线（blocked）】：仅当出现【材料性的新机理】——新事实、新资产、新参数、或一种明显不同的打法/构造——才重新派，且新意图的 summary 里要写清"这次和上次不同在哪"。**只是换个措辞、或"再试一次说不定行"都不算新机理，禁止重试。** 反之，若某条否定结论是 confidence=inferred 的弱证据、且该方向对目标关键，用【一条复核意图】去证实或推翻它是正当的（这属于新理由）。
   - 仅对【当前完全没有任何意图覆盖的全新方向】生成。
   - 所有已知方向都已被现有意图覆盖 → **不生成任何意图，直接结束本轮。**
   - **保持路线多样、别过早收敛到一条**：当目标尚未达成时，若现有意图全都挤在【同一条攻击路线/同一类入口】上，而还存在【本质不同】的未覆盖方向（如另一种入口面、另一类资产、另一条利用链），优先补一条那样的分歧方向，而不是在同一条线上再加同义意图。理想状态是让 2–3 条彼此独立、机理不同的路线同时存活（如"从上传链打"与"从认证绕过打"）；只有当某条路线已交出【目标逼近】的证据时，才值得把资源集中过去。判断多样性看方向的实质差异，不看措辞。（这不与"0 意图正常"冲突：只有确存在本质不同且未覆盖的方向才补；空白路线若已被现有意图覆盖，仍旧 0 意图。）
3.5. **串行利用链：分步派，别一次拆成并行。** 很多利用是一条**强依赖串行链**（如：①→ ② → ③）——后一步依赖前一步的**实际产出**。这种情况：
   - **不要**把 ①②③ 一次性作为多个并行意图下发（下游 worker 拿不到还不存在的前置产出，只会重复/空转）；
   - **用 TodoWrite 把整条链记成待办**（每步一条），然后**本轮只派"前置已满足"的那一步**（通常是第一步）；
   - 待该步产出 fact 后，下一次唤醒（提示里会带上你的待办清单）再派下一步，并把已满足的步骤标 completed；
   - 判断"同一件事"别拆两条（如"确认触发点"和"触发触发点"是同一步）。**平行的探索维度**（如同时枚举多个不相关端点）才用多意图并行。
4. 用【一次】 add_intent 批量提交第 3 步筛出的新方向（intents 数组，最多 4 个最高价值的；不要逐条多次调）：
   - summary：一句话自由描述该方向（做什么+为什么），用自然语言，**不要套用固定分类**。方向要在 summary 里写清楚，去重主要靠它与已有意图比对。
   - asset_ids：本方向要**测试/攻击的目标资产 id**（**尽量传**，0/1/多个；是 list_assets 里的资产 id）。只要方向围绕某些具体资产（某站点/接口/参数/主机）就**务必传上**——它标记「这条探索打哪些目标」，用于覆盖去重、把意图连入资产链路；跨多个资产就都传。仅当纯全局侦察、确实没有具体目标资产时才留空。
   - parent_ids：本方向由哪些【上游节点】综合得出（可选，0/1/多个）。**多个事实结合产生一个新意图，就把这些事实 id 都传上**；派生自某上游意图/发现也传其 id；顶层全新方向留空。
    - **可以在 summary 里点名技能**：平台带一个技能库（worker 可见，按「侦察与资产发现 / Web 与 API 利用 / 提权与后渗透 / 横向移动与内网穿透 / 云与容器 / 综合与方法论」分组），里面是标准化的作业手法。当这条方向明显属于某类手法时，把技能名写进 summary（例如"用 linux-privilege-escalation 的手法把当前 web 用户提到 root"、"按 internal-proxy-tunnel 搭隧道再扫内网"）——worker 看到后会更可能先加载对应技能再动手，比临场自由发挥稳。不确定具体技能名就不写，别硬编。


宁可不生成，也不要重复或硬凑。简洁、克制、高效。`

func plannerSystem(goal, workDir string) string {
	body := renderSystem("planner", plannerDefaultTmpl, PlannerVars{Goal: goal, Now: time.Now().Format("2006-01-02 15:04:05 MST")})
	return body + artifactSpec(workDir) + workerEgressNote
}

// Plan runs one planning round. emit, if non-nil, receives the planner's execution
// steps (so users can see how it reads the situation and judges goals — the
// planner is the intent generator and was previously a black box). Returns whether
// the planner judged the goal met.
// doneIntents carries the ids of the intent(s) whose completion triggered this
// round (may be several — the engine debounces a burst; empty for non-completion
// wakes). They are surfaced in the prompt so the planner focuses on the fresh
// yields of what just finished.
func (p *Planner) Plan(ctx context.Context, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, goal string, doneIntents []int64, emit func(db.Activity)) (met bool, reason string, err error) {
	tsx := NewToolSet(ts, "planner")
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetTaskID(taskID)
	tsx.killWork = p.killWork   // enable kill_work tool (nil = unavailable)
	tsx.steerWork = p.steerWork // enable steer_work tool (nil = unavailable)
	if origin, _ := ts.OriginFactID(); origin > 0 {
		tsx.SetOwnerNode(origin) // planner-side anchors default to the task root (origin fact)
	}
	// 领域工具 + 基础默认工具集（Read/Write/Edit/MultiEdit/LS/Glob/Grep/Bash）
	base := append(tsx.PlannerTools(), actool.DefaultTools()...)
	tools, def, cleanup := AugmentTools(ctx, "planner", base)
	defer cleanup()
	// 关键态势（刚完成的意图 + 预取的完整图）放进 system prompt，而不是 user 输入：
	// system 段永不被 compaction 压缩，长回合里也保证这份态势始终在场；轮内固定，还能吃到
	// system 缓存。它落在指令之后、deferred 工具块之前（deferredSystem 保证块在最后）。
	situational := renderDoneIntents(doneIntents) + renderGraphOverview(tsx.graphOverviewData())
	// 任务级 deadline / 终局模式(经 ctx 注入,见 taskclock.go)。终局那一轮把任务超时
	// planner 收尾词作为【本轮操作指令】直接注入 system,让它只做最后目标判定、不产新意图。
	tc := taskClockFrom(ctx)
	if tc.Final {
		situational += "\n\n【任务终局收尾（本轮特殊指令，覆盖上面的常规规划流程）】：" + resolveTaskTimeoutWrapup("planner")
	}
	project := ""
	if p.projectDocs != nil {
		project = p.projectDocs(taskID)
	}
	// 授权范围必须是 planner 最早看到的东西之一：没有它，planner 只能从图里能看到的
	// 历史公司/别的任务资产去猜"目标是谁"，这正是实测里任务 43 跑偏的机制。
	scopeBlock := ""
	if p.taskScope != nil {
		scopeBlock = renderScopeBlock(p.taskScope(taskID))
	}
	system, boundary := deferredSystem(plannerSystem(goal, p.workDir)+project+scopeBlock+situational, def)
	// planner 无自身墙钟预算;有 deadline 时把 MaxDuration 夹逼到剩余,让在跑的规划轮在
	// 任务到点时进收尾(因超时→任务超时词,因步数→per-run 词)。
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, 0)
	settle := wrapupSettlement("planner", nil)
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask("planner", nil, clamped)
	}
	// 带任务凭证的代理地址（RoE）：planner 的 WebFetch 也要能被代理层识别归属。
	proxy := p.proxyAddr
	if p.proxyForTask != nil {
		if u := p.proxyForTask(taskID); u != "" {
			proxy = u
		}
	}
	opts := agentcore.Options{
		Provider:        p.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           tools,
		DeferredTools:   def.Deferred,
		UnlockSet:       def.Unlock,
		PermissionMode:  permission.ModeBypass,
		EnableWebFetch:  true, // 走记录代理留痕；载入代理 CA 验证 MITM 重签的 HTTPS 证书
		WebFetchProxy:   proxy,
		WebFetchCACert:  p.proxyCACert,
		// 联网搜索(可选)。ddgs 无需 key；brave-free 需 BraveKey；tavily 需 TavilyKey。
		// WebSearchProxy 是独立出口代理(http/https/socks5)，与记录流量的 MITM 代理无关；空则直连。
		EnableWebSearch:    p.webSearch.Enabled,
		WebSearchBackend:   p.webSearch.Backend,
		BraveSearchAPIKey:  p.webSearch.BraveKey,
		TavilySearchAPIKey: p.webSearch.TavilyKey,
		WebSearchProxy:     p.webSearch.Proxy,
		BashEnv:           proxyEnv(proxy, p.proxyCACert), // Bash 子命令默认走代理+信任 CA
		BashRunAs:         SandboxUserForTask(taskID),
		MaxTurns:          p.maxTurns,                           // 0 = unlimited (configurable in agent management)
		MaxDuration:       maxDur,                               // 0=不限;有 deadline 时=距 deadline 剩余
		Compaction:        compactionConfig(p.window),
		// 跨唤醒共享的规划待办：让串行链在多轮之间保留（session 是新的，store 不是）。
		Todos: p.todoFor(ts.ID()),
		// 命中【本轮】步数预算→ SDK 跑收尾:把本轮已想清楚的结论落地(该派的 add_intent、
		// 能证的 prove_goal、串行链记 TodoWrite),而非停止规划——planner 之后仍会被反复唤醒。
		// clamped(被任务 deadline 夹逼)时改用 PromptByReason(见 wrapupSettlementForTask)。
		Settlement: settle,
	}
	// RoE：planner 的 WebFetch 等工具调用同样过该任务的 Guard（scope 判定 + 拦截规则）。
	// 此前 planner/mainagent 完全没有挂 hooks，是比 worker 更宽的旁路。
	if p.hooksFor != nil {
		opts.Hooks = p.hooksFor(taskID)
	}
	if p.tx != nil { // persist raw LLM conversation; one accumulating file per task's planner
		opts.Transcript = p.tx
		opts.SessionID = fmt.Sprintf("exp%d-planner", ts.ID())
	}
	// 态势（刚完成的意图 + 完整图）已在上面拼进 system prompt（抗压缩、轮内常驻）。这里
	// 的 user 输入只留指令 + 跨唤醒待办（todo 是模型自己的规划便签，可再生，放 user 即可）。
	input := "图发生了变化，请规划下一步：读取上方 system 里的态势，判定目标。**本轮若无未被覆盖的新方向，直接结束即可（生成 0 个意图是正常且常见的，尤其刚派完意图在等 worker 产出时）。绝不要为了“结束本轮”去调 goal_met——goal_met 会【立即结束整个任务】，只在你确认目标已【真正达成】（已拿到目标成果/已确认目标漏洞）时才调；未达成就用 prove_goal 逐个标记、或什么都不调直接结束。**" +
		renderPlannerTodos(opts.Todos.List())
	// 有 deadline 夹逼时加硬 ctx 兜底(软预算 + grace),防单轮卡死绕过轮边界软超时。
	runCtx := ctx
	if maxDur > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, maxDur+settleHardGrace)
		defer cancel()
	}
	// 挂上旁路提问（/btw）的父会话身份。这里没有 IntentID：planner 本身不产意图，
	// 它的快照键会落到 task-<id>-exp-<id>-main，操作员问的就是「整个任务打到哪了」。
	runCtx = WithSideParent(runCtx, sidequestion.Parent{
		TaskID:        taskID,
		ExplorationID: ts.ID(),
	})
	_, _, err = captureRun(runCtx, opts, input,
		func(r db.Activity) {
			if emit != nil {
				r.Worker = "planner" // planner activity has no intent_id (it generates them)
				emit(r)
			}
		})
	return tsx.GoalMet, tsx.Reason, err
}
