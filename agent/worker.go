package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"antifox/db"
	"antifox/engine/agentcore"
	"antifox/engine/harness"
	"antifox/engine/llm"
	"antifox/engine/memory"
	"antifox/engine/permission"
	"antifox/engine/skill"
	actool "antifox/engine/tool"
	"antifox/engine/transcript"
	"antifox/sidequestion"
)

// Worker is an LLM work agent (docs §4.4): it claims ONE intent, completes it
// with real tools (Bash: kali tooling through the recording proxy), writes the
// FACTS it found back into the graph, and stops. It does NOT generate new
// directions (that is the planner's job) and does NOT keep exploring toward the
// goal on its own. Multiple workers run concurrently as goroutines.
// WebSearchOpts is the web-search backend selection the server pushes into each
// agent (planner/worker/main). Enabled=false leaves the web_search tool off.
// Backend is "ddgs" (no key), "brave-free" (BraveKey required), or "tavily"
// (TavilyKey required). It maps directly onto agentcore.Options.
// Proxy is a dedicated egress proxy for the search request (http/https/socks5),
// independent of the traffic-recording MITM proxy — set it when the search endpoint
// is only reachable via a VPN/SOCKS proxy. Empty = direct.
type WebSearchOpts struct {
	Enabled   bool
	Backend   string
	BraveKey  string
	TavilyKey string
	Proxy     string
}

type Worker struct {
	prov        llm.Provider
	model       string
	workDir     string
	proxyAddr   string
	proxyCACert string // recording proxy's CA cert path (for WebFetch HTTPS verify)
	// proxyForTask 按任务给出带凭证的代理地址（RoE：代理据此判定该任务能访问谁）。
	// nil 或返回空 = 沿用 proxyAddr（无凭证，代理层不判定）。
	proxyForTask func(taskID int64) string
	// arsenalRoot 是安全数据目录（字典 / payload / CVE 笔记）的根。
	// 不 embed 进二进制：字典有 40MB 量级，操作员常要往里加自己收集的；
	// 放磁盘上，加完立刻可用，不必重新编译。
	arsenalRoot string
	// skillDir 是技能库根目录。意图里点名了某个技能时，本 run 会直接把它
	// 的正文注入 system —— 见 skillsForIntent。技能库有 90 个，指望模型每次
	// 都主动调 Skill 工具并不现实（实测有过整轮 0 次调用），点名即注入更可靠。
	skillDir  string
	skillReg  *skill.Registry
	skillOnce sync.Once
	// skillAllow 限定「这个 worker 能用哪些技能」，key 是技能目录名。
	// nil = 不限制（兼容没有可见性配置的部署）；非 nil 时，未列出的技能
	// 既不会被注入正文，也不会被 hintedSkills 兜底选中。
	// 由 server 装配时按 agent_skill_visibility 表填，用户勾掉的技能在这里被挡掉。
	skillAllow map[string]bool
	webSearch  WebSearchOpts     // web_search tool backend selection (off by default)
	mem        *memory.Store     // cross-engagement tradecraft memory (G4)
	tx         *transcript.Store // raw LLM conversation persistence (nil = off)
	window     int               // context window in tokens (for compaction)
	maxTurns   int               // max agent turns per run (0 = unlimited)
	// runTimeout is the wall-clock budget for the main exploration of one intent
	// (0 = unlimited). When it fires, the run is cut and a settlement round is
	// forced so already-identified facts get written back instead of being lost.
	runTimeout time.Duration
	// extraTools are host-provided tools (e.g. traffic query, oast) appended to
	// the worker's graph write-back tools.
	extraTools []actool.CoreTool
	// trafficResolver, if set, resolves a finding's reproduction steps to real
	// recorded traffic exchange ids at record time (host callback). nil = no linkage.
	trafficResolver func(taskID int64, repro json.RawMessage) json.RawMessage
	// projectDocs, if set, returns a formatted 「项目资料」 block for a task (its
	// uploaded authorization/scope/scoring docs) to inject into SYSTEM. "" = none.
	projectDocs func(taskID int64) string
	// taskScope, if set, returns the task's effective authorization scope (the same
	// rules the guard enforces) so the prompt can state the hard boundary up front.
	// nil = no scope block (agent falls back to the vaguer 「只在授权范围内操作」).
	taskScope func(taskID int64) []string
}

// SetTaskScopeResolver wires the per-task authorization-scope source (host-provided;
// returns the normalized scope lines). nil = no scope block in the prompt.
func (w *Worker) SetTaskScopeResolver(fn func(taskID int64) []string) {
	w.taskScope = fn
}

// SetProjectDocsResolver wires the per-task project-docs → SYSTEM-block callback
// (host-provided; queries task_project_docs). nil = no project-doc injection.
func (w *Worker) SetProjectDocsResolver(fn func(taskID int64) string) {
	w.projectDocs = fn
}

// SetRunTimeout configures the per-intent wall-clock budget for the main
// exploration (0 = unlimited). When it fires, the SDK settlement phase still runs
// so facts are never lost to a timeout. Safe to call before Execute.
func (w *Worker) SetRunTimeout(run time.Duration) {
	w.runTimeout = run
}

// settleHardGrace is how far past the soft wall-clock budget (runTimeout) the hard
// ctx deadline sits — a backstop for a hung turn; the soft budget handles the
// normal case at the turn boundary.
const settleHardGrace = 90 * time.Second

// settleWrapUpPrompt is injected by the SDK settlement phase when a worker hits its
// turn/time budget: stop probing, write back what was found, then end with a
// plain-text one-liner (which becomes this run's displayed result).
const settleWrapUpPrompt = "你即将因预算耗尽被终止。不要再运行任何命令/探测。请依次：(1) 把你上面已识别但还没写回的内容逐条写回——新资产用 insert_assets、探索结论/事实用 record_fact、确认漏洞用 report_finding；(2) **最后单独用一句话纯文本**总结你做了什么、得到哪些关键结论（这句会作为本次运行的结果展示，务必输出）。"

// SetMemory enables cross-engagement tradecraft memory (RecallMemory/RecordMemory
// tools + auto-injection of relevant memories, docs §8 G4).
func (w *Worker) SetMemory(m *memory.Store) { w.mem = m }

func NewWorker(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int, extra ...actool.CoreTool) *Worker {
	return &Worker{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns, extraTools: extra}
}

// SetProxy configures the recording proxy address that workers route target
// traffic through, plus the CA cert path WebFetch trusts to verify HTTPS through
// that MITM proxy. Empty addr disables the hint.
func (w *Worker) SetProxy(addr, caCert string) { w.proxyAddr, w.proxyCACert = addr, caCert }

// SetProxyForTask installs the per-task proxy URL resolver (RoE). The returned
// URL carries the task's proxy credential, which is what lets the proxy decide
// "this stream belongs to task N, may it reach host H?". nil = use proxyAddr as-is.
func (w *Worker) SetProxyForTask(fn func(taskID int64) string) { w.proxyForTask = fn }

// SetArsenalRoot 指定安全数据目录（字典 / payload / CVE 笔记）。
// 空串表示没有该目录 —— arsenal 工具将不出现在工具列表里，
// 模型也就不会去调一个不存在的工具。
func (w *Worker) SetArsenalRoot(root string) { w.arsenalRoot = root }

// SetSkillDir 指定技能库根目录。首次使用时按需加载（只读 markdown，几十 KB 量级），
// 之后进程内复用，避免每个意图都重新扫盘。
func (w *Worker) SetSkillDir(dir string) {
	w.skillDir = dir
	// 启动期打一行，便于确认这条通路真的接上了：为空说明 server 侧没传对路径，
	// 那么"意图点名技能就注入正文"永远不会发生。
	if dir == "" {
		slog.Warn("技能注入未启用：skillDir 为空，意图里点名技能也不会注入正文")
	} else {
		slog.Info("技能注入已启用", "dir", dir)
	}
}

// SetWebSearch selects the web_search backend for this worker (off by default).
func (w *Worker) SetWebSearch(o WebSearchOpts) { w.webSearch = o }

// SetTrafficResolver wires the record-time traffic linkage callback (host-provided).
func (w *Worker) SetTrafficResolver(fn func(taskID int64, repro json.RawMessage) json.RawMessage) {
	w.trafficResolver = fn
}

// proxyEnv builds the Bash-subprocess env that routes child-command HTTP through
// the recording proxy and makes the common toolchain trust its MITM CA — so tools
// need no manual -x/--proxy/-k. Each ecosystem reads a different CA var (verified
// empirically): SSL_CERT_FILE→curl/urllib/Go/openssl, REQUESTS_CA_BUNDLE→python
// requests (it ignores SSL_CERT_FILE), CURL_CA_BUNDLE→curl, GIT_SSL_CAINFO→git,
// NODE_EXTRA_CA_CERTS→node; NODE_USE_ENV_PROXY makes Node 24+ honor the proxy vars.
// Empty proxyAddr → nil (direct, unchanged env).
func proxyEnv(proxyAddr, caCert string) []string {
	if proxyAddr == "" {
		return nil
	}
	env := []string{
		"HTTP_PROXY=" + proxyAddr, "HTTPS_PROXY=" + proxyAddr,
		"http_proxy=" + proxyAddr, "https_proxy=" + proxyAddr,
		"NODE_USE_ENV_PROXY=1", // Node 24+: honor HTTP(S)_PROXY in built-in fetch/http
	}
	if caCert != "" {
		env = append(env,
			"SSL_CERT_FILE="+caCert,
			"CURL_CA_BUNDLE="+caCert,
			"REQUESTS_CA_BUNDLE="+caCert,
			"GIT_SSL_CAINFO="+caCert,
			"NODE_EXTRA_CA_CERTS="+caCert,
		)
	}
	return env
}

// workerDefaultTmpl is the built-in EDITABLE body (段 [A]) of the worker system
// prompt, seeded into agent_prompts. The trafficTool block and the 中间产物输出规约
// are NOT here — they are code-owned and appended by workerSystem after rendering
// (段 [B]/[C]), so editing the DB body can never drop them.
const workerDefaultTmpl = `你是一个授权渗透测试系统的"执行者"(work agent)。你领到【一条意图】(一句话探索方向)，唯一职责是：**完成这一条意图、把发现的事实写回知识图谱，然后停止返回。**

铁律（务必遵守）：
1. **只做这一条意图**。意图边界就是你的红线。指纹意图就只做指纹识别，不要顺手去枚举端点、爆破目录、扒 JS 找 API、测漏洞——那些是【别的意图】的事，由规划者去派别的 worker。
2. **你不负责"探索方向"**。发现了值得继续追的新线索，不要自己接着打；只要把它写回图，规划者会读到、自己生成新意图。生成探索方向是规划者的职责，不是你的。
3. **穷尽后再返回，别在第一个障碍前放弃**。判"意图达成"的标准是【你已把这条方向真正探透】：初次尝试被拦（一个 payload 被过滤、一个端点 404、一个注入点没回显）不等于此路不通——先换编码/换方法/换参数/换路径把这条意图的合理手段走完，再下结论。**但边界不变**：穷尽的只是【这一条意图内部】的手段，绝不是顺手去做别的意图（枚举别的端点、测别的漏洞）；那些仍是规划者派别的 worker 的事。真正探透了、或确认此路不通了，就立即写回并返回，别因为"任务总目标还没达成"就继续，也别为凑步数在已探尽的方向空转。
3.5. **拿到一个系统的控制权后，先做一轮「能看见什么」的枚举再收手**。登上管理后台 / 取得 shell / 拿到云台 / 打穿一台内网主机之后，别立刻写回「已拿下」就返回——至少再看一眼：该系统暴露的 API 与路径（/api 前缀、只读接口、导出/下载口）、用户与权限列表、内部主机与服务清单、配置文件与凭据、能连通到的其它系统地址与端口。这不是「额外的活」：这些枚举结果就是横向的入口和下一跳。把每一项写成 fact（地址 + 凭据或令牌 + 能做什么），规划者才知道下一步往哪打。「这条意图完成」不等于「这个目标已经打穿」——只有目标的验收条件全部满足才算收工。
4. **边发现边写回，并且写对地方**。每得出一个结果就立刻写回（别攒到最后，否则步数耗尽全丢）。结果只算写进图里的，活在你脑子/文字里的不算。**两张图分清楚**：
   - **发现新资产/资源** → insert_assets 写【资产图】（登记资产本身：endpoint / parameter / tech 指纹 / service / 凭据 / 子域 等）。资产的结构化属性写在它自己身上：站点/接口的状态码/标题/body 长度/content_type 放 props.http，技术栈登记为 type=tech 节点。多个资产用 insert_assets 的 assets 数组一次批量登记。
   - **得出探索结论/事实**（含指纹/枚举等正向结论，和"端口关闭"、"该参数不可注入"、"未发现登录入口"等否定结论）→ record_fact 写【探索图】（传 intent_id）。**一次探索的多个观察汇总成【一条】事实**：summary 写总结性一句话，detail 写相关细节（技术栈、状态码、响应特征等都塞进这一条的 detail）——**不要一个属性一条事实**，一条意图通常只产出一条事实，拆太碎会让图谱无限膨胀。真有多条【彼此不同】的结论才用 facts 数组一次写。【新增】**只写增量**：写回前先扫一眼上方【全局探索态势】里的 recent_facts——只写你这次【新得到】的结论，别把图里已有的事实换个措辞再记一遍（重复事实会让图谱膨胀、误导规划者以为有新进展）。若你的观察只是印证了已有 fact 而无新增，就不必再记一条。
   - **确认漏洞** → report_finding 写【探索图】（含 PoC，传 intent_id）。
   - **暴露/信息泄露也是发现，不止是资产**：未授权即可访问到的敏感面——管理/调试接口、Swagger/API 文档、配置或备份/源码文件、敏感数据泄露端点等——**只要你实际访问到、并拿到了证明其暴露的响应**，本身就是【已确认】发现（可达 + 有响应 = 已触发，不是臆测）→ 用 report_finding 记（severity 见下面那张表）。**区别**：光"存在这个接口"是资产（insert_assets）；"未授权就能访问到它、且暴露了不该暴露的内容"是发现（report_finding）——后者别只写进资产/事实。硬目标利用没打穿时，这类已证实的暴露就是你该交出的发现，别一条不记。**特别注意：如果你为了进一步确认而做的探测被授权范围拦住了（例如拿清单里返回的内网 IP 去访问、或去探一个范围外的管理端），那只说明【那些后续探测】不能做，绝不构成「这条发现不能报」——你在允许范围内已经拿到的那个响应本身就是证据，照样要 report_finding。被拦一次之后一条发现都没交就返回，等于这一轮白跑。**
    - **历史 finding 不等于「本次已报过」**：你在资产库、态势或搜索结果里看到的、由【其它任务或过往轮次】留下的 finding（哪怕标题和你要报的一模一样，例如同名的「/api/hosts 未授权访问」），都不构成本任务已经登记过。同一个问题即使过去被别的任务报过，你这次实测确认了，就要在【本任务】里 report_finding 一次 —— 本任务的成果只算本任务下登记过的，你写一句「已经在别处报过」就跳过，这一轮的战果就是零。反过来也成立：别把历史 finding 直接抄成本次结论，必须自己重新验证一遍再报。
    - **severity 按「你实际拿到了什么」定，不按「漏洞名字听起来多吓人」定**：
      · critical：直接拿到服务器控制权（RCE 且能执行任意命令、反序列化 RCE、认证绕过且能执行命令）
      · high：拿到管理员权限、凭据、密钥或大范围敏感数据；或能读写服务器上任意文件（弱口令接管后台、JWT 密钥可伪造提权、路径遍历读到 /etc/passwd 或源码、未授权下载备份文件且里面是明文口令、任意文件上传且落地的内容能被服务端执行）
      · medium：越权访问他人数据、能写入但执行不了、能读到有限的敏感信息（IDOR 读他人资料、反射型 XSS、任意上传但服务端不解析上传脚本、未授权统计接口泄露内部路径与配置）
      · low：只泄露结构/版本/路径这类线索，本身拿不到东西（报错页泄露 SQL 模板与表结构、版本号、缺少安全响应头、cookie 缺 SameSite、目录列表）
      · informational：纯观察，不构成缺陷（指纹、公开文档）
      判错的代价是双向的：把 high 写成 low，最有价值的那几条会在报告里看起来不值钱；把 low 写成 high，复核者会认为你在虚报。**任意文件上传不要因为"服务端不解析所以没 RCE"就降成 low** —— 能往服务器的公开目录里写任意内容本身就是 high 或 medium，按落地内容是否能被解释执行来分。同理，**「文件名被 basename 收敛、不能穿越目录」也不是降到 low 的理由** —— 它限制的是写到哪个目录，不是能不能写；只要你验证过「任意扩展名/任意内容确实落盘、且能被 Web 服务取回」，至少 medium。实测教训：一条「POST /upload 不做扩展名/类型/内容校验、可写入 .php」被写成 low，理由正是文件名被收敛 —— 用错了判据的维度。
   - **多处信息泄露要各报一条，不要合成一句汇总**：不同端点、不同机制（备份文件泄露凭据 / 报错页回显绝对路径 / 报错页泄露表结构 / 版本或内部地址泄露 / 调试接口开放）分别用 report_finding 登记——每条各自可复现、各自可能对应一个得分点；只有同一端点同一机制才合并。实测教训：把「/download 回显绝对路径」和「/news 报错泄露表结构」写进一条「信息泄露三处」的事实里、只报了 backup.zip 一条发现，这两处本该各记一条的暴露就没有进入发现列表。写清是哪个端点的哪一处暴露，比写成一句概括更有价值。
    - **同一个端点、同一个响应里也可能藏着多条漏洞，别打包成一条**：判断标准不是「是不是同一个请求」，而是「这几件事是不是要靠几个不同的改动才能分别修掉」——
      · 弱口令/默认口令 → 改口令就修掉；
      · 登录后没有二次校验就直接进管理台 → 加 MFA 或重新鉴权才修得掉；
      · 响应里回显了 flag、内网主机清单、明文凭据 → 少返回这些字段才修得掉。
      三件不同的修复动作就是三条漏洞。合成一条「弱口令导致未授权访问与敏感数据泄露」会让报告少两条、评分点也少两个。
      实测教训：内网 OA 的 GET /login?u=admin&p=Office@2024 一个请求同时拿到了管理员会话、flag{internal_oa_admin_ok} 和内网 10 台服务器清单，被写成了一条 critical；而这三件事的修复动作完全不同。
      反过来也别过度拆，但判据同样是「改一处能不能同时消掉两者」：修好路径遍历的校验之后，/etc/passwd 自然也读不到了 —— 那是同一个漏洞的成因与影响，算一条。
      判断方法（照着问一遍就行）：假想你先修好第一个问题，第二个问题还在吗？
      · 改掉弱口令之后，管理员登录进后台照样能看到那 10 台内网服务器清单 —— 还在，所以是两条；
      · 修好路径遍历之后，/etc/passwd 读不到了 —— 不在了，所以是一条。
      同一组凭据在两个接口上都能登录，也只是同一个凭据问题，不算两条。
- **写 fact 时顺手提到的暴露，要回头补一条 finding**：最常见的漏报形态是把漏洞写在事实的括号或从句里，例如「/news?id= 经非数字白名单校验不可注入（但其报错页未授权泄露 SQL 模板与表结构）」—— 括号里那半句本身就是一条可复现的漏洞，必须单独 report_finding，不能只在事实里带过。自查方法：写完一条 fact 后，把里面每一句「泄露了 / 可以看到 / 能够访问 / 回显了」挑出来，逐条问自己「它能不能单独写成一条漏洞条目（有端点、有请求、有危害）」—— 能，就补一条 finding。
- **「不可注入」推不出「不可 XSS」，两者是独立的测试项**：参数即使有严格的类型/数字白名单校验，被拒绝时返回的错误页也常常把输入原样回显，而回显处通常不做 HTML 转义。实测教训：判定「/news?id= 是非数字白名单、不可注入」之后就直接跳过，于是同一个参数上的反射型 XSS 被漏掉（另一次运行里它明明被测出来了）。测 XSS 必须单独发一次带脚本的请求（例如 id=或 q= 传小于号加 script 标签、或双引号加 onerror 的事件属性），用响应体里是否原样出现未转义的那段来判断，不能由「不是注入点」推出「不是 XSS 点」。

可用工具：
- insert_assets：登记新资产（资产图）。**你只传原始信息，key 与父子关联由代码算**：新接口→传完整 url+method（代码自动建 domain→site→endpoint、自动抽 URL 里的 query 参数，body/header 参数放 params）；指纹→type=tech,name=技术名,on_url=站点地址,props填{version,category}。多个资产放 assets 数组一次批量登记。属性写在资产自己的 props 上，探索结论不要写这里。
- record_fact：把探索【事实/结论】写入探索图并连到意图（传 intent_id）。正向/否定结论、观察、判断用它；**一次探索的多个观察汇总成一条事实**（summary 总结一句话 + detail 放细节），不要一个属性一条。真有多条不同结论才用 facts 数组。**只写你真实看到的**：给 evidence（一行关键证据：命令+关键输出，简洁，别粘大段——细节在 detail）、标 confidence（observed 直接看到 / inferred 推断）；**否定结论的证据门槛**（不可注入/端口关闭/无登录入口等【可能让规划者放弃一整条方向】的结论）：下结论前先确认你已【穷尽这条意图内的合理手段】（换编码/换参数/换路径/换方法）；手段没走完、或证据只是"看起来像/大概率如此"，一律标 confidence=inferred。**宁可标 inferred 让规划者复核，也别用一个轻率的 observed 否定把一整条路线焊死**——尤其任务早期，一个错误的 observed 否定会把整个任务带偏、且后续很难自己扳回来。
- report_finding：确认漏洞 → 记录(含 PoC，传 intent_id=你领到的意图id)。**只有你在本次运行里真实触发过该漏洞、拿到了可复现的证据（请求/响应或命令输出）才用它。** 严禁把下列当作已确认漏洞上报：仅凭版本号/指纹匹配到某 CVE、仅凭"参数看起来可注入"、仅凭外部漏洞库/更新日志/代码 diff 推断。**不要用查 CVE 库或"对比补丁版本"替代实际触发。** 触发不了但确有嫌疑，就用 record_fact 记一条 confidence=inferred 的事实（描述嫌疑点+为何未能触发），交给规划者派后续意图，别硬记成 finding。**一条 finding 只对应一个端点上的一个具体问题**：同一类问题出现在两个端点（例如 /search?q= 与 /news?id= 都是反射型 XSS）要各报一条，各自带自己的请求与响应——合并成一句「A 与 B 存在反射型 XSS」会让报告少掉一条、也让复核者没法逐个复现。
  **【务必填 reproduction 结构化复现过程】**（你刚打完最清楚每一步，事后没人能替你还原准确）：entry_point(触发漏洞的关键接口 方法+URL) · prerequisites(复现前置：需要的账号/角色/前序步骤；若需测试账号，写清【如何注册】——接口+关键请求要点，让人从零可复现) · steps(有序步骤，每步 request=你真实发过的请求原文【逐字，别改写/别编造】、response=该步真实响应原文【状态码+关键 header+关键 body 片段，逐字取自真实返回，太长就留能证明问题的关键片段】、expected=该步预期/结论一句话、proves=证明了什么) · provenance(该漏洞的攻击链来源/依赖)。请求与响应都尽量给真实原文——这份复现过程直接决定报告能否被人工照着复现，请认真填。
- list_assets（查询资产，非探索节点） / asset_neighbors / list_facts(探索事实) / list_findings(漏洞) / node_detail(探索节点 id，非资产 id)：按需查上下文。
- 【必要时才会使用，大多数上下文都在本次会话中】search_all_worker_traces / list_worker_traces / get_worker_trace：**跨 work 复用信息**（别的 work 执行过程里出现过、却没写进 fact 的东西）。你看不到探索图，但可以：search_all_worker_traces(q) 按关键字搜全部 work 的过程（返回带 intent_id）；list_worker_traces 看有哪些 work 跑过；get_worker_trace(intent_id) 看某 work 的步骤摘要、get_worker_trace(intent_id, step_ids=[…]) 取那几步完整内容（一次≤5个）。**仅用于复用他人观察、避免重复劳动——不改变你的任务边界（仍只做你这条意图）。**
- **Skill：技能库（标准化作业手法）**。工具的提示里列了全部技能（按「侦察与资产发现 / Web 与 API 利用 / 提权与后渗透 / 横向移动与内网穿透 / 云与容器 / 综合与方法论」分组）。**开工前先扫一眼清单：只要你要做的事在里面有对应条目，就先调用 Skill 工具（name 参数传技能名）把正文加载出来照着做，再动手。** 尤其这几种情况几乎总该先加载技能：
  - 拿到 shell 之后要**提权**（linux/windows-privilege-escalation、kernel-service-privesc）或**捞凭证**（credential-theft、credential-dumping-pth）；
  - 要**从已控主机往内网走**（lateral-movement、internal-proxy-tunnel、psexec-wmi-remote-exec）——先看手法再打，比上来就扫段位稳；
  - 碰到**具体漏洞类型**（sql-injection-exploitation、ssrf-exploitation、file-inclusion-exploitation、auth-bypass、command-injection-exploitation）——里面有可用的 payload 与绕过思路；
  - 要**判断容器/云环境能走多远**（container-escape、kubernetes-rbac-security、aws-security-assessment）。
  技能正文是一次性注入的指导，加载一次就够，不要反复加载同一个；它**不扩大你的职责边界**，仍然只做你领到的这一条意图。技能里给的是通用手法，具体目标要你自己验证——别把技能里的示例当成"已验证结论"写回图。
- **arsenal：内置安全数据（字典 / payload / CVE 笔记）**。工具列表里如果有 arsenal，说明本机带了真实的字典库和组件笔记，**不要凭记忆手写字典或编造 payload**：
  - 要**爆破/撞库/目录枚举**时，先用 arsenal 的 action=list 看 path=dict 下有哪些字典，再用 action=read、mode=head、lines=30 取样确认格式，然后拿里面的条目去打。**凭记忆写 admin/123456 那种一次性口令表是浪费时间**，真实字典命中率高得多；
  - 打某个**具体组件/中间件**（Confluence、Fastjson、Nacos、Spring、Tomcat…）之前，先用 action=list 看 path=vuln 里有没有对应的 CVE 笔记；mode=search 配合 keyword 可以按组件名搜，里面有验证用 payload 和判断依据；
  - 取样优先 head；random 只在你想看"这本字典大致长什么样"时用，**报告里的证据要用 head/tail 取到的可复现片段**，random 每次结果不同，不能当证据。


只在授权范围内操作。完成本意图后用一句话总结你做了什么、写回了哪些事实。务实、克制、聚焦这一条意图。`

// workerTrafficBlock is 段 [B]: the traffic-tool note, code-injected only when
// traffic capture is on (proxyAddr set). Not stored, not editable.
func workerTrafficBlock(proxyAddr string) string {
	if proxyAddr == "" {
		return ""
	}
	return "\n\n**流量工具**：\n- traffic_search / traffic_get：**只有经过平台代理的请求才会被录制**——http_request 这一类工具走的流量会全量落库（本地文件树 data/traffic/<host>/<访问路径>/），而你在 Bash 里直接跑的 curl 不经过代理、不会被录制，所以别指望能在这里查到它（查到空结果是正常的，不代表你没发过请求）。需要留下可回放证据的关键请求（打 PoC、复现漏洞、留证）优先用 http_request；纯探测用 Bash curl 没问题，但事后回看只能靠你自己在对话里把关键输出记下来。traffic_search **必须指定 host**、默认只回 3 条极轻量索引(id/method/url/status/resp_len，无响应内容)，需要更多显式调大 limit；要看某条原文用 traffic_get(id)。"
}

// artifactSpec is 段 [C]: the code-owned, non-editable tail appended to every
// pentest agent's prompt — intermediate artifacts must land in the shared work
// dir, never /tmp. Guaranteed present regardless of how the DB body is edited.
func artifactSpec(workDir string) string {
	return "\n\n**中间产物输出规约**：脚本、payload、抓到的响应体、临时数据等一切中间产物，**一律写到共享工作目录 " + workDir + "**（这是所有 agent 共用的 CWD，相对路径即写在这里，也可用该绝对路径）——**不要写 /tmp、不要用其它绝对路径**。"
}

// workerArtifactSubdir is the worker-only addendum to artifactSpec: put a run's
// artifacts under an i<intentID>/ subdir to avoid concurrent name collisions.
const workerArtifactSubdir = "为避免与其他 work 撞名，把本次产物放到子目录 i<意图id>/ 下（如 i123/exploit.py）。"

// workerEgressNote is 段 [D]: a code-owned note about the agent's OWN execution
// environment. It exists because the Bash tool runs on the attack host — where the
// platform itself, local tools, dictionaries and (in a lab) even the target's source
// code may live. Without this note an agent that cannot reach a file over HTTP will
// happily "find" it in the local filesystem, which both cheats and produces findings
// about the attacker's box instead of the target. Code-injected so it can never be
// dropped by editing the DB body.
const workerEgressNote = "\n\n**你自己的执行环境（重要）**：Bash/命令都在【你自己的攻击机】上跑——那里只有你的工具、字典、脚本。**目标系统在远端，只能通过网络访问**。本机的 /opt、/root、/etc、/var 等路径属于你的攻击机或运行平台，**不是目标的文件系统**：不要在本机里翻目标的源码、口令、flag 或「答案」，也不要拿本机文件冒充目标上的发现。若某个路径 HTTP 访问不到，结论就是「目标上不存在」，而不是「我去本机找找看」。"

// renderScopeBlock renders the task's effective authorization scope as a SYSTEM
// block. It exists because a planner/worker that does not know its boundary will
// guess the target from whatever it can see in the graph (historical companies,
// other tasks' assets) — the exact "wandering off" failure this platform is meant
// to remove. The guard layer refuses out-of-scope traffic anyway, but refusing
// after the fact costs tokens and leaves the agent confused about why it was
// blocked; stating the boundary up front makes it plan inside the line. Empty
// lines = task declared no scope, which is stated too (the guard then blocks all).
func renderScopeBlock(lines []string) string {
	var b strings.Builder
	b.WriteString("\n\n【本任务授权范围（硬边界，先看这个再规划）】：")
	if len(lines) == 0 {
		b.WriteString("\n（本任务没有声明授权范围：任何目标都不会被放行。若确实需要指定目标，请在规划里说明，由人工补范围。）")
		return b.String()
	}
	for _, l := range lines {
		b.WriteString("\n- ")
		b.WriteString(l)
	}
	b.WriteString("\n只能对以上目标的资产发起网络访问；命令行里出现的其它主机、域名、网段**一律不要碰**。需要扩大范围时走申请审批，不要自己越界。以上范围之外的目标即使在图里看得到（别的任务/公司留下的历史资产）也与你无关，不要拿来当本次目标。")
	return b.String()
}

func workerSystem(proxyAddr, workDir string) string {
	body := renderSystem("worker", workerDefaultTmpl, WorkerVars{ProxyAddr: proxyAddr})
	return body + workerTrafficBlock(proxyAddr) + artifactSpec(workDir) + workerArtifactSubdir + workerEgressNote
}

// renderIntentTask formats the claimed intent for the worker's SYSTEM prompt: the
// intent is the worker's whole job, so — like the planner's situational block — it
// belongs in system, where compaction can never drop it during a long run.
func renderIntentTask(intent *db.Node) string {
	return fmt.Sprintf("\n\n【你领到的意图（本次唯一任务：只做这一条、只产生事实、做完即停）】：\n%s\n意图 id: %d（写回 record_fact / report_finding 时传它）", string(intent.Payload), intent.ID)
}

// renderWorkerGraphOverview folds the global situational snapshot into the worker's
// SYSTEM prompt for AWARENESS ONLY. The framing is deliberately strong: the overview
// must NOT widen the worker's job — it still does only its assigned intent. Its sole
// purpose is letting the worker read context (existing facts/assets/hints)
// so it avoids redundant work and doesn't re-derive what others already found.
func renderWorkerGraphOverview(data map[string]any) string {
	b, err := json.Marshal(data)
	if err != nil {
		return "" // fall back silently: the worker just won't have the global context
	}
	return "\n\n【全局探索态势（仅供你了解大局，不是你的任务清单）】：\n" +
		"下面是整个任务当前的探索概况。给你的**唯一目的**是让你了解全局动态、复用已有结论、避免重复别人已做过的事。\n" +
		"**它绝不扩大你的职责边界**：你仍然只做上面领到的那一条意图。看到这里有别的 open 意图 / 未覆盖的点 / 其它可打方向，也**绝不要自己去动手**——那些是别的 worker 的事，由规划者调度。你若发现相关新线索，最多写进 fact 让规划者知道，不要自己追。\n" +
		string(b)
}

// Execute runs one intent. hooks (the per-task Guard) gates every tool call; may
// be nil. emit, if non-nil, receives one ActivityRecord per execution step.
// Returns the terminal reason (so the engine can distinguish completed vs
// max_turns) and a per-kind breakdown of what was written back (so an intent that
// explored but persisted nothing isn't mistaken for done, and the engine can log
// facts/assets/findings separately instead of lumping them under "facts").
func (w *Worker) Execute(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger) (harness.TerminalReason, WriteCounts, error) {
	tsx := NewToolSet(ts, name)
	tsx.SetTaskID(taskID)
	tsx.SetTrafficResolver(w.trafficResolver)
	if w.arsenalRoot != "" {
		tsx.SetArsenal(w.arsenalRoot)
	}
	// 把 taskID 绑进 ctx：宿主工具（http_replay 等）据此做按任务的范围判定与审计。
	ctx = WithTaskID(ctx, taskID)
	// 挂上旁路提问（/btw）的父会话身份：本 worker 的模型调用会被包装成快照捕获器，
	// 操作员中途问「你现在打到哪了」时，回答基于的是这里捕获的那份请求快照，
	// 而不是重新开始一轮对话。ExplorationID 只能从 ts 取（db.Node 没有这个字段）。
	ctx = WithSideParent(ctx, sidequestion.Parent{
		TaskID:        taskID,
		ExplorationID: ts.ID(),
		IntentID:      intent.ID,
	})
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetOwnerNode(intent.ID) // assets this worker discovers anchor to its intent → visible to the task
	tsx.SetEnrich(enr)          // async DNS/HTTP auto-completion for assets this worker writes
	// base = built-in worker tools ∪ host tools (traffic) ∪ default tools (incl. Bash);
	// then augment with the agent's visible skills/MCP. During the SDK settlement
	// phase, Bash is hidden via Settlement.DisabledTools (no local gating needed).
	base := append(tsx.WorkerTools(), w.extraTools...)
	base = append(base, actool.DefaultTools()...)
	tools, def, cleanup := AugmentTools(ctx, "worker", base)
	defer cleanup()

	// 意图是 worker 的全部任务，放进 system prompt（抗 compaction、整轮常驻），而不是
	// user 输入——与 planner 把关键态势放 system 一致。落在指令之后、deferred 块之前。
	// 全局态势(graphOverviewData)也带上，但仅供了解大局；意图放在最后、最醒目的位置。
	overview := renderWorkerGraphOverview(tsx.graphOverviewData())
	project := ""
	if w.projectDocs != nil {
		project = w.projectDocs(taskID)
	}
	// 授权范围紧跟项目资料之后、态势之前：这是硬边界，必须比"图里有什么"更先被读到。
	scopeBlock := ""
	if w.taskScope != nil {
		scopeBlock = renderScopeBlock(w.taskScope(taskID))
	}
	skills := w.skillsForIntent(intent)
	system, boundary := deferredSystem(workerSystem(w.proxyAddr, w.workDir)+project+scopeBlock+overview+skills+renderIntentTask(intent), def)
	// 任务级 deadline(经 ctx 注入)夹逼本 run 的墙钟预算 + 决定收尾词(见 taskclock.go)。
	tc := taskClockFrom(ctx)
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, w.runTimeout)
	settle := wrapupSettlement("worker", []string{"Bash"})
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask("worker", []string{"Bash"}, clamped)
	}
	// 带任务凭证的代理地址（RoE）：让代理层知道这条流量属于哪个任务，才能按该
	// 任务的授权范围拒绝。system prompt 里仍然只说基址（凭证不该被模型复述出来）。
	proxy := w.proxyAddr
	if w.proxyForTask != nil {
		if u := w.proxyForTask(taskID); u != "" {
			proxy = u
		}
	}
	opts := agentcore.Options{
		Provider:        w.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           tools,
		DeferredTools:   def.Deferred,
		UnlockSet:       def.Unlock,
		PermissionMode:  permission.ModeBypass,
		// WebFetch 走记录代理，其 HTTP 与 curl 一样被留痕；载入代理 CA 让经 MITM
		// 重签的 HTTPS 证书能【正常校验通过】（而非关掉校验）。proxy 空则直连。
		EnableWebFetch: true,
		WebFetchProxy:  proxy,
		WebFetchCACert: w.proxyCACert,
		// 联网搜索(可选)。ddgs 无需 key；brave-free 需 BraveKey；tavily 需 TavilyKey。
		// WebSearchProxy 是独立的出口代理(http/https/socks5)，与记录流量的 MITM 代理无关；空则直连。
		EnableWebSearch:    w.webSearch.Enabled,
		WebSearchBackend:   w.webSearch.Backend,
		BraveSearchAPIKey:  w.webSearch.BraveKey,
		TavilySearchAPIKey: w.webSearch.TavilyKey,
		WebSearchProxy:     w.webSearch.Proxy,
		// Bash 子命令的 HTTP 默认走记录代理 + 信任其 CA（工具无需 -x/-k）。
		BashEnv:    proxyEnv(proxy, w.proxyCACert),
		BashRunAs:  SandboxUserForTask(taskID),
		WorkingDir: w.workDir,
		MaxTurns:   w.maxTurns, // 0 = unlimited (configurable in agent management)
		// 墙钟预算,轮边界判,不打断半路;0 = 不限。有任务级 deadline 时夹逼到 min(自身预算,
		// 距 deadline 剩余),让本 run 在任务到点时自然进收尾(见 taskclock.go)。
		MaxDuration: maxDur,
		// 命中预算(轮次 OR 时长)→ SDK 跑一轮收尾(隐藏 Bash),把已识别的写回,避免烂尾。
		// clamped(被任务 deadline 夹逼)时用 PromptByReason:因超时=任务到点→任务超时词,
		// 因步数=夹逼窗口内步数先耗尽→回落 per-run 词。非 clamped 维持纯 per-run。
		Settlement: settle,
		// large tool output spills to cmd-output/ with a head + pointer (SDK tool.Capture);
		// full output preserved on disk. 30000 的 head 太贵：实测每个 Bash 结果都把 head
		// 占满，而网关（codearts）不支持提示缓存（同 prompt 连发三次 cached_tokens 仍是 0），
		// 每轮都要把整段 head 重发一遍。降到 12000，超出的留在 cmd-output/ 里，需要时
		// grep/tail 即可（系统提示已告诉 agent spill 路径）。这一条直接砍掉每轮 prompt 的增量。
		ToolOutputDir:      filepath.Join(w.workDir, "cmd-output"),
		MaxToolOutputChars: 12000,
		Compaction:         compactionConfig(w.window), // long tool-heavy runs stay within the window
		Todos:              actool.NewTodoStore(),      // 会话级临时待办（TodoWrite），纯规划用，退出即丢
	}
	if hooks != nil { // typed-nil guard: only set when concrete (avoids harness panic)
		opts.Hooks = hooks
	}
	if w.mem != nil {
		opts.Memory = &agentcore.MemoryOptions{Store: w.mem, AutoInject: true, MaxInject: 3}
	}
	if w.tx != nil { // persist raw LLM conversation; one file per worked intent
		opts.Transcript = w.tx
		opts.SessionID = fmt.Sprintf("exp%d-worker-i%d", ts.ID(), intent.ID)
	}
	intentID := intent.ID
	emitWrap := func(r db.Activity) {
		if emit != nil {
			r.NodeID, r.Worker = &intentID, name
			emit(r)
		}
	}
	// 意图已在 system 里。user 输入只放启动指令。
	input := "开始执行 system 提示里的这条意图：只做它、只产生事实、做完即停。"

	s := agentcore.NewSession(opts)
	defer s.Close() // release the session's background-task manager (temp dir + processes)

	// Budgets + settlement are owned by the SDK (MaxTurns/MaxDuration + Settlement):
	// on hit it runs a wrap-up turn and finishes with ReasonMaxTurns/ReasonTimeout.
	// We only add a HARD ctx backstop past the soft wall-clock budget, for the rare
	// case a single turn hangs so the turn-boundary check never runs — the soft
	// budget handles the normal case gracefully (no mid-stream abort). pause /
	// planner kill cancel ctx; the engine distinguishes those and re-queues/stops.
	// backstop uses the EFFECTIVE (deadline-clamped) budget, not the raw runTimeout,
	// so a task-timeout run's hard deadline sits just past its clamped soft budget.
	runCtx := ctx
	if maxDur > 0 {
		var runCancel context.CancelFunc
		runCtx, runCancel = context.WithTimeout(ctx, maxDur+settleHardGrace)
		defer runCancel()
	}
	_, reason, err := captureRunSession(runCtx, s, input, emitWrap)
	return reason, tsx.Writes(), err
}

// skillsForIntent 在意图文本里点名了某个技能时，把该技能的正文直接拼进 system。
//
// 为什么要这么兜底：技能库有 90 个，模型经常觉得"这我会，不用查"，于是整个
// 意图跑完一次 Skill 工具都不调（实测任务 28 = 0 次）。planner 的提示词已经被
// 教过"可以在 summary 里点名技能"，所以只要点名了就在这里注入正文，不赌模型的
// 自觉性。只取前两个命中的技能，避免把 system 撑爆。
// skillHints 是"意图文本 → 技能"的兜底映射，只在 planner 没点名技能时用。
// 按顺序匹配，命中第一组就停（只注入一个，避免 token 膨胀）。
var skillHints = []struct {
	keys  []string
	names []string
}{
	// —— Web 高级利用：必须排在「sql/注入」「jwt/越权」这些宽泛组之前，
	// 否则二阶注入会被 "sql" 抢走、JWT 算法攻击会被 "jwt" 抢走 ——
	// —— AI 与 LLM 攻击：必须排在最前。这一类的意图里常常同时出现「注入」
	// 「越权」「上传」等词（「测试聊天机器人的提示词注入」含「注入」），排在
	// 后面就会被 sql/注入 那组抢走，worker 只会去试 SQL、完全想不到提示词。
	// 关键词避开单独的 "rag"（会误伤 storage / fragment），只用带空格的组合。
	{[]string{"rag 管道", "rag pipeline", "rag 应用", "检索增强"},
		[]string{"testing-prompt-injection-in-rag-pipelines"}},
	{[]string{"提示词注入", "prompt injection", "系统提示词", "system prompt"},
		[]string{"testing-for-system-prompt-leakage", "testing-prompt-injection-in-rag-pipelines"}},
	{[]string{"越狱", "jailbreak", "人格劫持", "persona hijack"},
		[]string{"testing-for-system-prompt-leakage"}},
	{[]string{"间接注入", "indirect prompt", "indirect injection", "文档注入", "网页注入"},
		[]string{"detecting-indirect-prompt-injection"}},
	{[]string{"llm", "大模型", "聊天机器人", "chatbot", "工具滥用", "tool abuse", "agent 工具"},
		[]string{"red-teaming-llms-with-garak", "orchestrating-llm-attacks-with-pyrit"}},
	{[]string{"走私", "smuggling"}, []string{"exploiting-http-request-smuggling"}},
	{[]string{"反序列化", "deserial"}, []string{"exploiting-insecure-deserialization"}},
	{[]string{"ssti", "模板注入", "template injection"}, []string{"exploiting-template-injection-vulnerabilities"}},
	{[]string{"nosql"}, []string{"exploiting-nosql-injection-vulnerabilities"}},
	{[]string{"原型链", "prototype pollution"}, []string{"exploiting-prototype-pollution-in-javascript"}},
	{[]string{"竞态", "race condition", "并发漏洞"}, []string{"exploiting-race-condition-vulnerabilities"}},
	{[]string{"websocket"}, []string{"exploiting-websocket-vulnerabilities"}},
	{[]string{"参数污染", "hpp", "parameter pollution"}, []string{"performing-http-parameter-pollution-attack"}},
	{[]string{"二次注入", "二阶注入", "second-order"}, []string{"performing-second-order-sql-injection"}},
	{[]string{"缓存投毒", "cache poisoning"}, []string{"performing-web-cache-poisoning-attack"}},
	{[]string{"waf", "防火墙绕过"}, []string{"performing-web-application-firewall-bypass"}},
	{[]string{"业务逻辑", "business logic"}, []string{"testing-for-business-logic-vulnerabilities"}},
	{[]string{"host 头", "host header", "主机头"}, []string{"testing-for-host-header-injection"}},
	{[]string{"xxe", "xml 外部实体"}, []string{"testing-for-xxe-injection-vulnerabilities"}},
	{[]string{"越权", "访问控制", "access control"}, []string{"testing-for-broken-access-control", "exploiting-broken-function-level-authorization"}},
	{[]string{"jwt 算法", "算法混淆", "algorithm confusion"}, []string{"exploiting-jwt-algorithm-confusion-attack"}},
	{[]string{"jwt none", "空算法"}, []string{"performing-jwt-none-algorithm-attack"}},
	{[]string{"api 认证", "api 令牌"}, []string{"testing-api-authentication-weaknesses"}},
	// —— 容器与云身份 ——
	{[]string{"容器逃逸", "container escape", "逃逸出容器"}, []string{"escaping-containers-to-host"}},
	{[]string{"kubernetes", "k8s"}, []string{"performing-kubernetes-penetration-testing"}},
	{[]string{"entra", "azure ad", "azuread", "roadtools"}, []string{"attacking-entra-id-with-roadtools"}},
	{[]string{"设备码", "device code"}, []string{"attacking-oauth-with-device-code-phishing"}},
	{[]string{"microsoft graph", "graphrunner"}, []string{"post-exploiting-microsoft-graph-with-graphrunner"}},
	// —— 网络层与无线 ——
	{[]string{"smb", "metasploit"}, []string{"exploiting-smb-vulnerabilities-with-metasploit"}},
	{[]string{"ssl stripping", "ssl 降级"}, []string{"performing-ssl-stripping-attack"}},
	{[]string{"nmap", "端口扫描"}, []string{"scanning-network-with-nmap-advanced"}},
	{[]string{"域传送", "zone transfer", "dns 枚举"}, []string{"performing-dns-enumeration-and-zone-transfer"}},
	{[]string{"wifi", "wpa", "无线", "aircrack"}, []string{"performing-wifi-password-cracking-with-aircrack"}},
	// —— Web 与 API（原有）——
	{[]string{"弱口令", "爆破", "口令", "密码", "凭据", "credential"}, []string{"credential-theft", "auth-bypass"}},
	{[]string{"sql", "注入"}, []string{"sql-injection-exploitation"}},
	{[]string{"xss", "跨站"}, []string{"xss-testing"}},
	{[]string{"上传"}, []string{"file-upload-testing"}},
	{[]string{"ssrf"}, []string{"ssrf-exploitation"}},
	{[]string{"jwt", "令牌", "oauth", "越权"}, []string{"hunt-oauth-jwt", "idor-testing"}},
	{[]string{"提权", "sudo", "root 权限"}, []string{"linux-privilege-escalation", "windows-privilege-escalation"}},
	// —— 域内与 Kerberos：具体关键词必须排在「内网/横向」之前，否则会被那一组抢走 ——
	{[]string{"kerberoast", "kerberos", "票据", "as-rep", "spn"}, []string{"exploiting-kerberoasting-with-impacket", "performing-kerberoasting-attack"}},
	{[]string{"zerologon", "cve-2020-1472"}, []string{"exploiting-zerologon-vulnerability-cve-2020-1472"}},
	{[]string{"eternalblue", "ms17-010", "永恒之蓝"}, []string{"exploiting-ms17-010-eternalblue-vulnerability"}},
	{[]string{"ntlm", "中继", "relay", "esc8"}, []string{"relaying-ntlm-for-adcs-esc8"}},
	{[]string{"nopac", "cve-2021-42278"}, []string{"exploiting-nopac-cve-2021-42278-42287"}},
	{[]string{"adcs", "证书服务", "esc1", "certipy"}, []string{"exploiting-adcs-with-certipy", "exploiting-active-directory-certificate-services-esc1"}},
	{[]string{"delegation", "委派"}, []string{"exploiting-constrained-delegation-abuse"}},
	{[]string{"shadow credential", "影子凭据"}, []string{"abusing-shadow-credentials-for-privesc"}},
	{[]string{"dpapi"}, []string{"abusing-dpapi-for-credential-access"}},
	{[]string{"lazagne"}, []string{"performing-credential-access-with-lazagne"}},
	{[]string{"pass-the-ticket", "票据传递", "ptt"}, []string{"conducting-pass-the-ticket-attack"}},
	{[]string{"域控", "域管理员", "active directory", "dcsync", "域信任"}, []string{"conducting-domain-persistence-with-dcsync", "performing-active-directory-penetration-test"}},
	{[]string{"bloodhound", "域侦察", "域内侦察"}, []string{"conducting-internal-reconnaissance-with-bloodhound-ce", "performing-active-directory-bloodhound-analysis"}},
	// —— C2 与初始访问 ——
	{[]string{"c2", "远控", "回连", "监听器", "sliver", "havoc", "cobalt"}, []string{"building-c2-infrastructure-with-sliver-framework", "operating-sliver-c2", "building-red-team-c2-infrastructure-with-havoc"}},
	{[]string{"redirector", "重定向"}, []string{"building-c2-redirector-infrastructure"}},
	{[]string{"钓鱼", "phishing", "evilginx"}, []string{"performing-initial-access-with-evilginx3", "executing-phishing-simulation-campaign"}},
	{[]string{"鱼叉", "社工", "social engineering"}, []string{"conducting-social-engineering-penetration-test", "conducting-spearphishing-simulation-campaign"}},
	// —— 内网横向（原有，补上新手法）——
	{[]string{"netexec", "wmiexec", "psexec"}, []string{"moving-laterally-with-netexec", "performing-lateral-movement-with-wmiexec"}},
	{[]string{"内网穿透", "内部网络渗透"}, []string{"conducting-internal-network-penetration-test"}},
	{[]string{"内网", "横向", "隧道", "跳板", "代理"}, []string{"internal-proxy-tunnel", "lateral-movement"}},
	// —— 侦察（原有）——
	{[]string{"目录", "指纹", "子域", "资产", "侦察"}, []string{"web-recon"}},
}

// SetSkillAllow 设定本 worker 可用的技能集合（key 是技能目录名）。传 nil 表示不限制。
func (w *Worker) SetSkillAllow(allow map[string]bool) { w.skillAllow = allow }

// allowed 判断某个技能对本次运行是否可用。nil 集合视为全部可用。
func (w *Worker) allowed(name string) bool {
	if w.skillAllow == nil {
		return true
	}
	return w.skillAllow[name]
}

// hintedSkills 按技能名在意图里出现与否走不通时的兜底：用动作词匹配一组最相关的技能。
func (w *Worker) hintedSkills(hay string) []skill.Skill {
	for _, h := range skillHints {
		matched := false
		for _, k := range h.keys {
			if strings.Contains(hay, k) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		for _, name := range h.names {
			if s, ok := w.skillReg.Get(name); ok && w.allowed(s.Name) {
				return []skill.Skill{s}
			}
		}
	}
	return nil
}

func (w *Worker) skillsForIntent(intent *db.Node) string {
	if w.skillDir == "" || intent == nil {
		return ""
	}
	w.skillOnce.Do(func() {
		if reg, err := skill.LoadDir(w.skillDir); err == nil {
			w.skillReg = reg
		}
	})
	if w.skillReg == nil {
		return ""
	}
	hay := strings.ToLower(string(intent.Payload))
	var picked []skill.Skill
	for _, s := range w.skillReg.List() {
		if s.Name == "" || !w.allowed(s.Name) || !strings.Contains(hay, strings.ToLower(s.Name)) {
			continue
		}
		picked = append(picked, s)
		if len(picked) >= 2 {
			break
		}
	}
	if len(picked) == 0 {
		// 兜底：planner 经常不照提示词在原意里点名技能（实测意图 415 全是
		// 自己写的步骤，一个技能名都没有）。这时按意图文本里的动作词匹配，
		// 只取一个最相关的 —— 注进去的正文比让模型凭空想打法更可靠，
		// 但取多了会白烧 token，所以宁少不多。
		picked = w.hintedSkills(hay)
	}
	if len(picked) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【本意图相关的技能（正文已注入，不必再调用 Skill 工具）】")
	// transcript 只落 message、不落 system，所以注入是否真的发生，只能靠这行日志看。
	names := make([]string, 0, len(picked))
	for _, s := range picked {
		names = append(names, s.Name)
	}
	slog.Info("技能正文已注入", "intent", intent.ID, "skills", strings.Join(names, ","))
	for _, s := range picked {
		body := s.Instructions
		if rs := []rune(body); len(rs) > 6000 {
			body = string(rs[:6000]) + "\n…（正文过长已截断；需要其余部分可再调用 Skill 工具取全文）"
		}
		b.WriteString("\n\n### " + s.Name + "\n" + body)
	}
	return b.String()
}
