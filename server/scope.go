package server

import (
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	pgdb "antifox/db"
	"antifox/agent"
	"antifox/scope"
)

// scopeCache 为单个任务按需加载授权范围，并做短 TTL 缓存。
//
// 为什么需要缓存：PreToolUse 是每一次工具调用都会走的热路径，而 agent 一次任务
// 会跑成百上千次工具调用。每次查库既慢又给 PG 添压力。15s 的 TTL 既能让「刚批准
// 的扩展申请」很快生效，又不至于在热路径上打库。
//
// 为什么读失败要沿用旧值：DB 抖动不应该把整条任务链锁死；从未成功读到过时返回
// 未启用（放行），与改造前行为一致——范围强制是「加了才生效」的能力，不是
// 「配置缺失就全禁」的能力。
type scopeCache struct {
	pg     *pgdb.DB
	taskID int64

	mu  sync.Mutex
	cur *scope.Checker
	at  time.Time
}

const scopeCacheTTL = 15 * time.Second

func newScopeCache(pg *pgdb.DB, taskID int64) *scopeCache {
	return &scopeCache{pg: pg, taskID: taskID}
}

func (c *scopeCache) get() *scope.Checker {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cur != nil && time.Since(c.at) < scopeCacheTTL {
		return c.cur
	}
	parsed, err := c.pg.TaskScope(c.taskID)
	if err != nil {
		if c.cur != nil {
			return c.cur
		}
		return scope.New(nil)
	}
	rules := make([]scope.Rule, 0, len(parsed))
	for _, p := range parsed {
		if p.Kind == scope.KindDomain {
			rules = append(rules, scope.Rule{Kind: scope.KindDomain, Domain: p.Domain, Raw: p.Raw})
			continue
		}
		_, ipnet, perr := net.ParseCIDR(p.Net)
		if perr != nil {
			continue
		}
		kind := scope.KindCIDR
		if p.Kind == scope.KindIP {
			kind = scope.KindIP
		}
		rules = append(rules, scope.Rule{Kind: kind, Net: ipnet, Raw: p.Raw})
	}
	c.cur = scope.New(rules)
	c.cur.SetInfraHosts(localInfraHosts())
	// 平台自身的监听端口永远不放行，即使范围里写了 127.0.0.1 —— 客户授权的是
	// 他的资产，不是我们的攻击机。实测任务 62 因缺这一条去爆破了平台自己的库。
	c.cur.SetDenyListeners(controlPlaneAddrs())
	c.at = time.Now()
	return c.cur
}

// localInfraHosts 读出本机自用的 DNS 服务器与默认网关。
//
// 为什么需要：agent 跑 dig / nslookup / ip route 时命令行里必然出现这些地址，
// 它们不是攻击目标。实测任务 39 因为命令里带着 DNS 服务器 192.168.235.2 被拦了
// 两次，模型反复换写法白烧 token。这类地址应当放行并记 localinfra 审计。
func localInfraHosts() []string {
	var out []string
	if b, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 && strings.EqualFold(f[0], "nameserver") {
				out = append(out, f[1])
			}
		}
	}
	if b, err := os.ReadFile("/proc/net/route"); err == nil {
		lines := strings.Split(string(b), "\n")
		for _, line := range lines[1:] {
			f := strings.Fields(line)
			// Iface Destination Gateway Flags ...
			if len(f) >= 3 && f[1] == "00000000" {
				if v, perr := strconv.ParseUint(f[2], 16, 32); perr == nil {
					ip := net.IPv4(byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
					out = append(out, ip.String())
				}
			}
		}
	}
	return out
}

// ---------- 控制平面：平台自身的监听地址 ----------
//
// 这些地址在范围判定里是无条件拒绝的，理由见 scope.Checker.deny 的注释。
// 实测任务 62：scope 只写了 127.0.0.1，而平台的应用、代理、数据库全在
// 127.0.0.1 上，worker 于是写脚本去爆破 127.0.0.1:5432 —— 那是平台自己的库。
//
// 登记时机：main 启动时登记 API 端口，New 里登记代理端口与 PG 端口，
// 都发生在开始接请求之前，所以这里允许在启动阶段无锁追加。

var (
	ctrlMu   sync.RWMutex
	ctrlAddr []string
)

// addControlPlane 登记一个 host:port（幂等）。
func addControlPlane(addr string) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		s := strings.TrimSpace(addr)
		if strings.HasPrefix(s, ":") {
			host, port = "", s[1:]
		} else {
			return
		}
	}
	if port == "" {
		return
	}
	host = strings.Trim(host, "[]")
	var hosts []string
	switch host {
	case "", "0.0.0.0", "::":
		// 监听通配地址：agent 从本机访问时用的就是回环。
		hosts = []string{"127.0.0.1", "::1"}
	default:
		hosts = []string{host}
	}
	ctrlMu.Lock()
	for _, h := range hosts {
		key := net.JoinHostPort(h, port)
		dup := false
		for _, e := range ctrlAddr {
			if e == key {
				dup = true
				break
			}
		}
		if !dup {
			ctrlAddr = append(ctrlAddr, key)
		}
	}
	ctrlMu.Unlock()
}

// addControlPlaneFromDSN 从 PostgreSQL DSN 里取出 host:port 并登记。
func addControlPlaneFromDSN(dsn string) {
	u, err := url.Parse(strings.TrimSpace(dsn))
	if err != nil || u.Host == "" {
		return
	}
	addControlPlane(u.Host)
}

// addControlPlaneFromEnv 登记环境变量里额外声明的控制平面地址。
//
// 有些部署会在同一台机器上跑多个实例（对比基线、验收环境、临时起的第二个库），
// 它们的端口不在本进程的 addr / proxy / DSN 里，自动登记不到。不给一个显式
// 的口子，agent 就会把这些实例当成靶场的一部分去打 —— 实测出现过任务去打同一台
// 机器上另一个平台实例的管理口和记录代理，还把它的特征当成了靶场的技术栈。
//
// 格式：ANTIFOX_CONTROL_PLANE="127.0.0.1:8795,127.0.0.1:8796"（逗号、分号或空白分隔）。
// 只接受带端口的项，规则与 addControlPlane 一致。
func addControlPlaneFromEnv() {
	for _, item := range strings.FieldsFunc(os.Getenv("ANTIFOX_CONTROL_PLANE"), func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t' || r == '\r'
	}) {
		addControlPlane(item)
	}
}

// controlPlaneAddrs 返回当前登记的控制平面地址快照。
func controlPlaneAddrs() []string {
	ctrlMu.RLock()
	defer ctrlMu.RUnlock()
	if len(ctrlAddr) == 0 {
		return nil
	}
	out := make([]string, len(ctrlAddr))
	copy(out, ctrlAddr)
	return out
}

// SetControlPlane 登记平台自身监听地址。供 cmd 层在启动时调用。
//
// appAddr 是 API 服务的监听地址（如 ":8787"），dsn 是 PostgreSQL 连接串
// （用于从中取出库的 host:port）。代理端口由 New 内部登记。
//
// 注意：这个包级函数只registrar地址，不清新已装好的消费者。真正的入口是
// Server.SetControlPlane —— 它在登记完之后还会把拒绝名单刷进代理层，
// 否则代理层的 denyList 永远是启动那一刻的快照（那时 appAddr 还没登记）。
func SetControlPlane(appAddr, dsn string) {
	addControlPlane(appAddr)
	addControlPlaneFromDSN(dsn)
	addControlPlaneFromEnv()
}

// SetControlPlane 登记平台自身监听地址，并刷新到代理层。
//
// 时序上必须由这里做：manager.New 里第一次 InstallScopeGate 时 appAddr 与
// DSN 都还没登记，代理层的拒绝名单准是空的；不做这次刷新，代理层就等于没装。
func (s *Server) SetControlPlane(appAddr, dsn string) {
	addControlPlane(appAddr)
	addControlPlaneFromDSN(dsn)
	addControlPlaneFromEnv()
	if s.m != nil {
		s.m.InstallScopeGate()
	}
	// 第三层：让 report_finding 拒收「把平台自身当靶场漏洞」的发现。
	// 前两层（guard 拦命令、traffic 拦转发）管「别打它」，这一层管「别把
	// 它写成成果」——实测有 worker 把平台自己的代理端口报成了开放代理漏洞。
	agent.SetInfraAddrs(controlPlaneAddrs())
}

// ---------- GET /api/scope/requests?status=pending ----------


func (s *Server) listScopeRequests(w http.ResponseWriter, r *http.Request) {
	status := r.URL.Query().Get("status")
	reqs, err := s.m.pg.Companies().ListScopeRequests(status, 200)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if reqs == nil {
		reqs = []pgdb.ScopeRequest{}
	}
	writeJSON(w, 200, map[string]any{"requests": reqs})
}

// ---------- POST /api/scope/requests/{id}/decide ----------
// body: {"approve":true,"note":"依据 ICP 备案…"}
func (s *Server) decideScopeRequest(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "id 无效")
		return
	}
	var body struct {
		Approve bool   `json:"approve"`
		Note    string `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	by := "human"
	if acc := CurrentAccess(r); acc != nil && acc.User.Username != "" {
		by = acc.User.Username
	}
	// 先取这条申请属于哪个任务：审批的结论必须让它那个任务的 planner 知道。
	var wakeTask int64
	if reqs, lerr := s.m.pg.Companies().ListScopeRequests("", 500); lerr == nil {
		for _, q := range reqs {
			if q.ID == id && q.TaskID != nil {
				wakeTask = *q.TaskID
				break
			}
		}
	}
	if err := s.m.pg.Companies().DecideScopeRequest(id, body.Approve, by, body.Note); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// 审批完成后必须唤醒该任务的 planner。
	//
	// plannerLoop 是事件驱动的（只响应 t.notify），而审批只是往 company_scope /
	// scope_requests 写了两行，不会产生任何图变化事件。结果是：模型提交范围申请、
	// 自己判断「等人工批准」，然后两边互相等 —— 实测任务 15 批准 172.18.0.0/24 之后
	// planner 再也没被唤醒，任务静止在 created。
	//
	// 驳回也要唤醒：模型得知道这条路被否了，才能改走别的方向，而不是继续等。
	if wakeTask > 0 {
		if t, ok := s.m.Task(strconv.FormatInt(wakeTask, 10)); ok && t != nil {
			if s.engine != nil {
				s.engine.ClearIdle(t.ID)
			}
			t.Notify()
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "approved": body.Approve})
}

// ---------- GET /api/scope/audit?task_id=&limit= ----------

func (s *Server) listScopeAudit(w http.ResponseWriter, r *http.Request) {
	taskID, _ := strconv.ParseInt(r.URL.Query().Get("task_id"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	rows, err := s.m.pg.ListScopeAudit(taskID, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if rows == nil {
		rows = []pgdb.ScopeAuditEntry{}
	}
	writeJSON(w, 200, map[string]any{"audit": rows})
}

// splitScopeText 把用户在「测试范围」里输入的一段文本拆成一条条规则。
//
// 界面上是一个多行输入框，但人很自然会写成一行用逗号隔开，或者从别处粘一段带
// 中文标点的清单。所以这里把中英文逗号、分号、制表符、空白都当分隔符，避免
// 用户写「a.com, b.com」时整行被当成一个非法域名而全部丢掉。
func splitScopeText(s string) []string {
	r := strings.NewReplacer(
		",", "\n", "，", "\n",
		";", "\n", "；", "\n",
		"\t", "\n", " ", "\n",
		"\r", "\n",
	)
	var out []string
	for _, line := range strings.Split(r.Replace(s), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}
