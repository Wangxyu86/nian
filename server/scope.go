package server

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	pgdb "antifox/db"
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
