package verify

import (
	"encoding/json"
	"testing"

	"antifox/db"
)

// fakeGraph 是最小的 Graph 实现，用于在没有数据库的情况下测复核逻辑。
type fakeGraph struct {
	nodes []*db.Node
	edges []db.Edge
}

func (g *fakeGraph) GetNode(id int64) (*db.Node, error) {
	for _, n := range g.nodes {
		if n.ID == id {
			return n, nil
		}
	}
	return nil, nil
}

func (g *fakeGraph) Edges(limit int) ([]db.Edge, error) { return g.edges, nil }

func (g *fakeGraph) ListByKind(kind string, limit int) ([]*db.Node, error) {
	var out []*db.Node
	for _, n := range g.nodes {
		if n.Kind == kind {
			out = append(out, n)
		}
	}
	return out, nil
}

func payload(s string) json.RawMessage {
	b, _ := json.Marshal(map[string]any{"summary": s})
	return b
}

func goalNode(id int64, text, state string) *db.Node {
	return &db.Node{ID: id, Kind: db.KindGoal, State: state, Payload: payload(text)}
}

func findingNode(id int64, text string) *db.Node {
	return &db.Node{ID: id, Kind: db.KindFinding, Payload: payload(text)}
}

func factNode(id int64, text string) *db.Node {
	return &db.Node{ID: id, Kind: db.KindFact, Payload: payload(text)}
}

func TestProveAcceptsGoodEvidence(t *testing.T) {
	g := &fakeGraph{nodes: []*db.Node{
		goalNode(1, "获取目标 OA 系统管理员权限", "open"),
		findingNode(2, "OA 登录处存在 SQL 注入，已用 sqlmap 取到 admin 会话并进入后台"),
	}}
	if v := Prove(g, 1, 2, "注入点在 login.jsp 的 userid 参数，回显 admin 会话 cookie"); !v.OK {
		t.Fatalf("应通过，实际被拒：%s", v.Reason)
	}
}

func TestProveRejectsEmptyEvidence(t *testing.T) {
	g := &fakeGraph{nodes: []*db.Node{
		goalNode(1, "发现目标开放端口", "open"),
		factNode(2, "ok"),
	}}
	if v := Prove(g, 1, 2, "就是这个证据，足够了呀"); v.OK {
		t.Fatal("正文过短的证据应被拒")
	}
}

func TestProveRejectsGoalAsEvidence(t *testing.T) {
	g := &fakeGraph{nodes: []*db.Node{goalNode(1, "获取管理员权限", "open")}}
	if v := Prove(g, 1, 1, "目标本身就是证据"); v.OK {
		t.Fatal("目标节点自身不能作为证据")
	}
}

func TestProveRejectsEvidenceReuse(t *testing.T) {
	g := &fakeGraph{
		nodes: []*db.Node{
			goalNode(1, "获取 A 系统权限", "open"),
			goalNode(2, "获取 B 系统权限", "open"),
			findingNode(3, "发现任意文件读取，可读取 /etc/shadow 与配置中的数据库口令"),
		},
		edges: []db.Edge{{From: 3, Rel: db.RelProves, To: 1}},
	}
	if v := Prove(g, 2, 3, "这条证据也能证明第二个目标"); v.OK {
		t.Fatal("同一证据复用到另一个目标应被拒")
	}
}

func TestProveRequiresFindingForPrivilegeGoal(t *testing.T) {
	g := &fakeGraph{nodes: []*db.Node{
		goalNode(1, "拿到服务器管理权限", "open"),
		factNode(2, "尝试了弱口令但没有成功，目标是 Windows Server 2019，开放 3389"),
	}}
	if v := Prove(g, 1, 2, "这条事实说明了我们已经了解了目标"); v.OK {
		t.Fatal("权限类目标用 fact 证明应被拒")
	}
}

func TestProveRejectsShortReason(t *testing.T) {
	g := &fakeGraph{nodes: []*db.Node{
		goalNode(1, "发现目标开放端口", "open"),
		factNode(2, "目标 8.8.8.8 开放 22/80/443，22 为 OpenSSH 8.9"),
	}}
	if v := Prove(g, 1, 2, "ok"); v.OK {
		t.Fatal("reason 过短应被拒")
	}
}

func TestProveRejectsMissingNode(t *testing.T) {
	g := &fakeGraph{nodes: []*db.Node{goalNode(1, "发现目标开放端口", "open")}}
	if v := Prove(g, 1, 99, "证据是我记得的"); v.OK {
		t.Fatal("不存在的证据应被拒")
	}
}

func TestGoalMetRejectsUnprovenGoals(t *testing.T) {
	g := &fakeGraph{nodes: []*db.Node{
		goalNode(1, "获取管理员权限", "met"),
		goalNode(2, "横向到内网", "open"),
	}}
	if v := GoalMet(g); v.OK {
		t.Fatal("还有未达成目标时不应允许收官")
	}
}

func TestGoalMetRejectsMetWithoutProof(t *testing.T) {
	g := &fakeGraph{nodes: []*db.Node{
		goalNode(1, "获取管理员权限", "met"), // 状态是 met，但没有 proves 边
	}}
	if v := GoalMet(g); v.OK {
		t.Fatal("met 但没有证据边时不应允许收官")
	}
}

func TestGoalMetAcceptsFullyProven(t *testing.T) {
	g := &fakeGraph{
		nodes: []*db.Node{
			goalNode(1, "获取管理员权限", "met"),
			goalNode(2, "横向到内网", "met"),
		},
		edges: []db.Edge{
			{From: 10, Rel: db.RelProves, To: 1},
			{From: 11, Rel: db.RelProves, To: 2},
		},
	}
	if v := GoalMet(g); !v.OK {
		t.Fatalf("全部已证明应允许收官，实际：%s", v.Reason)
	}
}

// 汇总类目标天然要引用前面已经证明过的证据。实测任务 74 卡在这里：goal
// 「汇总最终获得的权限范围与凭证信息」拿 1011 去证明，被驳「1011 已经用于证明 999」，
// 而它又不可能凭空产生一条新证据——于是永远证明不了，任务只能空转。
func TestProveAllowsSummaryGoalToReuseEvidence(t *testing.T) {
	g := &fakeGraph{
		nodes: []*db.Node{
			goalNode(1, "取得管理后台的访问权限", "met"),
			goalNode(2, "汇总最终获得的权限范围与凭证信息", "open"),
			findingNode(3, "利用 /backup.zip 泄露的 admin/park@2024 登录 /login，302 跳 /admin 并取得 sid"),
		},
		edges: []db.Edge{{From: 3, Rel: db.RelProves, To: 1}},
	}
	if v := Prove(g, 2, 3, "这条 finding 记录了最终拿到后台的权限与凭证"); !v.OK {
		t.Fatalf("汇总类目标应允许复用已有证据，却被拒：%s", v.Reason)
	}
}

// 汇总类目标也不该被「权限类必须 finding」误伤：它文本里带「权限」「凭据」，
// 但它要的是把已有的东西整理出来，不是再去拿一次权限。
func TestProveSummaryGoalAcceptsFact(t *testing.T) {
	g := &fakeGraph{nodes: []*db.Node{
		goalNode(1, "汇总最终获得的权限范围与凭证信息，列成一张表", "open"),
		factNode(2, "最终成果：后台管理员 admin/park@2024、可读 /etc/passwd、/backup.zip 含 2 个账号"),
	}}
	if v := Prove(g, 1, 2, "这条事实汇总了最终拿到的权限与凭证"); !v.OK {
		t.Fatalf("汇总类目标应允许 fact 证明，却被拒：%s", v.Reason)
	}
}

// 纯扫描目标的限定语「（不做认证或登录尝试）」里带「登录」，曾把它误判成
// 权限类目标，导致扫描事实被驳回、任务空转（任务 85）。
func TestProveScanGoalWithNegatedClauseAcceptsFact(t *testing.T) {
	g := &fakeGraph{nodes: []*db.Node{
		goalNode(1, "用 Bash 扫描 127.0.0.1 的 5400-5450 TCP 端口，输出开放端口清单与关闭端口清单（不做认证或登录尝试）", "open"),
		factNode(2, "方法：bash /dev/tcp 逐端口探测 + nmap -sT 交叉验证。开放：5435；关闭：5400-5431、5433-5434、5436-5450"),
	}}
	if v := Prove(g, 1, 2, "事实已按要求给出开放与关闭端口清单"); !v.OK {
		t.Fatalf("纯扫描目标不应被当作权限类，实际被拒：%s", v.Reason)
	}
}

// 但真正的权限目标不能被否定分句规则顺带放过：
// 「不要只做扫描，必须拿到管理员权限」里的后半句没有否定词，仍要 finding。
func TestProvePrivilegeGoalStillRequiresFinding(t *testing.T) {
	g := &fakeGraph{nodes: []*db.Node{
		goalNode(1, "不要只做扫描，必须拿到管理员权限", "open"),
		factNode(2, "扫描发现目标开放 22/80/3389，版本可识别为 Windows Server 2019"),
	}}
	if v := Prove(g, 1, 2, "这条事实说明了目标版本信息"); v.OK {
		t.Fatal("后半句没有否定词的权限目标仍应要求 finding")
	}
}

// 「禁止登录后台」这类纯否定目标不该被当成权限类。
func TestProveNegatedPrivilegeGoalAcceptsFact(t *testing.T) {
	g := &fakeGraph{nodes: []*db.Node{
		goalNode(1, "枚举首页与 JS 中的接口，禁止登录后台", "open"),
		factNode(2, "首页与 app.js 中共发现 7 个接口：/api/user、/api/order、/api/login 等"),
	}}
	if v := Prove(g, 1, 2, "事实列出了全部接口"); !v.OK {
		t.Fatalf("禁止登录后台的目标不应要求 finding，实际被拒：%s", v.Reason)
	}
}

// 纯取证动作里的「打印文件权限」「打印当前身份」说的是操作系统权限位与进程身份，
// 不是「拿到访问权」。任务 89 因此被判成权限类、事实证据被驳回。
func TestProvePermissionInspectionGoalAcceptsFact(t *testing.T) {
	g := &fakeGraph{nodes: []*db.Node{
		goalNode(1, "用 Bash 完成三步：生成一个 2MB 文件；用 ls -l 打印该目录与该文件的权限、用 id 打印当前身份；用 seq 1 20000 统计行数。只做这三步，不登录、不攻击、不碰平台进程", "open"),
		factNode(2, "步骤1：dd 生成 2MB 文件成功；步骤2：目录 drwx------ 700，文件 -rw------- 600，uid=955(antf-89)；步骤3：seq 输出 20000 行"),
	}}
	if v := Prove(g, 1, 2, "三步骤均已完成并给出实际输出"); !v.OK {
		t.Fatalf("纯取证任务不应被当成权限类，实际被拒：%s", v.Reason)
	}
}

// 删掉安全短语后，真正的权限目标仍必须由 finding 证明。
func TestProveRealPrivilegeGoalStillRequiresFinding(t *testing.T) {
	g := &fakeGraph{nodes: []*db.Node{
		goalNode(1, "拿到管理员口令并登录后台", "open"),
		factNode(2, "首页与 app.js 中共发现 7 个接口"),
	}}
	if v := Prove(g, 1, 2, "事实列出了全部接口"); v.OK {
		t.Fatal("拿到管理员口令并登录后台仍应要求 finding")
	}
}
