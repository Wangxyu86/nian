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
