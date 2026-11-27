package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"antifox/scope"
)

func newChecker(t *testing.T, lines ...string) *scope.Checker {
	t.Helper()
	var rules []scope.Rule
	for _, l := range lines {
		r, err := scope.ParseRule(l)
		if err != nil {
			t.Fatalf("ParseRule(%q): %v", l, err)
		}
		rules = append(rules, r)
	}
	return scope.New(rules)
}

func call(t *testing.T, g *Guard, tool string, input map[string]any) (bool, string) {
	t.Helper()
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	blocked, msg, _ := g.Hooks().PreToolUse(context.Background(), tool, raw)
	return blocked, msg
}

// 越界的网络请求必须被拦，且提示要说清"不在授权范围"。
func TestScopeBlocksOutOfScopeNetworkCall(t *testing.T) {
	g := NewScoped(nil, 1, func() *scope.Checker {
		return newChecker(t, "example.com")
	}, nil)

	blocked, msg := call(t, g, "Bash", map[string]any{"command": "curl -s http://neverssl.com/"})
	if !blocked {
		t.Fatal("越界 Bash 请求未被拦截")
	}
	if !strings.Contains(msg, "授权范围") {
		t.Fatalf("拦截提示未说明授权范围: %q", msg)
	}
}

// 范围内的请求必须放行。
func TestScopeAllowsInScopeNetworkCall(t *testing.T) {
	g := NewScoped(nil, 1, func() *scope.Checker {
		return newChecker(t, "example.com")
	}, nil)

	blocked, msg := call(t, g, "Bash", map[string]any{"command": "curl -s http://example.com/"})
	if blocked {
		t.Fatalf("范围内请求被误拦: %s", msg)
	}
}

// web_fetch 这类非 Bash 的网络工具同样要过范围判定。
func TestScopeBlocksOutOfScopeWebFetch(t *testing.T) {
	g := NewScoped(nil, 1, func() *scope.Checker {
		return newChecker(t, "example.com")
	}, nil)

	blocked, msg := call(t, g, "web_fetch", map[string]any{"url": "https://neverssl.com/page"})
	if !blocked {
		t.Fatal("越界 web_fetch 未被拦截")
	}
	if !strings.Contains(msg, "授权范围") {
		t.Fatalf("拦截提示未说明授权范围: %q", msg)
	}
}

// 写文件里出现目标域名不算"访问"，不能被拦（旧 intercept 的误报根因）。
func TestScopeIgnoresNonNetworkTool(t *testing.T) {
	g := NewScoped(nil, 1, func() *scope.Checker {
		return newChecker(t, "example.com")
	}, nil)

	blocked, msg := call(t, g, "Write", map[string]any{
		"path":    "note.md",
		"content": "下次可以试试 curl http://neverssl.com/ 看看",
	})
	if blocked {
		t.Fatalf("写文件被误拦: %s", msg)
	}
}

// 没配范围时必须完全放行，否则会把既有用户的正常任务锁死。
func TestScopeDisabledPassesEverything(t *testing.T) {
	g := NewScoped(nil, 1, func() *scope.Checker { return scope.New(nil) }, nil)

	if blocked, msg := call(t, g, "Bash", map[string]any{"command": "curl http://neverssl.com/"}); blocked {
		t.Fatalf("未配置范围却拦截: %s", msg)
	}
}

// 未挂 scopeFn 的旧调用方（NewWithInterceptor）行为必须不变。
func TestNilScopeFnKeepsLegacyBehavior(t *testing.T) {
	g := NewWithInterceptor(nil)
	if blocked, msg := call(t, g, "Bash", map[string]any{"command": "curl http://neverssl.com/"}); blocked {
		t.Fatalf("旧调用方被新逻辑拦截: %s", msg)
	}
}

// 审计回调要拿到判定结果，便于事后追溯。
func TestScopeAuditCallback(t *testing.T) {
	var got []string
	g := NewScoped(nil, 7, func() *scope.Checker {
		return newChecker(t, "example.com")
	}, func(taskID int64, tool string, targets []string, decision, rule, reason string) {
		if taskID != 7 {
			t.Fatalf("taskID = %d, want 7", taskID)
		}
		got = append(got, decision+"|"+strings.Join(targets, ","))
	})

	call(t, g, "Bash", map[string]any{"command": "curl http://neverssl.com/"})
	if len(got) != 1 || !strings.HasPrefix(got[0], "deny|") {
		t.Fatalf("审计记录 = %v", got)
	}
}
