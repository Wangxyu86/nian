package traffic

import "testing"

// TestDenyReasonControlPlane 验证代理层的控制平面拒绝名单。
//
// 背景：代理默认对「没有 Proxy-Authorization」的请求放行（UI 重发、未绑定
// 任务的对话都走这条路），于是 agent 可以 curl -x 127.0.0.1:8788
// http://127.0.0.1:8787/api/... 绕过文本层的授权范围检查——命令里出现的
// 「目标」是代理地址，真正的目的地藏在后面，扫描看不出来。实测有个任务
// 就是这样访问到平台管理接口，还把这个「开放代理」当成靶场漏洞报了。
func TestDenyReasonControlPlane(t *testing.T) {
	var tr Traffic
	tr.SetDenyListeners([]string{"127.0.0.1:8787", "127.0.0.1:8788", "127.0.0.1:5432"})

	denied := []string{"127.0.0.1:8787", "127.0.0.1:8788", "127.0.0.1:5432", "127.0.0.1:8787/api/health"}
	for _, a := range denied {
		if r := tr.denyReason(a); r == "" {
			t.Errorf("应被拒: %q", a)
		}
	}

	allowed := []string{
		"127.0.0.1:8100", // 靶场
		"127.0.0.1:8200", // 靶场
		"127.0.0.1",      // 裸主机名：判定不了是哪个服务，不拒（8100 与 8787 同主机）
		"127.0.0.1:87870",
		"example.com:443",
	}
	for _, a := range allowed {
		if r := tr.denyReason(a); r != "" {
			t.Errorf("不该被拒: %q -> %s", a, r)
		}
	}
}

// TestSetDenyListenersIgnoresPortless 不带端口的项必须被忽略。
//
// 若接受「127.0.0.1」这种裸主机项，127.0.0.1 上的靶场（8100/8200）会一起
// 被拒——同一个主机上既有平台也有靶标，只有端口能区分。
func TestSetDenyListenersIgnoresPortless(t *testing.T) {
	var tr Traffic
	tr.SetDenyListeners([]string{"127.0.0.1", "  ", ""})
	if tr.denyList.Load() != nil {
		t.Fatal("全是无效项时应保持 nil")
	}
	if r := tr.denyReason("127.0.0.1:8100"); r != "" {
		t.Errorf("裸主机项不该生效: %s", r)
	}

	tr.SetDenyListeners([]string{"127.0.0.1:8787", "BOGUS"})
	p := tr.denyList.Load()
	if p == nil || len(*p) != 1 || (*p)[0] != "127.0.0.1:8787" {
		t.Fatalf("应只保留带端口的项，实际 %v", p)
	}
}