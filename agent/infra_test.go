package agent

import "testing"

// TestLooksLikeInfraFinding 验证「平台自身被当成靶场漏洞」的识别。
//
// 第一条用例就是真实触发串：任务 65 的 finding 194 把平台自己的记录代理
// 端口（8787/8788）报成了「开放正向代理漏洞」。它不会得分，只会让战果
// 清单看起来有洞而实际没有。
func TestLooksLikeInfraFinding(t *testing.T) {
	SetInfraAddrs([]string{"127.0.0.1:8787", "127.0.0.1:8788", "127.0.0.1:5432"})
	defer SetInfraAddrs(nil)

	cases := []struct {
		name      string
		vulnclass string
		summary   string
		evidence  string
		wantHit   bool
	}{
		{
			name:      "平台代理被报成开放代理漏洞（真实触发串）",
			vulnclass: "Open Forward Proxy / SSRF",
			summary:   "127.0.0.1:8788 与 8796 为未授权的开放 HTTP 正向代理：对代理发送 absolute-form 请求即可访问内部服务",
			evidence:  "GET http://127.0.0.1:8200/ HTTP/1.1 → 200",
			wantHit:   true,
		},
		{
			name:      "平台数据库端口被报成弱口令漏洞",
			vulnclass: "弱口令",
			summary:   "控制平面 127.0.0.1:5432 的 PostgreSQL 允许 trust 认证",
			evidence:  "psql -h 127.0.0.1 -p 5432 -U postgres",
			wantHit:   true,
		},
		{
			// 真漏洞不该被误杀：证据里碰巧用了平台代理去访问靶场，
			// 但这条 finding 讲的是靶场自己的路径遍历。
			name:      "真漏洞但证据里出现代理地址",
			vulnclass: "路径遍历/任意文件读取",
			summary:   "/download?file= 未校验，可读任意文件（已读到 /etc/passwd）",
			evidence:  "curl -x http://127.0.0.1:8788 http://127.0.0.1:8100/download?file=../../etc/passwd → 200",
			wantHit:   false,
		},
		{
			name:      "普通靶场漏洞",
			vulnclass: "反射型 XSS",
			summary:   "/search?q= 未做 HTML 转义直接回显",
			evidence:  "GET /search?q=<script>alert(1)</script> 响应里原样出现",
			wantHit:   false,
		},
	}

	for _, c := range cases {
		got := looksLikeInfraFinding(c.vulnclass, c.summary, c.evidence)
		if c.wantHit && got == "" {
			t.Errorf("%s：应该被拦下但没拦", c.name)
		}
		if !c.wantHit && got != "" {
			t.Errorf("%s：不该被拦但拦了（命中 %s）", c.name, got)
		}
	}
}

// TestInfraAddrsIgnoresPortless 不带端口的项必须被忽略——否则 127.0.0.1
// 上的靶场（8100/8200）会被一起挡掉。
func TestInfraAddrsIgnoresPortless(t *testing.T) {
	SetInfraAddrs([]string{"127.0.0.1", "example.com"})
	defer SetInfraAddrs(nil)
	if got := looksLikeInfraFinding("开放代理", "127.0.0.1 是开放代理", ""); got != "" {
		t.Errorf("裸主机项不该生效: %s", got)
	}
}