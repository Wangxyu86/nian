package agent

import "testing"

// TestLooksLikeTheoreticalFinding 验证「理论推断」和「实测结果」的区分。
//
// 这是从 claude-pentest-skills 的 6-gate 校验里吸收的 Gate 3（Impact verified,
// not theoretical）。第一条用例是典型触发串：worker 只看到一个搜索框就写
// 「可能存在 SQL 注入」，没有任何请求与响应 —— 这种条目不进报告。第二条是
// 反例，同样的摘要但证据里有实测痕迹，必须放行，否则会误杀「它其实验过、
// 只是措辞保守」的真漏洞。
func TestLooksLikeTheoreticalFinding(t *testing.T) {
	cases := []struct {
		name     string
		summary  string
		evidence string
		wantHit  bool
	}{
		{
			name:     "只有理论措辞、证据里没有实测痕迹",
			summary:  "/search 参数可能存在 SQL 注入",
			evidence: "页面上有搜索框，参数 q 看起来会拼进 SQL 语句",
			wantHit:  true,
		},
		{
			name:     "同样措辞但证据有实测痕迹，必须放行",
			summary:  "/search 参数可能存在 SQL 注入",
			evidence: `GET /search?q=1' -> 500，响应体含 near "'": syntax error`,
			wantHit:  false,
		},
		{
			name:     "没有任何理论措辞的正常漏洞",
			summary:  "/download?file= 路径遍历任意文件读取",
			evidence: "GET /download?file=../../etc/passwd -> 200，回显 root:x:0:0",
			wantHit:  false,
		},
		{
			name:     "理论上可造成 RCE，证据是待验证",
			summary:  "该反序列化点理论上可造成 RCE",
			evidence: "待进一步确认，入口在 /api/import",
			wantHit:  true,
		},
		{
			name:     "推测措辞 + 空证据",
			summary:  "推测 /admin 存在越权",
			evidence: "",
			wantHit:  true,
		},
		{
			name:     "疑似措辞 + 有状态码",
			summary:  "疑似 IDOR：/api/user/2 可读他人数据",
			evidence: "GET /api/user/2 -> 200，返回 bob 的 email",
			wantHit:  false,
		},
	}
	for _, c := range cases {
		got := looksLikeTheoreticalFinding(c.summary, c.evidence)
		if c.wantHit && got == "" {
			t.Errorf("%s：应当判为理论推断并被拒，但被放行了", c.name)
		}
		if !c.wantHit && got != "" {
			t.Errorf("%s：不应当判为理论推断，但被拒了（命中词 %q）", c.name, got)
		}
	}
}
