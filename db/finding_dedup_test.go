package db

import "testing"

// TestNormVulnClassAliases 锁住中英文同义归一的边界：
// 实测中同一个洞被写成「路径遍历/任意文件读取」和「path_traversal」，
// 同一个 backup.zip 弱口令接管被写成两句不同的话，光做字符串归一认不出来。
func TestNormVulnClassAliases(t *testing.T) {
	cases := []struct{ in, want string }{
		// 路径遍历：中英混写
		{"路径遍历/任意文件读取", "path_traversal"},
		{"path_traversal", "path_traversal"},
		{"Path Traversal / Arbitrary File Read (CWE-22)", "path_traversal"},
		{"目录遍历", "path_traversal"},
		// 弱口令：同一件事两种措辞（真实触发场景，#27 的 66 vs 67）
		{"弱口令 / 使用泄露凭据登录导致管理后台接管", "weak_credentials"},
		{"未授权敏感文件泄露导致弱口令凭证获取管理员后台权限（认证绕过/越权访问 /admin）", "weak_credentials"},
		{"Weak/Default Credentials (internal OA admin login)", "weak_credentials"},
		// 关键词只在括号里：去括号后只剩「认证缺陷」，必须回退到整串再匹配
		// （真实触发场景，#52 的 149 与 151 因此被重复登记成两条）
		{"认证缺陷（弱口令/默认管理员口令导致后台接管）", "weak_credentials"},
		{"管理员权限获取 / 明文凭据泄露导致后台接管", "weak_credentials"},
		// 英文措辞的信息泄露
		{"Information Disclosure", "unauth_access"},
		{"信息泄露（未授权敏感数据/凭据泄露）", "unauth_access"},
		// 其余常见类
		{"反射型 XSS", "xss"},
		{"SQL 注入", "sqli"},
		{"任意文件上传", "file_upload"},
		{"OS Command Injection (RCE)", "rce"},
		{"未授权访问/信息泄露", "unauth_access"},
		// 认不出来的保持原样（归一化后），不能瞎归并
		{"某种没人见过的分类", "某种没人见过的分类"},
	}
	for _, c := range cases {
		if got := normVulnClass(c.in); got != c.want {
			t.Errorf("normVulnClass(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestNormVulnClassNoFalseMerge 反向用例：两个真正不同的洞不能被归到同一个 key。
func TestNormVulnClassNoFalseMerge(t *testing.T) {
	pairs := [][2]string{
		{"反射型 XSS", "SQL 注入"},
		{"任意文件上传", "路径遍历/任意文件读取"},
		{"OS Command Injection (RCE)", "弱口令"},
	}
	for _, p := range pairs {
		if normVulnClass(p[0]) == normVulnClass(p[1]) {
			t.Errorf("%q 与 %q 被误归并为同一个 key %q", p[0], p[1], normVulnClass(p[0]))
		}
	}
}

// TestPathsIn 端点提取：判重靠它区分「同类型不同端点」的两个洞。
func TestPathsIn(t *testing.T) {
	p := pathsIn("GET /search?q= 与 GET /news?id= 均存在反射型 XSS")
	if _, ok := p["/search"]; !ok {
		t.Errorf("应提取出 /search，实际 %v", p)
	}
	if _, ok := p["/news"]; !ok {
		t.Errorf("应提取出 /news，实际 %v", p)
	}

	// 同一端点不同写法要能认成同一个
	if !sharePath(pathsIn("GET /download?file= 路径穿越"), pathsIn("对 /download 未做路径限制")) {
		t.Error("/download 与 /download 应视为共享端点")
	}

	// 实测任务 48 的两条反射型 XSS 是两个不同的洞，绝不能合并
	if sharePath(pathsIn("GET /search?q= 反射型 XSS"), pathsIn("GET /news?id= 反射型 XSS")) {
		t.Error("/search 与 /news 不该视为共享端点")
	}

	// 全角/短路径不该被当成端点
	if _, ok := pathsIn("a/b")["/b"]; ok {
		t.Error("过短片段不应被当成端点")
	}
}
