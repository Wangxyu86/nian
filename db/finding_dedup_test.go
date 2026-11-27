package db

import "testing"

// TestNormVulnClass 验证漏洞分类归一化：不同 worker 写同一个洞时，
// 括号里的英文注记、大小写、多余空白都不该影响判重。
func TestNormVulnClass(t *testing.T) {
	cases := map[string]string{
		"JWT弱密钥/令牌可伪造导致权限提升 (Broken Authentication)": "jwt弱密钥/令牌可伪造导致权限提升",
		"JWT弱密钥/令牌可伪造导致权限提升":                        "jwt弱密钥/令牌可伪造导致权限提升",
		"  路径遍历 / 任意文件读取 (Path Traversal)  ":        "路径遍历 / 任意文件读取",
		"反射型 XSS":                                "反射型 xss",
		"":                                        "",
	}
	for in, want := range cases {
		if got := normVulnClass(in); got != want {
			t.Errorf("normVulnClass(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestNormVulnClassSameGroup 两条只差括号注记的分类必须归一化成同一个字符串，
// 这是"同一个洞被两个 worker 各报一次"能被判出来的前提。
func TestNormVulnClassSameGroup(t *testing.T) {
	a := normVulnClass("JWT弱密钥/令牌可伪造导致权限提升 (Broken Authentication)")
	b := normVulnClass("JWT弱密钥/令牌可伪造导致权限提升")
	if a != b {
		t.Fatalf("应归一化为同一个值，得到 %q 与 %q", a, b)
	}
}
