package server

import "testing"

// 界面只展示令牌指纹，绝不能把令牌原文回显出去。这里把边界钉住：
//   · 空令牌 → 空指纹（未配置）
//   · 极短令牌 → 全掩码，不泄露长度以外的信息
//   · 正常令牌 → 只露末 4 位
func TestUpdateTokenHint(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"   ", ""},
		{"ab", "****"},
		{"abcd", "****"},
		{"ghp_0123456789abcdefghij", "…ghij"},
		{"  github_pat_ABCxyz1234  ", "…1234"},
	}
	for _, c := range cases {
		if got := updateTokenHint(c.in); got != c.want {
			t.Fatalf("updateTokenHint(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}