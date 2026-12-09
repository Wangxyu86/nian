package selfupdate

import "testing"

// 编解码必须可逆，否则 CI 写进二进制的密文在运行时解不出来，一键更新会静默退回匿名。
func TestTokenRoundTrip(t *testing.T) {
	cases := []string{
		"github_pat_11ABCdefGHIjklMNOpqrSTUvwXYZ0123456789",
		"ghp_0123456789abcdefghijklmnopqrstuvwx",
		"  padded token  ",
	}
	for _, c := range cases {
		enc := EncodeToken(c)
		if enc == "" {
			t.Fatalf("EncodeToken(%q) 为空", c)
		}
		if enc == c {
			t.Fatalf("密文与明文相同，编码没有生效")
		}
		if got := decodeToken(enc); got != trimSpace(c) {
			t.Fatalf("往返失败：want %q, got %q", trimSpace(c), got)
		}
	}
}

func trimSpace(s string) string {
	start, end := 0, len(s)
	for start < end && (s[start] == ' ' || s[start] == '\t' || s[start] == '\n') {
		start++
	}
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t' || s[end-1] == '\n') {
		end--
	}
	return s[start:end]
}

// 空输入必须返回空串而不是报错——本地构建没有内置令牌，这是正常路径。
func TestTokenEmpty(t *testing.T) {
	if got := EncodeToken(""); got != "" {
		t.Fatalf("EncodeToken(\"\") = %q, want empty", got)
	}
	if got := decodeToken(""); got != "" {
		t.Fatalf("decodeToken(\"\") = %q, want empty", got)
	}
	if got := decodeToken("!!!not base64!!!"); got != "" {
		t.Fatalf("非法密文应返回空串，got %q", got)
	}
}