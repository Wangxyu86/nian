package selfupdate

import "testing"

// TestNormalizeRepo 覆盖「更新地址」输入的各种写法：只允许 GitHub 仓库，
// https 之外（http://、别的域名）一律拒绝——这是放开可配置更新源后保留的安全闸门之一。
func TestNormalizeRepo(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", "", false},
		{"owner/repo", "owner/repo", false},
		{"Owner/Repo.Name", "Owner/Repo.Name", false},
		{"https://github.com/owner/repo", "owner/repo", false},
		{"https://github.com/owner/repo.git", "owner/repo", false},
		{"https://github.com/owner/repo/", "owner/repo", false},
		{"github.com/owner/repo", "owner/repo", false},
		{"  https://www.github.com/owner/repo  ", "owner/repo", false},
		{"https://gitlab.com/owner/repo", "", true},
		{"http://github.com/owner/repo", "", true},
		{"owner", "", true},
		{"a/b/c", "", true},
		{"owner/re po", "", true},
	}
	for _, c := range cases {
		got, err := NormalizeRepo(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("NormalizeRepo(%q) 期望报错，实际得到 %q", c.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("NormalizeRepo(%q) 意外报错: %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("NormalizeRepo(%q) = %q, 期望 %q", c.in, got, c.want)
		}
	}
}
