package tool

import "testing"

// 降权（RunAs 非空）时，命令必须带 umask 077 前缀：否则 agent 写出的中间产物是
// 644，别的任务的 agent 猜到文件名（probe_8100.html 之类）就能读走别人的战果。
func TestWithSandboxUmask(t *testing.T) {
	cases := []struct {
		name    string
		command string
		runAs   string
		want    string
	}{
		{"降权时加前缀", "nmap -sT 127.0.0.1", "antf-42", "umask 077; nmap -sT 127.0.0.1"},
		{"未降权保持原样", "nmap -sT 127.0.0.1", "", "nmap -sT 127.0.0.1"},
		{"空白用户名按未降权处理", "id", "   ", "id"},
	}
	for _, c := range cases {
		if got := withSandboxUmask(c.command, c.runAs); got != c.want {
			t.Errorf("%s: withSandboxUmask(%q, %q) = %q，想要 %q", c.name, c.command, c.runAs, got, c.want)
		}
	}
}
