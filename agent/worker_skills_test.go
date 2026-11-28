package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"antifox/db"
)

// 造一个最小技能库：<root>/<name>/SKILL.md（带 frontmatter）。
func writeTestSkill(t *testing.T, root, name, desc, instructions string) {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	md := "---\nname: " + name + "\ndescription: " + desc + "\n---\n\n" + instructions + "\n"
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(md), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func intentWithSummary(s string) *db.Node {
	b, _ := json.Marshal(map[string]any{"summary": s, "priority": 5})
	return &db.Node{ID: 1, Kind: "intent", Payload: b}
}

func TestSkillsForIntentInjectsNamedSkill(t *testing.T) {
	root := t.TempDir()
	writeTestSkill(t, root, "linux-privilege-escalation", "提权手法", "先跑 linpeas，再看 SUID。")
	writeTestSkill(t, root, "lateral-movement", "横向移动", "先看凭据复用。")

	w := &Worker{}
	w.SetSkillDir(root)

	got := w.skillsForIntent(intentWithSummary("用 linux-privilege-escalation 的手法把 web 用户提到 root"))
	if !strings.Contains(got, "本意图相关的技能") {
		t.Fatalf("应当注入技能段，实际: %q", got)
	}
	if !strings.Contains(got, "先跑 linpeas") {
		t.Fatalf("应当带上技能正文，实际: %q", got)
	}
	if strings.Contains(got, "先看凭据复用") {
		t.Fatalf("没点名的技能不该被注入，实际: %q", got)
	}
}

func TestSkillsForIntentEmptyWhenNotNamed(t *testing.T) {
	root := t.TempDir()
	writeTestSkill(t, root, "linux-privilege-escalation", "提权手法", "先跑 linpeas。")

	w := &Worker{}
	w.SetSkillDir(root)

	if got := w.skillsForIntent(intentWithSummary("扫一下目录，找备份文件")); got != "" {
		t.Fatalf("没点名时不该注入，实际: %q", got)
	}
}

func TestSkillsForIntentNoDir(t *testing.T) {
	w := &Worker{}
	if got := w.skillsForIntent(intentWithSummary("用 linux-privilege-escalation")); got != "" {
		t.Fatalf("没有技能目录时应当返回空，实际: %q", got)
	}
}

func TestSkillsForIntentNilIntent(t *testing.T) {
	root := t.TempDir()
	writeTestSkill(t, root, "x", "d", "body")
	w := &Worker{}
	w.SetSkillDir(root)
	if got := w.skillsForIntent(nil); got != "" {
		t.Fatalf("intent 为 nil 时应当返回空，实际: %q", got)
	}
}

// 命中两个以上技能时只取前两个，避免 system 被撑爆。
func TestSkillsForIntentCapsAtTwo(t *testing.T) {
	root := t.TempDir()
	for _, n := range []string{"skill-a", "skill-b", "skill-c"} {
		writeTestSkill(t, root, n, "d", "body-"+n)
	}
	w := &Worker{}
	w.SetSkillDir(root)
	got := w.skillsForIntent(intentWithSummary("先 skill-a 再 skill-b 再 skill-c"))
	if n := strings.Count(got, "### "); n != 2 {
		t.Fatalf("最多注入两个技能，实际 %d 个: %q", n, got)
	}
}

// 兜底映射必须覆盖后来导入的红队技能：planner 没点名时也要能靠动作词命中。
// 这条在导入 59 条红队技能后特别重要 —— 它们的中文触发词（域控、票据、C2、
// 横向）在原表里一个都没有，等于导入了却永远注入不到正文。
func TestSkillHintsCoverRedTeamSkills(t *testing.T) {
	root := t.TempDir()
	for _, n := range []string{
		"exploiting-kerberoasting-with-impacket",
		"exploiting-zerologon-vulnerability-cve-2020-1472",
		"moving-laterally-with-netexec",
		"building-c2-infrastructure-with-sliver-framework",
		"relaying-ntlm-for-adcs-esc8",
	} {
		writeTestSkill(t, root, n, "d", "body-"+n)
	}
	w := &Worker{}
	w.SetSkillDir(root)

	cases := []struct{ intent, want string }{
		{"对域内账号做 kerberoasting，拿服务票据离线爆破", "exploiting-kerberoasting-with-impacket"},
		{"打 zerologon 拿域控", "exploiting-zerologon-vulnerability-cve-2020-1472"},
		{"用 netexec 做横向，复用本地管理员哈希", "moving-laterally-with-netexec"},
		{"先搭个 c2 监听器，再回连出来", "building-c2-infrastructure-with-sliver-framework"},
		{"做 NTLM 中继打到 ADCS", "relaying-ntlm-for-adcs-esc8"},
	}
	for _, c := range cases {
		got := w.skillsForIntent(intentWithSummary(c.intent))
		if !strings.Contains(got, c.want) {
			t.Errorf("意图 %q 应当命中 %s，实际注入: %q", c.intent, c.want, got)
		}
	}
}

// AI / LLM 攻击技能的兜底映射。这一类的意图里常同时出现「注入」「越权」等词，
// 如果映射排在 sql/注入 那组之后就会被抢走 —— 这条测试守的就是那个顺序。
func TestSkillHintsCoverAISkills(t *testing.T) {
	root := t.TempDir()
	for _, n := range []string{
		"testing-for-system-prompt-leakage",
		"testing-prompt-injection-in-rag-pipelines",
		"detecting-indirect-prompt-injection",
		"red-teaming-llms-with-garak",
		"orchestrating-llm-attacks-with-pyrit",
	} {
		writeTestSkill(t, root, n, "d", "body-"+n)
	}
	w := &Worker{}
	w.SetSkillDir(root)

	cases := []struct{ intent, want string }{
		{"测试这个聊天机器人是否存在提示词注入，能否套出系统提示词", "testing-for-system-prompt-leakage"},
		{"尝试越狱这个 AI 客服", "testing-for-system-prompt-leakage"},
		{"在上传的文档里藏指令，测试间接注入", "detecting-indirect-prompt-injection"},
		{"测试 RAG 管道的提示词注入", "testing-prompt-injection-in-rag-pipelines"},
		{"对大模型应用做一轮红队测试", "red-teaming-llms-with-garak"},
	}
	for _, c := range cases {
		got := w.skillsForIntent(intentWithSummary(c.intent))
		if !strings.Contains(got, c.want) {
			t.Errorf("意图 %q 应当命中 %s，实际注入: %q", c.intent, c.want, got)
		}
	}
}
