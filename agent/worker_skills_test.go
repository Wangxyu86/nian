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
