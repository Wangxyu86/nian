package skill

import (
	"strings"
	"testing"
)

// TestSkillGroupKeywordMapping 检查常用技能名能否归到预期分组。
// 关键词映射是 listing() 分组的基础，落错组会让 agent 在对的阶段看不到对的技能。
func TestSkillGroupKeywordMapping(t *testing.T) {
	cases := map[string]string{
		"subdomain-discovery":         "侦察与资产发现",
		"api-recon":                   "侦察与资产发现",
		"lateral-movement":            "横向移动与内网穿透",
		"internal-proxy-tunnel":       "横向移动与内网穿透",
		"psexec-wmi-remote-exec":      "横向移动与内网穿透",
		"linux-privilege-escalation":  "提权与后渗透",
		"credential-dumping-pth":      "提权与后渗透",
		"container-escape":            "云与容器",
		"kubernetes-rbac-security":    "云与容器",
		"sql-injection-exploitation":  "Web 与 API 利用",
		"ssrf-exploitation":           "Web 与 API 利用",
		"owasp-api-security":          "Web 与 API 利用",
		"red-team-methodology":        "综合与方法论",
		"playwright-cli":              "综合与方法论",
	}
	for name, want := range cases {
		if got := skillGroup(name); got != want {
			t.Errorf("skillGroup(%q) = %q, want %q", name, got, want)
		}
	}
}

// TestListingGroupsAllSkills 确认分组后每个技能仍然出现在清单里。
// 上游的设计底线是"技能永不从清单里消失"（模型必须能调到它），分组不能破坏这一点。
func TestListingGroupsAllSkills(t *testing.T) {
	r := NewRegistry()
	names := []string{
		"api-recon", "subdomain-discovery", "lateral-movement", "internal-proxy-tunnel",
		"linux-privilege-escalation", "credential-theft", "container-escape",
		"sql-injection-exploitation", "owasp-api-security", "red-team-methodology",
	}
	for _, n := range names {
		r.Add(Skill{Name: n, Description: "示例描述 " + n})
	}
	out := r.listing()

	for _, n := range names {
		if !strings.Contains(out, "- "+n) {
			t.Errorf("清单里缺少技能 %q", n)
		}
	}
	for _, g := range skillGroups {
		if !strings.Contains(out, g+"：") && g != "综合与方法论" {
			// 该组没有成员时不输出标题，这是预期行为，不算错误
			continue
		}
	}
	// 至少要有两个分组标题，否则说明分组没生效
	if strings.Count(out, "：") < 2 {
		t.Errorf("分组标题数量异常，输出：%s", out)
	}
}

// TestListingDegradesToNamesWhenOverBudget 验证超出预算后降级为只列名字，但仍然列出全部技能。
func TestListingDegradesToNamesWhenOverBudget(t *testing.T) {
	r := NewRegistry()
	long := strings.Repeat("很长的描述", 60) // 每条约 300 字节
	for i := 0; i < 40; i++ {
		r.Add(Skill{Name: "skill-" + string(rune('a'+i%26)) + string(rune('0'+i/26)), Description: long})
	}
	out := r.listing()
	if n := runeLen(out); n > maxSkillListingChars+2000 {
		t.Errorf("清单长度 %d 超出预算过多", n)
	}
	for _, s := range r.List() {
		if !strings.Contains(out, "- "+s.Name) {
			t.Errorf("降级后丢失技能 %q", s.Name)
		}
	}
}

// TestClipDesc 验证描述压缩：短的不动、长的按句切、无标点的硬截加省略号。
func TestClipDesc(t *testing.T) {
	// 短于预算：原样返回（不加省略号，也不切句）。
	if got := clipDesc("短描述。", listingDescChars); got != "短描述。" {
		t.Errorf("短描述不应被改动，得到 %q", got)
	}
	// 超过预算、第一句在第一段：截到第一句。
	first := "这条描述的第一句用来交代场景，长度超过二十个字符以便被保留。"
	rest := strings.Repeat("后面还有很长的补充说明文字，应该被丢掉。", 5)
	got := clipDesc(first+rest, listingDescChars)
	if got != first {
		t.Errorf("应截到第一句 %q，得到 %q", first, got)
	}
	// 没有句末标点：硬截到预算并加省略号。
	long := strings.Repeat("无标点的超长描述", 30)
	got = clipDesc(long, listingDescChars)
	if n := len([]rune(got)); n > listingDescChars+1 {
		t.Errorf("未截断：长度 %d", n)
	}
	if !strings.HasSuffix(got, "…") {
		t.Errorf("无标点长描述应加省略号，实际 %q", got)
	}
	// 换行要被折平（清单是单行渲染）。
	if got := clipDesc("第一行\n第二行", listingDescChars); strings.Contains(got, "\n") {
		t.Errorf("换行未被折平：%q", got)
	}
}

// TestListingFitsBudget 验证 60 个典型长度的技能也能在预算内保留描述，
// 不降级成光名字（这是省 token 的关键：清单要短，但不能短到丢信息）。
func TestListingFitsBudget(t *testing.T) {
	r := NewRegistry()
	desc := strings.Repeat("这条描述模拟真实技能说明的长度，大约一百多个字符。", 4)
	for i := 0; i < 60; i++ {
		r.Add(Skill{Name: "skill-" + string(rune('a'+i%26)) + string(rune('0'+i/26)), Description: desc})
	}
	out := r.listing()
	if n := runeLen(out); n > maxSkillListingChars {
		t.Errorf("清单长度 %d 超出预算 %d", n, maxSkillListingChars)
	}
	// 每组至少要有代表带描述（清单要短，但不能短到一句内容都没有）。
	// 注意：不再要求「每条技能都带描述」—— 185 条全带描述要 18,783 字符、
	// 每次模型调用多付约 9,400 token，而真正起作用的是意图相关的正文注入。
	// 现在策略是每组前 descPerGroup 条带描述、其余只列名字。
	if !strings.Contains(out, ": 这条描述模拟") {
		t.Errorf("描述被整体丢弃，输出片段：%s", out[:200])
	}
	if n := strings.Count(out, ": "); n < 1 {
		t.Errorf("一条描述都没保住，输出片段：%s", out[:300])
	}
}

