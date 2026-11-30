// Package skill implements the skill system: named, reusable instruction packages
// the agent can invoke on demand. The format follows the agentskills.io open
// standard — a SKILL.md with YAML frontmatter (name, description, and optional
// license/compatibility fields) followed by Markdown instructions.
package skill

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"antifox/engine/llm"
	"antifox/engine/permission"
	"antifox/engine/tool"
	"gopkg.in/yaml.v3"
)

// Skill is one invokable instruction package.
// Fields align with the agentskills.io specification:
//   - Name and Description are required
//   - License, Compatibility are optional standard fields
//   - WhenToUse is kept for backwards compatibility (pre-spec skills used it;
//     new skills should fold this into Description instead)
type Skill struct {
	Name          string
	Description   string
	License       string
	Compatibility string
	WhenToUse     string // legacy; new skills use Description for when-to-use
	Instructions  string
	// MCPs names MCP servers this skill unlocks when invoked (frontmatter `mcps:`).
	// Hosts use this to reveal + unlock those servers' deferred tools on load — see
	// Registry.OnInvoke.
	MCPs []string
	// Dir is the directory that contains this skill's SKILL.md file.
	// Empty for skills loaded from sources other than the filesystem.
	Dir string
}

// Registry is a name-indexed set of skills.
type Registry struct {
	order  []string
	byName map[string]Skill
	// OnInvoke, if set, is called when a skill is invoked (before its instructions
	// are returned). Its return string is appended to the tool output — hosts use it
	// to reveal + unlock the skill's MCPs (e.g. append a deferred-tools name block
	// and add those tools to the session unlock set). Side effects (unlocking) run
	// here too.
	OnInvoke func(Skill) string
}

// NewRegistry builds a registry from skills.
func NewRegistry(skills ...Skill) *Registry {
	r := &Registry{byName: map[string]Skill{}}
	for _, s := range skills {
		r.Add(s)
	}
	return r
}

// Add registers (or replaces) a skill.
func (r *Registry) Add(s Skill) {
	if _, ok := r.byName[s.Name]; !ok {
		r.order = append(r.order, s.Name)
	}
	r.byName[s.Name] = s
}

// Get returns a skill by name.
func (r *Registry) Get(name string) (Skill, bool) {
	s, ok := r.byName[name]
	return s, ok
}

// List returns skills in registration order.
func (r *Registry) List() []Skill {
	out := make([]Skill, 0, len(r.order))
	for _, n := range r.order {
		out = append(out, r.byName[n])
	}
	return out
}

// Tool returns the Skill tool bound to this registry. Invoking it with a skill
// Listing budget: the available-skills block is regenerated every turn inside
// the Skill tool's prompt, so a large registry would inflate context on every
// request. Cap the total and clip over-long descriptions; once the budget is hit
// the remaining skills degrade to name-only (never dropped — the model must
// still be able to invoke them).
const (
	// maxSkillListingChars 是整份清单的预算，按"字符数"（rune）计，
	// 不是字节数——中文技能描述一个汉字 3 字节，按字节算会让预算早三倍用光。
	// 6000 字符约合 4000 token，够 60 个技能各带一句话描述。
	// 8000 时只能容纳约 85 条技能描述（实测：149 条技能全带描述需要
	// 13401 字符）。技能涨到 149 条后，顺序累加会让「横向移动」「云与容器」
	// 「综合与方法论」三组整体降级成只有名字——而横向正是 HW 场景的核心。
	// 提到 14000 可让 149 条全部带描述；技能再涨到 179 条（追加了 Web 注入、
	// API 授权、容器逃逸、网络无线这批）后需要约 19700，故提到 20000。
	// 再多就用下面的按组轮转兜底，保证不会出现「某几组永远看不到描述」。
	// 代价是每轮 system prompt 多约 5000 字符（≈1200 token），相对于一次
	// 任务动辄几十万的消耗可以忽略，而少一条技能正文的损失远大于此。
	maxSkillListingChars = 12000
	// listingDescChars 是"清单里每条技能允许出现的描述长度"。
	//
	// 与完整描述分开的原因：清单每轮都进 system prompt，而 59 个技能 ×
	// 每条约 300 字的描述 = 近 18K 字符，直接把预算顶穿、后半段全降级成
	// 光名字（模型反而更挑不准）。实测二开版比原版多花 15~25% token，技能
	// 清单是主要来源。截到第一句话（约 90 字）后整份清单落在 6K 字符内，
	// 既不降级也省一半上下文；完整描述仍在技能正文里，模型调用时能看到。
	listingDescChars = 90

	// descPerGroup 是每组最多带几条描述。
	//
	// 清单的价值是「让模型知道有这个类别、有个大概印象」，不是把 185 条描述
	// 全塞进 system prompt。实测 185 条全带描述要 18,783 字符，而每次模型调用
	// 都要付这份钱（约 9,400 token）；真正起作用的是意图相关的正文注入
	// （skillHints 兜底 + 意图里点名），清单只需要让模型知道「这类东西存在」。
	// 每组 3 个代表足够达成这个目的，其余只列名字 —— 名字也是必列的，
	// 否则模型无法用 skill 工具调用它。
	descPerGroup = 3
)

// name returns that skill's instructions for the agent to follow.
func (r *Registry) Tool() tool.CoreTool {
	avail := r.listing()
	return tool.Build(tool.Spec{
		Name:        "Skill",
		Description: "Invokes a named skill — a reusable procedure — and returns its step-by-step instructions for you to follow. Use a skill when the task matches one of the available skills below.",
		Prompt:      "Available skills:" + avail,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"name": map[string]any{"type": "string", "description": "The skill to invoke."},
				"args": map[string]any{"type": "string", "description": "Optional additional context for the skill."},
			},
			"required": []any{"name"},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, input json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var in struct {
				Name string `json:"name"`
				Args string `json:"args"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return tool.Result{}, err
			}
			s, ok := r.Get(in.Name)
			if !ok {
				return tool.Errorf(fmt.Sprintf("Error: unknown skill %q. Available: %s", in.Name, strings.Join(r.names(), ", "))), nil
			}
			instructions := s.Instructions
			if s.Dir != "" {
				instructions = strings.ReplaceAll(instructions, "${SKILL_DIR}", s.Dir)
			}
			// The skill's body — instructions plus any caller-supplied context. This
			// travels in an independent user message (Result.Extra) rather than the
			// tool_result, so it reads as standing guidance and so compaction can
			// re-inject it verbatim after a summary boundary (see llm.SkillInvocationMessage
			// + compaction re-injection).
			body := instructions
			if strings.TrimSpace(in.Args) != "" {
				body += "\n\n## Additional context from the caller\n\n" + in.Args
			}
			invocation := llm.SkillInvocationMessage(s.Name, s.Dir, body)

			// The tool_result itself is a short acknowledgement pointing at the
			// injected guidance message.
			ack := fmt.Sprintf("Skill %q loaded. Its instructions were added to the conversation as a separate guidance message — follow them.", s.Name)
			// Host hook: reveal + unlock this skill's MCPs (and any other on-load side
			// effects). Its return text is transient disclosure (deferred-tool names are
			// re-rendered in the system prompt each turn), so it rides on the tool_result.
			if r.OnInvoke != nil {
				if extra := r.OnInvoke(s); extra != "" {
					ack += "\n\n" + extra
				}
			}
			return tool.Result{
				Content: []llm.ContentBlock{llm.TextBlock(ack)},
				Extra:   []llm.Message{invocation},
			}, nil
		},
	})
}

func (r *Registry) names() []string {
	out := append([]string(nil), r.order...)
	sort.Strings(out)
	return out
}

// skillGroups 是技能清单的分组顺序（也决定了列表里各段的先后）：
// 先侦察、再打点、再提权、再横向，最后是云/容器与方法论。
var skillGroups = []string{
	"侦察与资产发现",
	"网络与无线攻击",
	"AI 与 LLM 攻击",
	"Web 与 API 利用",
	"提权与后渗透",
	"横向移动与内网穿透",
	"云与容器",
	"综合与方法论",
}

// skillGroup 按名字里的关键词把技能归到某个用途分组。
//
// 用关键词而不是硬编码清单：新增技能只要名字符合惯例就能自动归位，
// 上游（AntiFox 自带）与本仓库另外导入的技能都能覆盖到。
func skillGroup(name string) string {
	n := strings.ToLower(name)
	has := func(subs ...string) bool {
		for _, s := range subs {
			if strings.Contains(n, s) {
				return true
			}
		}
		return false
	}
	switch {
	case has("recon", "osint", "subdomain", "dns-", "-dns", "fingerprint", "enum", "scan",
		"-source-exposure", "takeover", "bloodhound", "network-penetration", "attack-surface",
		"intelligence-gathering", "reconnaissance"):
		return "侦察与资产发现"
	// 网络与无线放在 Web 之前：performing-packet-injection-attack 这个名字里也含
	// injection，排在 Web 后面就会被 Web 组抢走。
	case has("arp", "ssl-strip", "vlan", "mitm", "man-in-the-middle", "packet", "ipv6", "bgp",
		"wifi", "wireless", "aircrack", "kismet", "netflow", "scapy", "wireshark", "tshark",
		"zeek", "smb", "network-traffic", "network-flow", "wireless-security"):
		return "网络与无线攻击"
	// AI 与 LLM 攻击放在 Web 之前：testing-prompt-injection-in-rag-pipelines
	// 这个名字里也含 injection，排在 Web 之后就会被 Web 组抢走。
	// 关键词刻意避开 "rag"（会误伤 storage/average/fragment）与 "ai"
	// （会误伤 certain/domain），只用带连字符或足够长的词。
	case has("prompt", "llm", "-rag-", "garak", "promptfoo", "pyrit", "jailbreak", "guardrail"):
		return "AI 与 LLM 攻击"
	case has("lateral", "pivot", "tunnel", "proxy", "psexec", "wmi", "winrm", "remote-exec",
		"netexec", "moving-", "internal-network", "internal-reconnaissance"):
		return "横向移动与内网穿透"
	case has("privesc", "privilege", "credential", "hash", "mimikatz", "shell", "post-exploit", "persistence", "pth", "kernel",
		"kerberos", "kerberoast", "ticket", "dcsync", "zerologon", "eternalblue", "ntlm", "relay", "dpapi",
		"delegation", "adcs", "shadow-credential", "c2", "covenant", "sliver", "havoc", "evilginx",
		"phishing", "spearphishing", "social-engineering", "coerc", "active-directory", "ad-",
		"ransomware", "edr", "amsi", "evasion", "exfil", "dump", "nopac", "cve-"):
		return "提权与后渗透"
	case has("cloud", "aws", "azure", "gcp", "iam", "container", "kubernetes", "k8s", "docker",
		"entra", "graphrunner", "rbac", "pod-", "image-", "registry"):
		return "云与容器"
	case has("injection", "xss", "csrf", "ssrf", "xxe", "deserial", "idor", "upload", "logic", "auth", "api", "lfi", "metasploit", "web",
		"hunt-", "sql", "inclusion", "mobile", "iot", "thick-client", "binary-exploitation", "firmware", "hardware",
		"smuggling", "template", "nosql", "prototype", "race", "websocket", "parameter-pollution",
		"cache-", "waf", "host-header", "xml", "access-control", "cors", "redirect", "clickjacking",
		"content-security", "graphql", "jwt", "oauth", "object-level", "function-level",
		"mass-assignment", "csp"):
		return "Web 与 API 利用"
	default:
		return "综合与方法论"
	}
}

// runeLen 返回字符数（rune 数）。清单预算按字符计，避免中英文混排时
// 按字节算导致预算早三倍用光。
func runeLen(s string) int {
	return len([]rune(s))
}

// clipDesc 把技能描述压成"清单里的一行"：折掉换行、截到第一个句末标点
// （最多 limit 个字符）。
//
// 为什么按句子切而不是硬截：技能描述通常是"做什么。什么时候用。"，第一句
// 已经足够让模型判断该不该选它；硬截会切在半句话上，反而更难判断。
func clipDesc(s string, limit int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if s == "" {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= limit {
		return s
	}
	// 在 limit 个字符范围内找**第一个**有意义的句末标点就收。
	// 取第一个而不是最后一个：技能描述的第一句通常就是"做什么"，
	// 越往后越是细节，多留只会白占清单预算。
	for i, r := range runes[:limit] {
		end := false
		switch r {
		case '。', '；', ';', '！', '!', '？', '?':
			end = true
		case '.':
			// 英文句号后面要跟空格，避免把 1.2.3 这种版本号切开。
			if i+1 < len(runes) && runes[i+1] == ' ' {
				end = true
			}
		}
		if !end {
			continue
		}
		// 太靠前的标点（如"侦察。"只有三个字）信息量不够，继续往后找。
		if i+1 < 20 {
			continue
		}
		return strings.TrimSpace(string(runes[:i+1]))
	}
	return strings.TrimSpace(string(runes[:limit])) + "…"
}

// listing renders the available-skills block grouped by purpose
// ("<group>:" then "- name: description" per skill), clipping long
// descriptions and degrading to name-only once maxSkillListingChars is
// reached. Skills are never dropped — the model must be able to invoke each.
//
// 分组的意义：技能从 26 个涨到 55 个之后，一条平铺清单让模型很难在
// "现在该用哪个"上做决定；按用途分段后，它可以先定位到自己所处的阶段
// （侦察 / 打点 / 提权 / 横向）再在少数几条里挑。
func (r *Registry) listing() string {
	byGroup := make(map[string][]Skill, len(skillGroups))
	for _, s := range r.List() {
		g := skillGroup(s.Name)
		byGroup[g] = append(byGroup[g], s)
	}

	// 哪些技能能带描述，按分组轮转决定：每组轮流取一条加描述，预算用完为止。
	//
	// 之所以不是顺序累加：149 条技能按「侦察→Web→提权→横向→云→综合」分组
	// 排序，顺序累加会把预算全部用在前面几组，横向移动和云容器整体降级成
	// 只有名字。而清单里的描述是模型挑技能的唯一依据——没有描述的技能等于
	// 藏起来了。轮转保证每组都能分到描述，代价是每组的条目数变少。
	withDesc := make(map[string]bool, len(r.List()))
	cursor := make(map[string]int, len(skillGroups))
	used := 0
	for used < maxSkillListingChars {
		progressed := false
		for _, g := range skillGroups {
			items := byGroup[g]
			i := cursor[g]
			if i >= len(items) || i >= descPerGroup || used >= maxSkillListingChars {
				continue
			}
			s := items[i]
			cursor[g] = i + 1
			progressed = true
			desc := clipDesc(skillDesc(s), listingDescChars)
			cost := runeLen("\n- ") + runeLen(s.Name) + 2 + runeLen(desc)
			if used+cost > maxSkillListingChars {
				continue
			}
			withDesc[g+"\x00"+s.Name] = true
			used += cost
		}
		if !progressed {
			break
		}
	}

	var b strings.Builder
	for _, g := range skillGroups {
		items := byGroup[g]
		if len(items) == 0 {
			continue
		}
		b.WriteString("\n\n" + g + "：")
		for _, s := range items {
			line := "\n- " + s.Name
			if withDesc[g+"\x00"+s.Name] {
				line += ": " + clipDesc(skillDesc(s), listingDescChars)
			}
			b.WriteString(line)
		}
	}
	return b.String()
}

// skillDesc 返回清单里展示的描述：优先 Description，
// 只对还没更新过的老技能回落到 WhenToUse。
func skillDesc(s Skill) string {
	if s.Description != "" {
		return s.Description
	}
	return s.WhenToUse
}

// LoadDir loads skills from a directory. Each skill is a subdirectory containing
// SKILL.md (or a bare .md file) with YAML frontmatter following the agentskills.io
// specification (name, description, and optional license/compatibility fields).
func LoadDir(dir string) (*Registry, error) {
	r := NewRegistry()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		var path string
		switch {
		case e.IsDir():
			p := filepath.Join(dir, e.Name(), "SKILL.md")
			if _, statErr := os.Stat(p); statErr == nil {
				path = p
			}
		case strings.HasSuffix(e.Name(), ".md"):
			path = filepath.Join(dir, e.Name())
		}
		if path == "" {
			continue
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			continue
		}
		s := parse(string(data))
		if s.Name == "" {
			s.Name = strings.TrimSuffix(e.Name(), ".md")
		}
		if e.IsDir() {
			s.Dir = filepath.Join(dir, e.Name())
		} else {
			s.Dir = dir
		}
		r.Add(s)
	}
	return r, nil
}

// frontmatter is the YAML head of a SKILL.md. Recognised keys follow the
// agentskills.io specification (name, description, license, compatibility);
// whenToUse / when_to_use and mcps / mcp are accepted for compatibility.
type frontmatter struct {
	Name          string       `yaml:"name"`
	Description   string       `yaml:"description"`
	License       string       `yaml:"license"`
	Compatibility string       `yaml:"compatibility"`
	WhenToUse     string       `yaml:"whenToUse"`
	WhenToUseUS   string       `yaml:"when_to_use"`
	MCPs          stringOrList `yaml:"mcps"`
	MCP           stringOrList `yaml:"mcp"`
}

// parse extracts YAML frontmatter and body from a SKILL.md file using a real
// YAML parser (multi-line values, quoted colons, block/flow lists all work).
// Malformed frontmatter degrades gracefully: the fields stay empty and the body
// still loads, so a bad header never drops the whole skill.
func parse(s string) Skill {
	var sk Skill
	body := s
	if strings.HasPrefix(s, "---") {
		rest := strings.TrimLeft(strings.TrimPrefix(s, "---"), "\r\n")
		if i := strings.Index(rest, "\n---"); i >= 0 {
			head := rest[:i]
			body = strings.TrimLeft(rest[i+len("\n---"):], "-\r\n")
			var fm frontmatter
			if err := yaml.Unmarshal([]byte(head), &fm); err == nil {
				sk.Name = fm.Name
				sk.Description = fm.Description
				sk.License = fm.License
				sk.Compatibility = fm.Compatibility
				sk.WhenToUse = fm.WhenToUse
				if sk.WhenToUse == "" {
					sk.WhenToUse = fm.WhenToUseUS
				}
				sk.MCPs = fm.MCPs
				if sk.MCPs == nil {
					sk.MCPs = fm.MCP
				}
			}
		}
	}
	sk.Instructions = strings.TrimSpace(body)
	return sk
}

// stringOrList accepts a frontmatter value written either as a scalar
// ("a" or "a, b") or as a YAML list ([a, b] / block form) and normalises it to a
// trimmed, non-empty []string.
type stringOrList []string

func (s *stringOrList) UnmarshalYAML(value *yaml.Node) error {
	var str string
	if err := value.Decode(&str); err == nil {
		*s = parseList(str)
		return nil
	}
	var list []string
	if err := value.Decode(&list); err == nil {
		out := make([]string, 0, len(list))
		for _, p := range list {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		if len(out) > 0 {
			*s = out
		}
		return nil
	}
	return nil // unparseable → leave nil rather than fail the whole skill
}

// parseList splits a scalar list value ("a, b" or "[a, b]", quotes optional).
func parseList(v string) []string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "[")
	v = strings.TrimSuffix(v, "]")
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(strings.Trim(p, `"' `)); p != "" {
			out = append(out, p)
		}
	}
	return out
}
