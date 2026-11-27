package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"

	actool "antifox/engine/tool"
)

// arsenalMaxLines 是单次返回的最大行数：字典动辄几十万行，整篇塞进上下文
// 既浪费 token 又会让模型只看开头。宁可让它多查几次。
const arsenalMaxLines = 200

// arsenalMaxBytes 是单次返回的字节上限（中文/长行保护）。
const arsenalMaxBytes = 24 << 10

// arsenal 是内置安全数据（字典 / payload 模板 / CVE 笔记）的查询工具。
//
// 为什么要有这个工具：agent 要跑 hydra 爆破时需要"这里该用哪本字典"，
// 要打某个中间件时需要"这个 CVE 的验证 payload 长什么样"。让模型凭记忆写
// 字典等于让它编造，所以给它一条只读通道，按需取一小段。
func (t *ToolSet) arsenal() actool.CoreTool {
	return readTool(
		"arsenal",
		"查询内置安全数据（本地字典 / payload 模板 / CVE 笔记），只读。\n"+
			"用法：\n"+
			"• action=list：列目录。path 留空看根目录，给 path 看子目录（返回文件名 + 大小 + 行数）。\n"+
			"• action=read：读文件。必须给 path；mode=head(默认，前 N 行) / tail(末 N 行) / random(随机抽 N 行，适合大字典抽样) / search(含 keyword 的行)。\n"+
			"• lines：返回行数，默认 40，上限 200。\n"+
			"目录结构：dict/（密码、用户名、目录、子域、端口字典）、payload/（各类漏洞的验证 payload 与说明）、vuln/（CVE 与中间件漏洞笔记）。\n"+
			"用法建议：爆破前列一下 dict/auth 看有哪些现成字典，别自己编弱口令；打具体组件前先 search vuln/ 看有没有现成验证步骤。\n"+
			"注意：数据是别人整理的，结论要自己验证；只在授权范围内使用。",
		obj(map[string]any{
			"action":  str("list 或 read"),
			"path":    str("相对路径，如 dict/auth/password 或 payload/INDEX.md"),
			"mode":    str("read 时使用：head / tail / random / search，默认 head"),
			"keyword": str("search 模式的关键字（大小写不敏感）"),
			"lines":   intp("返回行数，默认 40，上限 200"),
		}),
		t.runArsenal,
	)
}

func (t *ToolSet) runArsenal(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
	if strings.TrimSpace(t.arsenalRoot) == "" {
		return actool.Errorf("arsenal 未启用：服务器没有配置安全数据目录"), nil
	}
	var a struct {
		Action  string `json:"action"`
		Path    string `json:"path"`
		Mode    string `json:"mode"`
		Keyword string `json:"keyword"`
		Lines   int    `json:"lines"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return actool.Errorf(fmt.Sprintf("参数解析失败: %v", err)), nil
	}
	root, err := filepath.Abs(t.arsenalRoot)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("数据目录无效: %v", err)), nil
	}
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		return actool.Errorf(fmt.Sprintf("数据目录不存在: %s", root)), nil
	}

	action := strings.ToLower(strings.TrimSpace(a.Action))
	if action == "" {
		action = "list"
	}
	rel := strings.TrimSpace(a.Path)

	// 路径必须落在 root 内：Clean 掉 .. 之后再做前缀判断。
	full := root
	if rel != "" {
		full = filepath.Clean(filepath.Join(root, rel))
		if full != root && !strings.HasPrefix(full, root+string(os.PathSeparator)) {
			return actool.Errorf("path 只能指向数据目录内部"), nil
		}
	}

	switch action {
	case "list":
		return t.arsenalList(full, root, rel)
	case "read":
		if rel == "" {
			return actool.Errorf("read 需要 path"), nil
		}
		return t.arsenalRead(full, rel, a.Mode, a.Keyword, a.Lines)
	default:
		return actool.Errorf(fmt.Sprintf("不支持的 action: %s（只能是 list 或 read）", a.Action)), nil
	}
}

func (t *ToolSet) arsenalList(full, root, rel string) (actool.Result, error) {
	entries, err := os.ReadDir(full)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("列目录失败: %v", err)), nil
	}
	var b strings.Builder
	label := rel
	if label == "" {
		label = "(根)"
	}
	fmt.Fprintf(&b, "目录 %s 下有 %d 项：\n", label, len(entries))
	shown := 0
	for _, e := range entries {
		if shown >= 300 {
			fmt.Fprintf(&b, "…（还有 %d 项未列出，用更具体的 path 缩小范围）\n", len(entries)-shown)
			break
		}
		name := e.Name()
		p := filepath.Join(full, name)
		if e.IsDir() {
			sub, _ := os.ReadDir(p)
			fmt.Fprintf(&b, "  %s/  (%d 项)\n", name, len(sub))
		} else {
			st, _ := e.Info()
			size := int64(0)
			if st != nil {
				size = st.Size()
			}
			lines := countLines(p, 200000)
			fmt.Fprintf(&b, "  %s  (%s, 约 %d 行)\n", name, humanSize(size), lines)
		}
		shown++
	}
	return actool.Text(b.String()), nil
}

func (t *ToolSet) arsenalRead(full, rel, mode, keyword string, lines int) (actool.Result, error) {
	st, err := os.Stat(full)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("文件不存在: %s", rel)), nil
	}
	if st.IsDir() {
		return actool.Errorf(fmt.Sprintf("%s 是目录，请用 action=list", rel)), nil
	}
	if lines <= 0 {
		lines = 40
	}
	if lines > arsenalMaxLines {
		lines = arsenalMaxLines
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "head"
	}

	all, err := readLines(full)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("读取失败: %v", err)), nil
	}
	total := len(all)
	var picked []string
	note := ""
	switch mode {
	case "head":
		picked, note = takeHead(all, lines)
	case "tail":
		picked, note = takeTail(all, lines)
	case "random":
		picked = takeRandom(all, lines)
		note = fmt.Sprintf("（从 %d 行中随机抽 %d 行；要可复现就别用 random，改用 head/tail/search）", total, len(picked))
	case "search":
		kw := strings.TrimSpace(keyword)
		if kw == "" {
			return actool.Errorf("search 模式需要 keyword"), nil
		}
		picked, note = takeSearch(all, kw, lines)
	default:
		return actool.Errorf(fmt.Sprintf("不支持的 mode: %s", mode)), nil
	}

	var b strings.Builder
	fmt.Fprintf(&b, "文件 %s（共 %d 行）%s\n", rel, total, note)
	used := 0
	for _, ln := range picked {
		if used+len(ln) > arsenalMaxBytes {
			b.WriteString("…（已达单次返回上限，用 lines 取更少或更精确的行段）\n")
			break
		}
		used += len(ln)
		b.WriteString(ln)
		b.WriteString("\n")
	}
	if len(picked) == 0 {
		b.WriteString("（没有匹配的行）\n")
	}
	return actool.Text(b.String()), nil
}

func takeHead(all []string, n int) ([]string, string) {
	if len(all) <= n {
		return all, ""
	}
	return all[:n], fmt.Sprintf("（只返回前 %d 行）", n)
}

func takeTail(all []string, n int) ([]string, string) {
	if len(all) <= n {
		return all, ""
	}
	return all[len(all)-n:], fmt.Sprintf("（只返回最后 %d 行）", n)
}

func takeRandom(all []string, n int) []string {
	if len(all) <= n {
		return all
	}
	// 按行号去重抽，避免同一行出现两次。
	seen := make(map[int]struct{}, n)
	out := make([]string, 0, n)
	for len(out) < n {
		i := rand.Intn(len(all))
		if _, dup := seen[i]; dup {
			continue
		}
		seen[i] = struct{}{}
		if strings.TrimSpace(all[i]) == "" {
			continue
		}
		out = append(out, all[i])
	}
	return out
}

func takeSearch(all []string, kw string, n int) ([]string, string) {
	low := strings.ToLower(kw)
	out := make([]string, 0, n)
	for _, ln := range all {
		if strings.Contains(strings.ToLower(ln), low) {
			out = append(out, ln)
			if len(out) >= n {
				break
			}
		}
	}
	return out, fmt.Sprintf("（匹配 %q，最多返回 %d 行）", kw, n)
}

func readLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out, sc.Err()
}

func countLines(path string, stopAt int) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	n := 0
	for sc.Scan() {
		n++
		if n >= stopAt {
			return n
		}
	}
	return n
}

func humanSize(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}
