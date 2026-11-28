package db

import (
	"regexp"
	"strings"
)

// vulnClassAliases 把中英文混写的漏洞分类收敛到同一个规范 key。
//
// 背景（实测）：同一个 /download 路径遍历，一个 worker 报「路径遍历/任意文件读取」，
// 另一个报「path_traversal」，光做字符串归一认不出是同一个洞，报告里就出现两条；
// 同一个 backup.zip 弱口令接管也被拆成「弱口令 / 使用泄露凭据登录导致管理后台接管」
// 与「未授权敏感文件泄露导致弱口令凭证获取管理员后台权限」两条。
//
// 匹配规则：vulnclass（已归一化）里【包含】任一子串即归到该 key。
// 只在语义确实相同的情况下加别名，避免把两个不同的洞误合并。
var vulnClassAliases = []struct {
	key  string
	subs []string
}{
	{"path_traversal", []string{"路径遍历", "目录遍历", "任意文件读取", "任意文件读", "path_traversal", "path traversal", "directory traversal", "lfi", "local file inclusion"}},
	// unauth_access 排在 weak_credentials 之前：「信息泄露（…凭据泄露）」这种分类是信息泄露大类，
	// 不是弱口令；而「弱口令 / 使用泄露凭据登录…」不含「信息泄露」，仍会落到 weak_credentials。
	{"unauth_access", []string{"未授权访问", "未授权可达", "未授权信息", "unauthorized access", "broken access control", "unauthenticated information", "信息泄露", "信息暴露", "信息泄露导致", "information disclosure", "information exposure"}},
	{"weak_credentials", []string{"弱口令", "弱密码", "默认口令", "默认密码", "弱凭据", "weak credential", "weak password", "weak-password", "default credential", "default password", "hardcoded credential", "硬编码凭据", "凭据泄露", "凭据窃取", "明文凭据", "credential leak", "credential exposure", "后台接管", "admin takeover"}},
	{"xss", []string{"xss", "跨站脚本", "reflected xss", "stored xss", "反射型", "存储型"}},
	{"sqli", []string{"sql 注入", "sql注入", "sqli", "sql injection", "sql 报错注入", "盲注"}},
	{"file_upload", []string{"任意文件上传", "文件上传", "unrestricted file upload", "arbitrary file upload"}},
	{"idor", []string{"idor", "不安全的直接对象引用"}},
	{"jwt", []string{"jwt 弱密钥", "jwt弱密钥", "jwt secret", "jwt 密钥"}},
	{"ssrf", []string{"ssrf", "服务端请求伪造"}},
	{"rce", []string{"os 命令注入", "os命令注入", "命令注入", "command injection", "远程命令执行", "代码执行", "rce"}},
}

// normVulnClass 把漏洞分类归一化，用于判重。
//
// 匹配顺序上有两个坑（都实测踩过）：
//  1. 括号里常是英文同义注释（「JWT弱密钥/令牌可伪造导致权限提升 (Broken Authentication)」），
//     所以先去括号再比。
//  2. 但有些分类的**关键词只在括号里**：「认证缺陷（弱口令/默认管理员口令导致后台接管）」
//     去掉括号只剩「认证缺陷」，无论如何都对不上「弱口令」，于是与
//     「管理员权限获取 / 明文凭据泄露导致后台接管」判成两个不同的洞——实测任务 52
//     的 149/151 就是这么重复登记的。所以去括号形态匹配不到时，再拿整串匹配一次。
func normVulnClass(s string) string {
	plain := s
	if i := strings.IndexByte(plain, '('); i > 0 {
		plain = plain[:i]
	}
	var cands []string
	for _, c := range []string{plain, s} {
		c = strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(c))), " ")
		if c != "" {
			cands = append(cands, c)
		}
	}
	for _, c := range cands {
		for _, a := range vulnClassAliases {
			for _, sub := range a.subs {
				if strings.Contains(c, sub) {
					return a.key
				}
			}
		}
	}
	if len(cands) == 0 {
		return ""
	}
	return cands[0]
}

// pathInText 抓摘要里提到的具体路径（/download、/search?q=、/admin 之类）。
//
// 判重为什么需要它：同一任务里「/search?q= 反射型 XSS」和「/news?id= 反射型 XSS」
// 是两个不同的洞，只按漏洞类型判重会把它们错误合并、少报一条。实测任务 48
// 就出现了这两条，所以判重必须带上「受影响的具体对象」。
var pathInText = regexp.MustCompile(`/[A-Za-z0-9_\-][A-Za-z0-9_\-./?=&%]{2,}`)

func pathsIn(s string) map[string]struct{} {
	out := map[string]struct{}{}
	for _, m := range pathInText.FindAllString(s, -1) {
		// 去掉查询串与结尾标点，/search?q= 与 /search?q=<payload> 视为同一端点
		if i := strings.IndexByte(m, '?'); i > 0 {
			m = m[:i]
		}
		m = strings.TrimRight(m, ".,;:)'\"")
		if len(m) < 4 {
			continue
		}
		out[m] = struct{}{}
	}
	return out
}

func sharePath(a, b map[string]struct{}) bool {
	for k := range a {
		if _, ok := b[k]; ok {
			return true
		}
	}
	return false
}

// FindDuplicateFinding 找同一任务下已登记的「同一个漏洞」。
//
// 判重依据（任一成立即视为重复）：
//  1. 摘要前 24 个字符完全相同（摘要至少 24 字时才比，避免太短误判）；
//  2. 归一化后的 vulnclass 相同，**且**两条摘要提到同一个具体路径
//     （同一类型 + 同一受影响端点才算同一个洞；同类型不同端点算两个洞）；
//  3. 归一化后的 vulnclass 相同，且两边摘要都没提到任何路径（措辞不同的同一句话，
//     没有端点信息可用来区分，保守按重复处理）。
//
// 背景：多个 worker 可能在不同意图里各自确认同一个洞（实测 lab2 的 JWT 弱密钥
// 被两个 worker 各报了一次），重复登记会让报告里出现两条同义条目、也会虚增
// "发现数"这个最容易被拿去当成绩的指标。反过来，把两条真洞合成一条同样是错。
//
// 为什么不用 SQL 判重：归一化（去括号、别名收敛）必须和 normVulnClass 走同一套
// 逻辑，SQL 里再写一遍等价表达式无法表达别名表，实测导致 alias 完全失效 ——
// 所以改成取出该任务的 findings 在 Go 侧比对（单任务几十条，成本可忽略）。
func (d *DB) FindDuplicateFinding(taskID int64, vulnclass, summary string) (int64, bool, error) {
	vc := normVulnClass(vulnclass)
	summary = strings.TrimSpace(summary)
	head := ""
	if rs := []rune(summary); len(rs) >= 24 {
		head = string(rs[:24])
	}
	mine := pathsIn(summary)

	rows, err := d.Query(`SELECT id, vulnclass, summary FROM findings WHERE task_id = $1 ORDER BY created_at DESC`, taskID)
	if err != nil {
		return 0, false, err
	}
	defer rows.Close()

	for rows.Next() {
		var (
			id  int64
			vcx string
			sum string
		)
		if err := rows.Scan(&id, &vcx, &sum); err != nil {
			return 0, false, err
		}
		sum = strings.TrimSpace(sum)
		if head != "" && strings.HasPrefix(sum, head) {
			return id, true, nil
		}
		if vc == "" || normVulnClass(vcx) != vc {
			continue
		}
		other := pathsIn(sum)
		if sharePath(mine, other) {
			return id, true, nil
		}
		if len(mine) == 0 && len(other) == 0 {
			return id, true, nil
		}
		// 类型相同、但只有一边提到端点：视作同一条的两种写法。
		// 实测触发（任务 80 的 1109 与 1112）：同一处 OA 弱口令，一条摘要写了 GET /login，
		// 另一条只写了主机地址。归一化后两者同为 weak_credentials，但路径集合一空一非空，
		// 上面两条规则都不命中，于是同一个洞被登记两次、发现数虚高一条。
		// 判据仍然成立：类型对得上、端点信息不对等 —— 这是描述差异，不是两个不同的问题。
		if len(mine) == 0 || len(other) == 0 {
			return id, true, nil
		}
	}
	return 0, false, rows.Err()
}

// AppendFindingEvidence 把新证据追加到已有 finding：判重命中时不新建记录，
// 但证据不能丢 —— 两份证据都留着，人工复核时能看到不同 worker 各自拿到了什么。
func (d *DB) AppendFindingEvidence(id int64, extra string) error {
	extra = strings.TrimSpace(extra)
	if extra == "" {
		return nil
	}
	_, err := d.Exec(`
		UPDATE findings
		SET evidence = CASE WHEN evidence = '' THEN $2
		                    ELSE evidence || E'\n\n---\n\n' || $2 END
		WHERE id = $1`, id, extra)
	return err
}
