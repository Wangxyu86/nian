package scope

import (
	"encoding/json"
	"net"
	"regexp"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// 从工具调用中提取网络目标所用的正则。刻意保持保守：宁可漏检（交给人工审批
// 兜底），也不要把「报告正文里提到的域名」当成攻击目标——历史上拦截规则
// 就因为对 Write 工具的正文做正则匹配而产生大量误报。
var (
	// reURL 的字符类里额外排除 $ ` { } \\ —— 它们是 shell 变量、命令替换、花括号展开、
	// 转义的起始符。实测踩过：`curl "http://127.0.0.1:8811$p"` 若把 $p 一起吞进 URL，
	// host 会变成非法的 `127.0.0.1:8811$p`，于是**范围内**的合法命令被误拦。
	// 误拦比漏判严重得多：漏判还有代理层兜底，误拦会直接把 worker 的活路堵死。
	reURL     = regexp.MustCompile("(?i)\\bhttps?://[^\\s'\"<>()\\[\\]{}|;,*$`\\\\]+")
	reIPv4    = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b`)
	reHostArg = regexp.MustCompile(`(?i)(?:^|[\s=])(?:--?(?:host|hosts|target|targets|url|uri|domain|domain-list|u|H)=?)([a-z0-9._:-]+)`)
	reDomain  = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})\b`)
	// reNetVerb 判定这条命令是否真的在发起网络请求。裸域名只有在此命中时才被当作
	// 目标——否则 `cat report.md`、`python x.py` 这类本地文件路径会被误判成域名，
	// 造成「在授权范围内执行本地命令却被拒」的反向误报。
	reNetVerb = regexp.MustCompile(`(?i)\b(curl|wget|nmap|nc|ncat|netcat|telnet|dig|nslookup|host|ssh|scp|sftp|ftp|sqlmap|nuclei|ffuf|gobuster|dirb|dirsearch|hydra|medusa|masscan|ping|traceroute|tracepath|openssl|redis-cli|mongo|mysql|psql|smbclient|rpcclient|enum4linux|nikto|whatweb|wfuzz|httpx|subfinder|amass|dnsx|naabu)\b`)
)

// hasNetVerb 报告命令里是否出现了发起网络请求的客户端。
func hasNetVerb(text string) bool { return reNetVerb.MatchString(text) }

// fileLikeExt 是「看着像域名、其实是文件」的常见扩展名。注意其中 zip/sh/sql/py/go/png
// 等都是真实的 gTLD，所以不能指望 publicsuffix 把它们剔掉。
var fileLikeExt = map[string]bool{
	"zip": true, "tar": true, "gz": true, "tgz": true, "bz2": true, "xz": true, "7z": true, "rar": true,
	"txt": true, "md": true, "log": true, "conf": true, "cfg": true, "ini": true, "yml": true, "yaml": true,
	"json": true, "xml": true, "csv": true, "sql": true, "db": true, "sqlite": true, "bak": true, "old": true,
	"php": true, "jsp": true, "asp": true, "aspx": true, "html": true, "htm": true, "js": true, "css": true,
	"png": true, "jpg": true, "jpeg": true, "gif": true, "svg": true, "pdf": true, "doc": true, "docx": true,
	"xls": true, "xlsx": true, "ppt": true, "pptx": true, "sh": true, "py": true, "pl": true, "rb": true,
	"go": true, "java": true, "war": true, "jar": true, "bin": true, "exe": true, "dll": true, "so": true,
	"ko": true, "img": true, "iso": true, "ova": true, "tmp": true, "swp": true, "lock": true,
}

// looksLikeFileName 判断一个「像域名」的 token 其实是文件/字典项。
// 代价：真有 example.zip 这样的域名会被漏检——可接受，代理层与人工审批仍然兜底。
func looksLikeFileName(tok string) bool {
	i := strings.LastIndexByte(tok, '.')
	if i <= 0 || i == len(tok)-1 {
		return false
	}
	return fileLikeExt[strings.ToLower(tok[i+1:])]
}


// networkToolHints 命中的工具名会做目标提取。其余工具（Write/Read/Edit 等）
// 一律跳过：它们不发起网络请求，正文里的域名不构成攻击行为。
var networkToolHints = []string{
	"bash", "shell", "http", "fetch", "request", "browse", "navigate",
	"scan", "nmap", "curl", "wget", "probe", "screenshot", "crawl",
	"sqlmap", "nuclei", "ffuf", "gobuster", "dirsearch",
}

// IsNetworkTool 判断该工具是否可能发起网络请求。
func IsNetworkTool(name string) bool {
	n := strings.ToLower(name)
	for _, h := range networkToolHints {
		if strings.Contains(n, h) {
			return true
		}
	}
	return false
}

// 明确跳过的本地别名。
var ignoredHosts = map[string]bool{
	"localhost": true, "localhost.localdomain": true, "ip6-localhost": true,
}

// 判定用的忽略后缀（软件源 / CDN / 包管理 / LLM 网关 / 本地）。
var ignoredSuffixes = []string{
	"localhost", "local", "internal", "invalid", "test", "example",
	"debian.org", "kali.org", "ubuntu.com", "archlinux.org", "alpinelinux.org",
	"pythonhosted.org", "pypi.org", "npmjs.org", "npmjs.com", "golang.org", "go.dev",
	"proxy.golang.org", "sum.golang.org", "crates.io", "rubygems.org", "maven.org",
	"cloudflare.com", "jsdelivr.net", "unpkg.com", "cdnjs.com",
	"google.com", "googleapis.com", "gstatic.com", "microsoft.com", "windowsupdate.com",
	"openai.com", "anthropic.com", "volces.com", "aliyuncs.com",
	"github.com", "githubusercontent.com", "gitlab.com", "gitee.com", "bitbucket.org",
	// 标准命名空间 / 规范文档 / 许可证 URL：agent 写 SVG、SOAP、plist、JSON Schema
	// 或引用 RFC 时必然出现这些域，它们不是「被攻击资产」。实测触发：worker 上传
	// 含 xmlns="http://www.w3.org/2000/svg" 的 SVG，再去 curl 自己的上传物，
	// 整条命令被 scope 拦死（目标 w3.org 不在授权范围内）。
	"w3.org", "w3c.org", "xmlsoap.org", "oasis-open.org", "iso.org",
	"ietf.org", "rfc-editor.org", "opensource.org", "apache.org",
	"creativecommons.org", "json-schema.org", "schema.org", "xmlsoft.org",
	"apple.com", "gnu.org", "unicode.org", "iana.org",
}

func ignoredHost(host string) bool {
	h := strings.ToLower(strings.Trim(host, "[]"))
	if h == "" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast()
	}
	if ignoredHosts[h] {
		return true
	}
	for _, s := range ignoredSuffixes {
		if h == s || strings.HasSuffix(h, "."+s) {
			return true
		}
	}
	return false
}

// IsInfrastructure 报告该目标是否为执行环境自身的公共基础设施（软件源、CDN、
// 包仓库、LLM 网关、本机回环等）。
//
// 这类目标不是「被攻击资产」：agent 查资料、装依赖、调 LLM 都要用到它们，
// 允许访问不等于越界；但它们仍会写进审计，便于事后区分「打靶标」和「查资料」。
// 判定下移到 Checker 而不是在提取阶段丢弃，是为了让显式授权的回环/内网地址
// （比如本地靶场 127.0.0.1）也能被规则命中并被审计到——早先的实现在提取阶段
// 就把它们扔了，导致对本地靶场的全部动作在审计里完全不可见。
func IsInfrastructure(t Target) bool {
	if t.Kind == KindCIDR {
		_, n, err := net.ParseCIDR(t.Value)
		if err != nil {
			return false
		}
		return ignoredHost(n.IP.String())
	}
	return ignoredHost(t.Value)
}

// reNsAttr 命中 XML/SVG 的命名空间声明与 schema 位置：这些属性值是规范 URI，
// 不是要访问的主机。必须整段剥掉再抽目标，否则 agent 上传含 xmlns 的 SVG 后
// 连「curl 自己的上传物」都会被判成越界访问 w3.org。
var reNsAttr = regexp.MustCompile(`(?i)(xmlns(:\w+)?|xsi:schemaLocation|schemaLocation|xml:base)\s*=\s*("[^"]*"|'[^']*')`)

// reDoctype 命中 <!DOCTYPE ...> 声明（其中常含规范 DTD 的 URL）。
var reDoctype = regexp.MustCompile(`(?is)<!DOCTYPE[^>]*>`)

// stripSpecURLs 剥掉规范声明后再抽目标：这类 URL 只出现在语法位置，永远不该
// 参与授权范围判定。
func stripSpecURLs(text string) string {
	if !strings.Contains(text, "<") && !strings.Contains(strings.ToLower(text), "xmlns") {
		return text
	}
	text = reDoctype.ReplaceAllString(text, " ")
	return reNsAttr.ReplaceAllString(text, " ")
}

// MaxTargets 是一次提取的目标上限。一条命令里塞几百个 URL（批量扫描脚本、
// 字典文件被内联进命令行）时，全量提取会让审计日志爆炸、也让「这条命令能不能跑」
// 的判断变慢。截断的代价是漏判尾部目标 —— 漏判还有代理层兜底，可以接受。
const MaxTargets = 64

// Targets 从一段命令文本中提取目标（域名/IP/CIDR），去重并按出现顺序返回。
func Targets(text string) []Target {
	text = stripSpecURLs(text)
	seen := map[string]bool{}
	var out []Target
	add := func(t Target) {
		if len(out) >= MaxTargets {
			return
		}
		k := t.Kind + "|" + t.Value
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, t)
	}

	// 1) 显式 URL：取 host。
	for _, m := range reURL.FindAllString(text, -1) {
		host := urlHost(m)
		if ip := net.ParseIP(host); ip != nil {
			add(Target{Kind: KindIP, Value: ip.String(), Raw: m})
			continue
		}
		if d := NormalizeDomain(host); d != "" {
			add(Target{Kind: KindDomain, Value: d, Raw: host})
		} else if h := NormalizeHost(host); h != "" && !strings.Contains(h, ".") && !ignoredHost(h) {
			// 单标签主机名（lab-oa、redis、mysql…）：NormalizeDomain 因为不是可注册域名
			// 返回空串，于是整条目标被丢弃、不参与范围判定。实战里这类名字恰恰是横向
			// 目标——同一个 172.18.0.2，写成 IP 会被拦、写成 lab-oa 就绕过了。
			// 裸 TLD（php、zip、do…）不算主机名，否则 /admin.do 这类路径会被误判。
			if suf, icann := publicsuffix.PublicSuffix(h); !icann || suf != h {
				add(Target{Kind: KindDomain, Value: h, Raw: host})
			}
		}
	}

	// 2) 显式主机参数：--host x / -u x / -target x。
	for _, m := range reHostArg.FindAllStringSubmatch(text, -1) {
		v := strings.TrimSpace(m[1])
		if v == "" {
			continue
		}
		if _, ipnet, err := net.ParseCIDR(v); err == nil {
			add(Target{Kind: KindCIDR, Value: ipnet.String(), Raw: v})
			continue
		}
		if ip := net.ParseIP(v); ip != nil {
			add(Target{Kind: KindIP, Value: ip.String(), Raw: v})
			continue
		}
		if d := NormalizeDomain(v); d != "" {
			add(Target{Kind: KindDomain, Value: d, Raw: v})
		}
	}

	// 3) 裸 IP / CIDR。
	for _, m := range reIPv4.FindAllString(text, -1) {
		if _, ipnet, err := net.ParseCIDR(m); err == nil {
			add(Target{Kind: KindCIDR, Value: ipnet.String(), Raw: m})
			continue
		}
		if ip := net.ParseIP(m); ip != nil {
			add(Target{Kind: KindIP, Value: ip.String(), Raw: m})
		}
	}

	// 4) 裸域名。只在命令确实发起网络请求时才收，否则本地文件路径（report.md、
	//    payload.zip）会被当成域名。
	if !hasNetVerb(text) {
		return out
	}
	for _, loc := range reDomain.FindAllStringIndex(text, -1) {
		m := text[loc[0]:loc[1]]
		// NormalizeDomain 走 PSL：非 ICANN 后缀（file.tar.gz、v1.2.3）会返回空串。
		d := NormalizeDomain(m)
		if d == "" {
			continue
		}
		// 字典项/文件名也长得像域名，而 .zip/.sh/.sql 里好几个本身就是合法 gTLD，
		// 光靠 PSL 挡不住。实测：`for p in robot admin backup.zip; do curl ...`
		// 里的 backup.zip 被当成「范围外主机」，整轮口令爆破被直接掐掉。
		// 宁可漏检（还有代理层和人工审批兜底），也不能把文件名当目标。
		if looksLikeFileName(m) {
			continue
		}
		// URL 路径里的片段也像域名：`/admin.do` 的 .do 是多米尼加 TLD、
		// `/backup.zip` 的 .zip 是真实 gTLD，PSL 都会放行。实测：agent 探测
		// `/admin.do` 时被判成「访问范围外主机 admin.do」，整轮 Bash 被拦。
		// 判据：紧跟前导 `/` 的片段属于路径，不是主机名。
		if loc[0] > 0 && text[loc[0]-1] == '/' {
			continue
		}
		// 代码里的属性访问/方法调用也会被当成域名，因为 .new / .app / .dev 这些
		// 本身就是合法 gTLD。实测：agent 写的 JWT 伪造脚本里 `hmac.new(...)` 被
		// 判成「访问 .new 后缀的域名」，整条 Bash 调用被拦，模型只好改写成
		// hmac.HMAC 绕过去——白烧一轮 token。
		// 判据：紧跟在标识符后面（左边是 . / _ / 字母数字）→ 属性访问；
		//       右边紧跟 ( 或 [ → 函数调用/下标。真实目标两侧通常是分隔符。
		if loc[0] > 0 {
			prev := text[loc[0]-1]
			if prev == '.' || prev == '_' || isIdentByte(prev) {
				continue
			}
		}
		if loc[1] < len(text) {
			next := text[loc[1]]
			if next == '(' || next == '[' {
				continue
			}
		}
		add(Target{Kind: KindDomain, Value: d, Raw: m})
	}

	return out
}

// isIdentByte 判断字节是否可能出现在标识符里（字母、数字）。
func isIdentByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

func urlHost(u string) string {
	s := u
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if h, _, ok := strings.Cut(s, ":"); ok {
		s = h
	}
	return strings.Trim(s, "[]")
}

// FromToolInput 根据工具名与入参提取目标。
func FromToolInput(toolName string, input json.RawMessage) []Target {
	if !IsNetworkTool(toolName) {
		return nil
	}
	cmd := commandText(input)
	if strings.TrimSpace(cmd) == "" {
		return nil
	}
	return Targets(cmd)
}

// commandText 尽力取出「真正会执行/请求的内容」。
func commandText(input json.RawMessage) string {
	if len(input) == 0 {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal(input, &m); err != nil {
		return string(input)
	}
	// 常见字段优先级：命令本身 > URL > 目标列表。
	for _, k := range []string{"command", "cmd", "text", "script", "url", "uri", "target", "host", "endpoint"} {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return s
			}
		}
	}
	for _, k := range []string{"targets", "hosts", "urls"} {
		if v, ok := m[k]; ok {
			if arr, ok := v.([]any); ok {
				var parts []string
				for _, a := range arr {
					if s, ok := a.(string); ok {
						parts = append(parts, s)
					}
				}
				if len(parts) > 0 {
					return strings.Join(parts, " ")
				}
			}
		}
	}
	return ""
}
