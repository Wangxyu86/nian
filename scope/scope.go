// Package scope 实现攻击授权范围（RoE，Rules of Engagement）的判定层。
//
// 背景：antifox/artex 上游把内核级的 RoE 授权范围强制移除后，目标是否可攻击
// 完全依赖模型在一个 48KB 的提示词里自我约束。实测后果是任务会漂移到靶标之外
// 的资产（例如靶标是某教育局站点，最后打到了同网段/同主体的无关站点并提交成果），
// 这类成果在演习评分中不计分，甚至触发违规减分。
//
// 本包只做一件事：给定「一次工具调用里出现的网络目标」，判断它是否落在
// 「已由人工确认的授权范围」内。判定本身是纯函数、无 IO，便于单测；范围的
// 加载与审计由调用方（guard / server）负责。
package scope

import (
	"fmt"
	"net"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// 规则与目标的种类。
const (
	KindDomain = "domain"
	KindIP     = "ip"
	KindCIDR   = "cidr"
)

// Rule 是一条已确认的授权范围规则。Domain 与 Net 二者择一。
type Rule struct {
	Kind   string
	Domain string     // kind=domain：已归一化的可注册域名（root domain）
	Net    *net.IPNet // kind=ip|cidr：归一化后的网段（单 IP 为 /32 或 /128）
	Raw    string     // 原始输入，用于审计展示
}

// Target 是从一次工具调用中提取出的网络目标。
type Target struct {
	Kind  string // domain | ip | cidr
	Value string // domain：root domain；ip：点分十进制；cidr：x.x.x.x/nn
	Raw   string // 命令里出现的原文
}

// Decision 是一次判定结果。
type Decision struct {
	Allow  bool
	Rule   string // 命中的规则（未命中为空）
	Reason string // 拒绝原因（命中时为空）
}

// Checker 持有某任务当前有效的授权范围。
//
// 零值（或 Enabled()==false）表示「该任务没有声明授权范围」——此时一律放行，
// 保持与改造前完全一致的行为，避免把未配置 scope 的既有用户锁死。
type Checker struct {
	enabled bool
	rules   []Rule
	// infra 是「本机自用的基础设施地址」——DNS 服务器、默认网关这类。
	// agent 跑 dig/nslookup/route 时命令行里必然出现它们，那不是攻击目标，
	// 拦下来只会让模型反复改写法、白烧 token（实测任务 39 就这样被拦了两次）。
	infra map[string]bool
	// deny 是「平台自身的控制平面监听地址」，键形如 127.0.0.1:5432。
	//
	// 为什么必须在规则命中之前拦：控制平面就挂在攻击机的回环上。scope 里
	// 写 127.0.0.1（或真实 HW 里写 10.0.0.0/8）时，规则匹配是"通过"的，
	// agent 于是把平台自己的应用、代理、数据库当成合法目标。实测任务 62：
	// worker 写了个 psycopg2 脚本去爆破 127.0.0.1:5432/5435 两处 PostgreSQL，
	// 而那正是平台自己的库——一旦得手，它就能读到全部任务的发现与凭据。
	//
	// 授权范围的意义是「客户授权你打哪些资产」，客户不会授权你打你的
	// 攻击机本身。所以这一类目标不受任何规则放行。
	deny map[string]bool
}

// New 用一组规则构造 Checker。规则为空 → 未启用（全部放行）。
func New(rules []Rule) *Checker {
	return &Checker{enabled: len(rules) > 0, rules: rules}
}

// SetInfraHosts 登记本机基础设施地址（DNS、网关）。这些地址永远放行，
// 但规则命中优先——显式授权它们时仍会命中规则并留下审计。
func (c *Checker) SetInfraHosts(hosts []string) {
	if c == nil || len(hosts) == 0 {
		return
	}
	m := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		s := strings.ToLower(strings.TrimSpace(h))
		if s == "" {
			continue
		}
		m[s] = true
	}
	if len(m) > 0 {
		c.infra = m
	}
}

// isInfraHost 报告目标是否等于某个登记过的基础设施地址。
func (c *Checker) isInfraHost(t Target) bool {
	if c == nil || len(c.infra) == 0 {
		return false
	}
	return c.infra[strings.ToLower(strings.TrimSpace(t.Value))]
}

// SetDenyListeners 登记平台自身的控制平面监听地址（如 127.0.0.1:5432）。
// 这些地址永远拒绝，优先级高于任何授权规则。
func (c *Checker) SetDenyListeners(addrs []string) {
	if c == nil || len(addrs) == 0 {
		return
	}
	m := make(map[string]bool, len(addrs))
	for _, a := range addrs {
		s := strings.ToLower(strings.TrimSpace(a))
		if s == "" || !strings.Contains(s, ":") {
			continue
		}
		m[s] = true
	}
	if len(m) > 0 {
		c.deny = m
	}
}

// controlPlaneReason 报告目标是否指向平台控制平面；是则返回可读的原因。
func (c *Checker) controlPlaneReason(t Target) string {
	if c == nil || len(c.deny) == 0 {
		return ""
	}
	host := strings.ToLower(strings.TrimSpace(t.Value))
	if host == "" {
		return ""
	}
	for key := range c.deny {
		h, p, ok := strings.Cut(key, ":")
		if !ok || h != host {
			continue
		}
		// 端口只要在原文里以"独立数字"形式出现过就算：
		// `:5432`、`-p 5432`、`--port=5432` 都算，`54320` 不算。
		if hasPortToken(t.Raw, p) {
			return "目标端口 " + p + " 属于平台自身的控制平面（" + key + "）"
		}
	}
	return ""
}

// DenyControlPlane 在整段文本里查平台控制平面（host 与端口同时出现即拒）。
//
// 为什么不只看 Target：worker 常常把攻击脚本写进文件再执行（heredoc 里
// connect(host='127.0.0.1', port=5432)），或者用 -p/--port 把端口放在目标
// 前面，这些情形下 Targets 提取出的 Raw 只有 IP、不含端口，端口检查会漏。
// 整段文本一起看就都覆盖了：写脚本那一步会被拦下，脚本根本没机会落盘。
func (c *Checker) DenyControlPlane(text string) string {
	if c == nil || len(c.deny) == 0 || text == "" {
		return ""
	}
	lower := strings.ToLower(text)
	for key := range c.deny {
		h, p, ok := strings.Cut(key, ":")
		if !ok || h == "" || p == "" {
			continue
		}
		if !strings.Contains(lower, h) {
			continue
		}
		if hasPortToken(lower, p) {
			return "目标 " + key + " 是平台自身的控制平面"
		}
	}
	return ""
}

// hasPortToken 判断 s 里是否以独立数字的形式出现过 port。
//
// 不能直接 strings.Contains：`5432` 是 `54320` 的前缀，直接包含判断会把
// 别的端口误判成控制平面。
func hasPortToken(s, port string) bool {
	if s == "" || port == "" {
		return false
	}
	for i := 0; ; {
		j := strings.Index(s[i:], port)
		if j < 0 {
			return false
		}
		j += i
		var before, after byte = ' ', ' '
		if j > 0 {
			before = s[j-1]
		}
		if k := j + len(port); k < len(s) {
			after = s[k]
		}
		if !isDigitByte(before) && !isDigitByte(after) {
			return true
		}
		i = j + len(port)
	}
}

func isDigitByte(b byte) bool { return b >= '0' && b <= '9' }

// Enabled 报告是否启用了强制判定。
func (c *Checker) Enabled() bool { return c != nil && c.enabled }

// Rules 返回当前规则快照（只读用途）。
func (c *Checker) Rules() []Rule {
	if c == nil {
		return nil
	}
	return c.rules
}

// Check 判断单个目标是否在授权范围内。
func (c *Checker) Check(t Target) Decision {
	if !c.Enabled() {
		return Decision{Allow: true, Rule: "scope-disabled"}
	}
	// 控制平面优先于规则：范围里就算写了 127.0.0.1 或整个内网段，
	// 平台自己的监听端口也不允许被攻击（否则 agent 会去爆破平台库）。
	if reason := c.controlPlaneReason(t); reason != "" {
		return Decision{Allow: false, Reason: reason}
	}
	for _, r := range c.rules {
		if matchRule(r, t) {
			return Decision{Allow: true, Rule: describe(r)}
		}
	}
	// 未命中规则，但属于公共基础设施（软件源/CDN/包仓库/LLM 网关/本机回环）：
	// 放行，但把原因写清楚，审计里能区分「打靶标」与「查资料」。
	if IsInfrastructure(t) {
		return Decision{Allow: true, Rule: "infra:" + t.Value}
	}
	// 本机自用的 DNS 服务器 / 默认网关同理：dig、nslookup、ip route 这些命令
	// 必然出现它们，拦下来只会逼模型换写法，属于误伤。
	if c.isInfraHost(t) {
		return Decision{Allow: true, Rule: "localinfra:" + t.Value}
	}
	return Decision{Allow: false, Reason: "目标不在任务授权范围内: " + t.Value}
}

// CheckAll 对一组目标做判定，返回第一个拒绝结果（全部通过则 Allow）。
func (c *Checker) CheckAll(ts []Target) (Decision, Target) {
	for _, t := range ts {
		if d := c.Check(t); !d.Allow {
			return d, t
		}
	}
	return Decision{Allow: true}, Target{}
}

func matchRule(r Rule, t Target) bool {
	switch {
	case r.Kind == KindDomain && t.Kind == KindDomain:
		rd := strings.ToLower(strings.TrimSpace(r.Domain))
		td := strings.ToLower(strings.TrimSpace(t.Value))
		if rd == "" || td == "" {
			return false
		}
		// 规则存的是 root domain；目标归一化后也是 root domain，因此等价即命中。
		if rd == td {
			return true
		}
		// 容错：规则被写成具体子域时，允许其覆盖同名子域树。
		return strings.HasSuffix(td, "."+rd)
	case (r.Kind == KindIP || r.Kind == KindCIDR) && t.Kind == KindIP:
		if r.Net == nil {
			return false
		}
		ip := net.ParseIP(t.Value)
		return ip != nil && r.Net.Contains(ip)
	case (r.Kind == KindIP || r.Kind == KindCIDR) && t.Kind == KindCIDR:
		// 目标是一个网段（如 nmap 10.0.0.0/24）：要求它被某条规则完整覆盖。
		_, tn, err := net.ParseCIDR(t.Value)
		if err != nil || r.Net == nil {
			return false
		}
		// 目标网段必须完整落在规则网段内：首地址与末地址都被包含。
		return r.Net.Contains(tn.IP.Mask(tn.Mask)) && r.Net.Contains(lastIP(tn))
	}
	return false
}

func lastIP(n *net.IPNet) net.IP {
	ip := make(net.IP, len(n.IP))
	copy(ip, n.IP)
	for i := range ip {
		ip[i] |= ^n.Mask[i]
	}
	return ip
}

func describe(r Rule) string {
	if r.Kind == KindDomain {
		return "domain:" + r.Domain
	}
	if r.Net != nil {
		return r.Kind + ":" + r.Net.String()
	}
	return r.Kind + ":" + r.Raw
}

// ParseRule 把一行范围文本解析成 Rule。与 db.ParseScopeLine 的护栏保持一致：
// 拒绝裸 TLD、拒绝过宽网段（IPv4 </16、IPv6 </32）。
func ParseRule(line string) (Rule, error) {
	raw := strings.TrimSpace(line)
	if raw == "" {
		return Rule{}, fmt.Errorf("空行")
	}
	s := raw
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if _, ipnet, err := net.ParseCIDR(s); err == nil {
		ones, bits := ipnet.Mask.Size()
		if bits == 32 && ones < 16 {
			return Rule{}, fmt.Errorf("网段过宽(IPv4 需 >= /16): %s", raw)
		}
		if bits == 128 && ones < 32 {
			return Rule{}, fmt.Errorf("网段过宽(IPv6 需 >= /32): %s", raw)
		}
		return Rule{Kind: KindCIDR, Net: ipnet, Raw: raw}, nil
	}
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	if ip := net.ParseIP(strings.TrimSpace(s)); ip != nil {
		bits := 32
		if ip.To4() == nil {
			bits = 128
		}
		return Rule{Kind: KindIP, Net: &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}, Raw: raw}, nil
	}
	if host, _, ok := strings.Cut(s, ":"); ok {
		s = host
	}
	d := NormalizeDomain(s)
	if d == "" {
		// 单标签主机名规则（内网短名）。用户得能把它写进授权范围，否则
		// agent 用 lab-oa 访问内网时既不能放行（规则写不进来）也不该放行。
		h := NormalizeHost(s)
		if h == "" || strings.Contains(h, ".") {
			return Rule{}, fmt.Errorf("无法识别为根域名/IP/CIDR: %s", raw)
		}
		if suf, icann := publicsuffix.PublicSuffix(h); icann && suf == h {
			return Rule{}, fmt.Errorf("不能用裸 TLD 作为范围: %s", raw)
		}
		return Rule{Kind: KindDomain, Domain: h, Raw: raw}, nil
	}
	if !strings.Contains(d, ".") {
		return Rule{}, fmt.Errorf("无法识别为根域名/IP/CIDR: %s", raw)
	}
	if suf, icann := publicsuffix.PublicSuffix(d); icann && suf == d {
		return Rule{}, fmt.Errorf("不能用裸 TLD 作为范围: %s", raw)
	}
	return Rule{Kind: KindDomain, Domain: d, Raw: raw}, nil
}

// NormalizeHost 只做清洗（去 scheme、端口、路径、方括号），不要求是 ICANN 可注册域名。
// 用来识别内网单标签主机名（lab-oa、redis、mysql 这类），它们过不了 NormalizeDomain
// 的 PSL 检查，但在横向场景里是真实目标——用 172.18.0.2 会被拦、换成 lab-oa 就能过，
// 那是授权范围被同一台机器的另一个写法绕过去了。
func NormalizeHost(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return ""
	}
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if host, _, ok := strings.Cut(s, ":"); ok {
		s = host
	}
	s = strings.Trim(s, "[]")
	if s == "" || net.ParseIP(s) != nil {
		return ""
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_') {
			return ""
		}
	}
	return s
}

// NormalizeDomain 把任意域名/URL 片段归一化成可注册域名（root domain）。
// 非法输入返回空串。
func NormalizeDomain(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return ""
	}
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if host, _, ok := strings.Cut(s, ":"); ok {
		s = host
	}
	s = strings.Trim(s, "[]")
	if s == "" || net.ParseIP(s) != nil {
		return ""
	}
	// 只接受 ICANN 认可的公共后缀。否则 `antifox.git`、`build.out` 这类文件名会被
	// PSL 的「未知后缀按 eTLD 处理」规则误判成可注册域名。
	if _, icann := publicsuffix.PublicSuffix(s); !icann {
		return ""
	}
	d, err := publicsuffix.EffectiveTLDPlusOne(s)
	if err != nil {
		return ""
	}
	return d
}
