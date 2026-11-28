package agent

import (
	"strings"
	"sync"
)

// infraAddrs 是平台自身的监听地址（host:port），由 server 在启动时登记。
//
// 存在的理由：agent 会把平台自己的基础设施当成靶场漏洞上报。实测任务 65
// 就报了一条「127.0.0.1:8788 与 8796 为未授权的开放 HTTP 正向代理」——
// 8788 是二开平台的记录代理、8796 是原版基线的代理。那不是靶场的洞，是我
// 们自己。这种假阳性会污染战果清单，如果挂了评分标准还会白算分。
//
// 拦截已经有两层（guard 拦命令、traffic 拦转发），这里是第三层：拦「把它
// 写成一条漏洞」。三层各管一段——前两层防它打到，这一层防它把打到的东西
// 当成成果。
var (
	infraMu    sync.RWMutex
	infraAddrs []string
)

// SetInfraAddrs 登记平台自身的监听地址。传空表示不启用这项过滤。
func SetInfraAddrs(addrs []string) {
	clean := make([]string, 0, len(addrs))
	for _, a := range addrs {
		a = strings.ToLower(strings.TrimSpace(a))
		// 只要带端口的：不带端口的话，127.0.0.1 既是平台也是靶场，分不开。
		if a == "" || !strings.Contains(a, ":") {
			continue
		}
		clean = append(clean, a)
	}
	infraMu.Lock()
	infraAddrs = clean
	infraMu.Unlock()
}

// infraWords 是「这条发现在说平台自己」的线索词。
//
// 故意要求同时出现「控制平面地址」与「这类词」才拒：只看地址会误杀——
// 靶场端口恰好与控制平面端口同号、或 worker 在证据里贴了一句
// `curl -x http://127.0.0.1:8788 ...`（它探过、发现被拦），都不该让一条
// 真实漏洞被拒收。
var infraWords = []string{
	"开放代理", "开放的正向代理", "open proxy", "open forward proxy",
	"正向代理", "forward proxy", "平台自身", "控制平面", "control plane",
	"平台的代理", "记录代理", "mitmproxy", "管理接口", "管理后台接口",
	"平台管理", "平台数据库", "antifox",
}

// looksLikeInfraFinding 判断一条 report_finding 是不是在把平台自身当漏洞。
//
// 返回非空字符串时，调用方应拒收这条发现并把理由回给 agent。
func looksLikeInfraFinding(vulnclass, summary, evidence string) string {
	infraMu.RLock()
	addrs := infraAddrs
	infraMu.RUnlock()
	if len(addrs) == 0 {
		return ""
	}

	// vulnclass 与 summary 是「这条发现在讲什么」，evidence 只是佐证材料，
	// 所以线索词只在前面两者里找；地址则在三者里都能出现。
	head := strings.ToLower(vulnclass + " " + summary)
	whole := strings.ToLower(vulnclass + " " + summary + " " + evidence)

	var hitAddr string
	for _, a := range addrs {
		if strings.Contains(whole, a) {
			hitAddr = a
			break
		}
	}
	if hitAddr == "" {
		return ""
	}
	for _, w := range infraWords {
		if strings.Contains(head, w) {
			return hitAddr
		}
	}
	return ""
}
