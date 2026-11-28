package agent

import (
	"fmt"
	"os"
	"strings"
)

// sandboxUser 是 Bash 子进程要切换到的用户名。
//
// 为什么需要：agent 的 Bash 默认以平台进程的身份（通常是 root）运行，因此
// 它能读平台自己的数据目录——别的任务留下的战果、完整对话记录、甚至进程
// 环境里的数据库口令。HW 场景下平台会给不同客户建不同任务，一个任务的
// agent 读到另一个客户的战果是数据泄露。改文件权限挡不住（root 能读一切），
// 所以让日常命令以普通用户跑、需要提权的动作显式走 sudo（可审计）。
//
// 取值来自环境变量 ANTIFOX_SANDBOX_USER，空 = 不切换（默认，与历史行为一致，
// 因为很多部署并没有准备 pentester 用户，贸然切换会让所有命令跑不起来）。
//
// 注意：这个变量只在 Unix 生效（Windows 下 applyRunAs 是空实现）。
var sandboxUser = os.Getenv("ANTIFOX_SANDBOX_USER")

// SandboxUser 返回当前配置的降权用户（空表示不降权）。
func SandboxUser() string { return sandboxUser }

// SandboxUserForTask 返回某个任务专用的降权用户名。
//
// 为什么要按任务分：所有 agent 共用一个 pentester 时，任务 A 的 worker 能读
// 任务 B 的工作目录（data/i<意图id>/）。同一个 uid 下文件权限分不开，只能让
// 不同任务用不同 uid——每个任务的产物目录 0700、属主是它自己的用户，别的
// 任务进不去。data 顶层设成 0711（所有人可进入、但列不出内容），这样每个
// 任务能进自己的目录、却看不到也进不了别人的。
//
// 命名规则：未配置前缀时返回空（不降权，与不启用沙箱时一致）。
func SandboxUserForTask(taskID int64) string {
	if prefix := sandboxUserPrefix(); prefix != "" && taskID > 0 {
		return fmt.Sprintf("%s%d", prefix, taskID)
	}
	// 没配前缀：退回所有任务共用一个用户（至少挡住 transcripts/reports），
	// 或者完全不降权（两者都空时）。
	return sandboxUser
}

// sandboxUserPrefix 返回按任务分用户时的用户名前缀。
//
// 取值来自 ANTIFOX_SANDBOX_USER_PREFIX；空 = 不为每个任务单独建用户，
// 退回所有任务共用一个 ANTIFOX_SANDBOX_USER（弱隔离，至少挡住 transcripts）。
func sandboxUserPrefix() string {
	return strings.TrimSpace(os.Getenv("ANTIFOX_SANDBOX_USER_PREFIX"))
}


// SetSandboxUser 覆盖降权用户。主要用于测试与运行期改配置。
func SetSandboxUser(s string) { sandboxUser = s }
