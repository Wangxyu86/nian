package agent

import "os"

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

// SetSandboxUser 覆盖降权用户。主要用于测试与运行期改配置。
func SetSandboxUser(s string) { sandboxUser = s }
