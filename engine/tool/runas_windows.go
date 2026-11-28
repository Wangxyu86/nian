//go:build windows

package tool

import "os/exec"

// applyRunAs 在 Windows 上是空实现。
//
// Windows 下调低子进程的令牌走的是另一套机制（CreateProcessAsUser、
// 或 runas / 计划任务），和 Unix 的 setuid 完全不同，也需要管理员预先
// 配好凭据。我们的部署目标是 Linux，所以这里保持不动作，而不是假装
// 支持——假装支持会让「配了 sandbox_user 就以为隔离生效了」这件事
// 发生在最不该发生的地方。
func applyRunAs(cmd *exec.Cmd, runAs string) error {
	return nil
}
