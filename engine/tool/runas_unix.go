//go:build !windows

package tool

import (
	"fmt"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"syscall"
)

// applyRunAs 让这个子进程以指定用户的身份运行。
//
// 为什么要这个：agent 的 Bash 现在以平台进程的身份（通常是 root）运行，
// 于是它能读平台自己的数据目录——别的任务留下的战果、完整对话记录、
// 甚至进程环境里的数据库口令。HW 场景下平台会给不同客户建不同任务，
// 一个任务的 agent 读到另一个客户的战果，这是数据泄露，不是「作弊」。
//
// 改权限挡不住这件事：渗透本身需要 root（原始套接字、抓包、装工具），
// 而 root 能读一切。所以要让 agent 的日常命令以一个普通用户跑，
// 需要提权的动作显式走 sudo（可审计），平台数据目录保持 root-only。
//
// runAs 为空表示不改变身份，保持原有行为（默认）。查找用户失败时返回
// 错误而不是静默忽略——配错了却以为生效，比没配更危险。
func applyRunAs(cmd *exec.Cmd, runAs string) error {
	if runAs == "" {
		return nil
	}
	if err := ensureRunAsUser(runAs); err != nil {
		return err
	}
	u, err := user.Lookup(runAs)
	if err != nil {
		return fmt.Errorf("以 %q 身份运行失败：%w", runAs, err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return fmt.Errorf("用户 %q 的 uid 无法解析：%w", runAs, err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return fmt.Errorf("用户 %q 的 gid 无法解析：%w", runAs, err)
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Credential = &syscall.Credential{
		Uid: uint32(uid),
		Gid: uint32(gid),
	}
	return nil
}

// ensureRunAsUser 确保用户存在，不存在就建一个普通用户。
//
// 为什么按需建：任务级隔离需要「一个任务一个 uid」，而任务数量事先不知道，
// 只能用到时创建。平台进程是 root，有权限调 useradd。
//
// 建失败直接报错，不静默退回 root——那会让隔离形同虚设，而使用者以为自己
// 已经隔离好了，这比不隔离更危险。
func ensureRunAsUser(name string) error {
	if _, err := user.Lookup(name); err == nil {
		return nil
	}
	// -r：系统用户（不参与密码老化）；-M：不建家目录（agent 用不到）；
	// -s /bin/bash：agent 的 Bash 工具要求能起 shell。
	add := exec.Command("useradd", "-r", "-M", "-s", "/bin/bash", name)
	if out, err := add.CombinedOutput(); err != nil {
		return fmt.Errorf("创建用户 %q 失败：%w (%s)", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}
