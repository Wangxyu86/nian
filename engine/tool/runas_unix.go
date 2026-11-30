//go:build !windows

package tool

import (
	"fmt"
	"os"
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
	// -M：不建家目录（agent 用不到）；-s /bin/bash：Bash 工具要求能起 shell；
	// -u：显式指定 uid。不能交给 useradd 自动挑：`useradd -r` 只在 /etc/passwd
	// 里找空号，看不到服务/容器进程占用的号段，实测给任务用户挑到 999（postgres），
	// 结果按 uid 清理会误伤数据库、agent 还能读数据库文件。
	uid, err := pickFreeSandboxUID()
	if err != nil {
		return err
	}
	add := exec.Command("useradd", "-M", "-s", "/bin/bash", "-u", strconv.Itoa(uid), name)
	if out, err := add.CombinedOutput(); err != nil {
		return fmt.Errorf("创建用户 %q 失败：%w (%s)", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// sandboxUIDMin 是任务沙箱用户的 uid 起点。选 20000 以上是因为这里要避开
// 系统服务（通常 < 1000）与容器内进程经 /proc 映射出来的 uid。
const sandboxUIDMin = 20000

// pickFreeSandboxUID 选一个既不在 /etc/passwd 里、也没有任何运行中进程在用的 uid。
//
// 为什么要扫 /proc：容器内进程（postgres 等）的 uid 在宿主 /etc/passwd 里没有记录，
// 但它确实在跑，且会出现在 /proc/<pid>/status 的 Uid 行。只看 /etc/passwd 就会漏。
func pickFreeSandboxUID() (int, error) {
	used := make(map[int]bool, 512)
	if b, err := os.ReadFile("/etc/passwd"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Split(line, ":")
			if len(f) > 2 {
				if n, err := strconv.Atoi(f[2]); err == nil {
					used[n] = true
				}
			}
		}
	}
	if ents, err := os.ReadDir("/proc"); err == nil {
		for _, e := range ents {
			if !e.IsDir() {
				continue
			}
			b, err := os.ReadFile("/proc/" + e.Name() + "/status")
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(b), "\n") {
				if !strings.HasPrefix(line, "Uid:") {
					continue
				}
				for _, f := range strings.Fields(strings.TrimPrefix(line, "Uid:")) {
					if n, err := strconv.Atoi(f); err == nil {
						used[n] = true
					}
				}
				break
			}
		}
	}
	for uid := sandboxUIDMin; uid < sandboxUIDMin+2000; uid++ {
		if !used[uid] {
			return uid, nil
		}
	}
	return 0, fmt.Errorf("沙箱 uid 段 %d-%d 已无空号，请检查是否有大量残留任务用户", sandboxUIDMin, sandboxUIDMin+1999)
}
