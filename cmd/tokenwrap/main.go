// Command tokenwrap 把 GitHub 只读令牌编码成可写进 -ldflags 的密文。
//
// CI 用法：
//
//	TOKEN=$(./tokenwrap -plain "$NIAN_UPDATE_PAT")
//	go build -ldflags "-X nian/selfupdate.builtinToken=$TOKEN" ...
//
// 令牌经环境变量或参数传入，绝不写进构建日志；输出只有一行密文。
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"nian/selfupdate"
)

func main() {
	plain := flag.String("plain", "", "令牌明文（也可用环境变量 NIAN_UPDATE_PAT 传入，避免出现在进程参数里）")
	flag.Parse()

	v := strings.TrimSpace(*plain)
	if v == "" {
		v = strings.TrimSpace(os.Getenv("NIAN_UPDATE_PAT"))
	}
	if v == "" {
		fmt.Fprintln(os.Stderr, "未提供令牌：用 -plain 或环境变量 NIAN_UPDATE_PAT")
		os.Exit(2)
	}
	fmt.Print(selfupdate.EncodeToken(v))
}
