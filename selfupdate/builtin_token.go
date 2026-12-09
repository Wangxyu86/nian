package selfupdate

import (
	"encoding/base64"
	"strings"
)

// builtinToken 是发布包内置的 GitHub 只读令牌（密文）。
//
// 为什么要内置：仓库是私有的，GitHub 对私有仓库的匿名 API 请求一律返回 404，
// 于是「检查更新」在开箱状态下永远显示「没有已发布版本」。要求每台新机器先手动
// 配一次令牌，等于把一键更新的第一步变成人工步骤。
//
// 为什么是密文而不是明文：安装包会被分发、被解压、被 sha256 扫描。明文令牌会直接被
// `strings` 之类的工具捞出来；密文至少让它不是一眼可见，把泄露门槛抬到「有人真的
// 解了包并逆向」。**这不是加密安全**——拿到包的人最终能还原出令牌，所以：
//   - 这枚令牌必须是 fine-grained PAT，只对发布仓库授予 Contents: Read；
//   - 每次发版轮换，旧包里的令牌随之作废；
//   - 优先级最低：环境变量与界面配置都能覆盖它（见 server.updateToken）。
//
// 由 CI 在构建时通过 -ldflags -X 写入；本地构建为空，行为与以前一致。
var builtinToken = ""

// builtinTokenKey 是混淆密钥。它和密文一起出现在二进制里，只起「不是明文」的作用。
const builtinTokenKey = "nian-selfupdate-v2"

// BuiltinToken 返回内置令牌的明文（未配置时为空串）。
func BuiltinToken() string {
	return decodeToken(builtinToken)
}

// HasBuiltinToken 报告发布包是否内置了令牌。
func HasBuiltinToken() bool {
	return strings.TrimSpace(builtinToken) != ""
}

// EncodeToken 把令牌编码成可写进 -ldflags 的密文（CI 与本地工具共用）。
func EncodeToken(plain string) string {
	return encodeToken(plain)
}

func encodeToken(plain string) string {
	plain = strings.TrimSpace(plain)
	if plain == "" {
		return ""
	}
	b := []byte(plain)
	for i := range b {
		b[i] ^= builtinTokenKey[i%len(builtinTokenKey)]
	}
	return base64.RawStdEncoding.EncodeToString(b)
}

func decodeToken(enc string) string {
	enc = strings.TrimSpace(enc)
	if enc == "" {
		return ""
	}
	raw, err := base64.RawStdEncoding.DecodeString(enc)
	if err != nil {
		return ""
	}
	for i := range raw {
		raw[i] ^= builtinTokenKey[i%len(builtinTokenKey)]
	}
	return strings.TrimSpace(string(raw))
}