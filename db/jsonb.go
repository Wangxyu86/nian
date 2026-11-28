// jsonb.go：写 JSONB 之前的清理。上游 db 包里有，二开只留了 utf8Clean，
// 这里补上 jsonbClean —— Postgres 的 jsonb 不接受 \u0000，模型输出里夹一个
// 空字节就会让整条 INSERT 报错，所以入库前必须把它剥掉。
package db

import (
	"bytes"
)

func jsonbClean(b []byte) []byte {
	if !bytes.Contains(b, []byte("\\u0000")) {
		return []byte(utf8Clean(string(b)))
	}
	out := make([]byte, 0, len(b))
	bs := 0 // consecutive backslashes already emitted before position i
	for i := 0; i < len(b); i++ {
		if b[i] == '\\' && bs%2 == 0 && i+5 < len(b) &&
			b[i+1] == 'u' && b[i+2] == '0' && b[i+3] == '0' && b[i+4] == '0' && b[i+5] == '0' {
			i += 5 // skip the whole \u0000
			bs = 0
			continue
		}
		if b[i] == '\\' {
			bs++
		} else {
			bs = 0
		}
		out = append(out, b[i])
	}
	return []byte(utf8Clean(string(out)))
}
