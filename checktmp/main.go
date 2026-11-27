package main

import (
	"encoding/json"
	"fmt"
	"strings"

	"antifox/engine/skill"
)

func main() {
	reg, err := skill.LoadDir(`E:\DeepSeek工作区\antifox-src\skills`)
	if err != nil {
		fmt.Println("LoadDir err:", err)
		return
	}
	list := reg.List()
	fmt.Println("技能数:", len(list))
	// 构造和 DB 里一样的 payload
	raw, _ := json.Marshal(map[string]any{"summary": "按 linux-privilege-escalation 技能的敏感文件检查清单，对 http://127.0.0.1:8100 逐项核验"})
	hay := strings.ToLower(string(raw))
	fmt.Println("hay 片段:", hay[:80])
	n := 0
	for _, s := range list {
		if s.Name != "" && strings.Contains(hay, strings.ToLower(s.Name)) {
			fmt.Println("  MATCH:", s.Name, "| desc 长度:", len(s.Description), "| 正文长度:", len(s.Instructions))
			n++
		}
	}
	fmt.Println("命中数:", n)
}