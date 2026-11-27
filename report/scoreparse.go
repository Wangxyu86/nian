package report

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"antifox/db"
)

// scoreParseSys 是"把评分标准原文转成结构化评分项"的提示词。
//
// 这条链路存在的理由：每年 HW/攻防演练的评分标准都是一大段中文（规则 + 得分表），
// 人工把它抄成 50 条 JSON 既枯燥又容易漏项、抄错分值。让模型先做一次结构化的
// 初稿，人只需在界面上核对增删改 —— 仍然不自动落库，也没有任何自动计分。
const scoreParseSys = `你是网络安全演练评分规则的整理助手。把用户给的评分标准原文整理成结构化评分项。

只输出 JSON，形如：
{"items":[{"key":"web_admin_8090","name":"门户后台管理员","group_name":"Web 系统","points":100,"cap":1000,"requirement":"须提供登录界面截图，含用户名与后台入口","target_hint":"127.0.0.1:8090"}]}

字段要求：
- key：英文小写 + 下划线，全局唯一。同一类的不同实例必须分开（如 web_admin_8090 / web_admin_8091），
  因为原文写"每个 X 分、上限 N"时，每个实例是独立得分点。
- name：中文名称，尽量用原文措辞。
- group_name：得分大类（如 域名控制 / 终端 / 邮箱 / OA / 服务器主机 / 数据库 / 网络设备 / Web 系统 / 漏洞 / 数据）。
- points：该项分值，必须是数字（原文是"每台 20 分"就填 20）。
- cap：该大类的上限分值，原文写了"上限 N 分"就填 N，没写就填 0。
- requirement：取证要求（原文里的"须提供…截图/证明"之类），没有就留空。
- target_hint：只有当原文明确限定"某个具体系统/地址"时才填（如 127.0.0.1:8090）；否则留空。
  不要凭猜测填它 —— 填错的后果是 agent 的真实证据会被拒绝。

注意：不要臆造原文没有的评分项；不要漏掉表格里的行；不要把不同系统合并成一条。`

// ParseScoreItems 把一段评分标准正文解析成评分项草稿（不落库，由调用方确认后再导入）。
func ParseScoreItems(ctx context.Context, pg *db.DB, text string) ([]db.ScoreItem, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, fmt.Errorf("评分标准文本为空")
	}
	// 太长就截断：评分标准一般几千字，超过这个量基本是误粘贴了别的东西。
	if r := []rune(text); len(r) > 20000 {
		text = string(r[:20000])
	}
	raw, err := complete(ctx, pg, scoreParseSys, text, 8000)
	if err != nil {
		return nil, err
	}
	raw = strings.TrimSpace(raw)
	// 模型有时会包一层 ```json 围栏。
	if strings.HasPrefix(raw, "```") {
		if i := strings.Index(raw, "\n"); i > 0 {
			raw = raw[i+1:]
		}
		raw = strings.TrimSuffix(strings.TrimSpace(raw), "```")
	}
	// 兜底：从第一个 { 到最后一个 } 截取。
	if i, j := strings.Index(raw, "{"), strings.LastIndex(raw, "}"); i >= 0 && j > i {
		raw = raw[i : j+1]
	}
	var out struct {
		Items []db.ScoreItem `json:"items"`
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("模型返回的不是合法评分项 JSON：%v", err)
	}
	// 清洗：key 必填且去重、points 非法归零。
	seen := map[string]bool{}
	kept := make([]db.ScoreItem, 0, len(out.Items))
	for _, it := range out.Items {
		it.Key = strings.TrimSpace(it.Key)
		it.Name = strings.TrimSpace(it.Name)
		if it.Key == "" || it.Name == "" {
			continue
		}
		if seen[it.Key] {
			continue
		}
		seen[it.Key] = true
		if it.Points < 0 {
			it.Points = 0
		}
		if it.Cap < 0 {
			it.Cap = 0
		}
		it.State = db.ScorePending
		kept = append(kept, it)
	}
	if len(kept) == 0 {
		return nil, fmt.Errorf("没有解析出任何评分项")
	}
	return kept, nil
}
