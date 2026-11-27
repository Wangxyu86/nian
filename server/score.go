package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"antifox/report"

	pgdb "antifox/db"
)

// ---------- GET /api/tasks/{id}/score ----------
// 返回该任务的评分项 + 汇总。前端"评分进度"用这个。
func (s *Server) getTaskScore(w http.ResponseWriter, r *http.Request) {
	taskID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "task id 无效")
		return
	}
	items, err := s.m.pg.ListScoreItems(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	sum, err := s.m.pg.ScoreSummaryFor(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"summary": sum, "items": items})
}

// ---------- POST /api/tasks/{id}/score/parse ----------
// body: {"text":"<评分标准原文>"}
// 让模型把每年的评分标准原文整理成评分项草稿，**不落库** —— 调用方（前端）把结果
// 放进编辑框由人核对，确认后再走 /score/import。这样每年换规则只需粘贴一次。
func (s *Server) parseTaskScore(w http.ResponseWriter, r *http.Request) {
	taskID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "task id 无效")
		return
	}
	var body struct {
		Text string `json:"text"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if strings.TrimSpace(body.Text) == "" {
		writeErr(w, 400, "评分标准文本为空")
		return
	}
	items, err := report.ParseScoreItems(r.Context(), s.m.pg, body.Text)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// 顺手把 taskID 填上，前端可直接改完再导入。
	for i := range items {
		items[i].TaskID = taskID
	}
	writeJSON(w, 200, map[string]any{"ok": true, "count": len(items), "items": items})
}

// ---------- POST /api/tasks/{id}/score/import ----------
// body: {"items":[{"key":"web_admin","name":"一般Web系统管理员权限","group_name":"Web 系统","points":100,"cap":1000,"requirement":"需登录界面截图"}]}
// 幂等：同 task+key 已存在则跳过，不覆盖已有的 state/evidence。
func (s *Server) importTaskScore(w http.ResponseWriter, r *http.Request) {
	taskID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "task id 无效")
		return
	}
	var body struct {
		Items []pgdb.ScoreItem `json:"items"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if len(body.Items) == 0 {
		writeErr(w, 400, "items 为空")
		return
	}
	added, err := s.m.pg.CreateScoreItems(taskID, body.Items)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	sum, _ := s.m.pg.ScoreSummaryFor(taskID)
	writeJSON(w, 200, map[string]any{"ok": true, "added": added, "total_items": sum.Items})
}

// ---------- POST /api/tasks/{id}/score/{key}/review ----------
// body: {"approve":true,"note":"截图与登录会话对得上"}
// 只有 claimed 状态可以被裁定；已 verified/rejected 的不动，避免误改历史结论。
func (s *Server) reviewTaskScore(w http.ResponseWriter, r *http.Request) {
	taskID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "task id 无效")
		return
	}
	key := strings.TrimSpace(r.PathValue("key"))
	if key == "" {
		writeErr(w, 400, "key 无效")
		return
	}
	var body struct {
		Approve bool   `json:"approve"`
		Note    string `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	by := "human"
	if acc := CurrentAccess(r); acc != nil && acc.User.Username != "" {
		by = acc.User.Username
	}
	ok, err := s.m.pg.ReviewScoreItem(taskID, key, body.Approve, body.Note, by)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !ok {
		writeErr(w, 409, "该评分项不在 claimed 状态，无需裁定")
		return
	}
	sum, _ := s.m.pg.ScoreSummaryFor(taskID)
	writeJSON(w, 200, map[string]any{"ok": true, "approved": body.Approve, "summary": sum})
}
