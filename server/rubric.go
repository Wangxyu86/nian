package server

// 评分标准集（「评分标准」分区）的 HTTP 接口。
//
// 设计取向：标准是数据不是代码。每年规则不同 → 用户上传当年原文 → 解析成结构化
// 条目 → 存成一份可复用、可版本化的标准集；任务建的时候选一份或多份。
// 解析只是"初稿整理"，一定要人工核对过再保存——分值和上限错一个量级，后面的
// 计分和复核全是错的，而这类错误在报告里看不出来。

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"antifox/db"
	"antifox/report"
)

func (s *Server) rubricOperator(r *http.Request) string {
	if op := s.operator(r); op != "" {
		return op
	}
	return "unknown"
}

// GET /api/rubrics — 列出所有评分标准集。
func (s *Server) listRubrics(w http.ResponseWriter, r *http.Request) {
	items, err := s.m.pg.ListRubrics()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if items == nil {
		items = []*db.ScoreRubric{}
	}
	writeJSON(w, 200, map[string]any{"rubrics": items})
}

type rubricReq struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Source      string         `json:"source"`
	SourceName  string         `json:"source_name"`
	Items       []db.ScoreItem `json:"items"`
}

// POST /api/rubrics — 新建一份标准集。
func (s *Server) createRubric(w http.ResponseWriter, r *http.Request) {
	var req rubricReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	id, err := s.m.pg.CreateRubric(req.Name, req.Description, req.Source, req.SourceName, req.Items, s.rubricOperator(r))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "id": id})
}

// GET /api/rubrics/{id} — 详情。
func (s *Server) getRubric(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	rb, err := s.m.pg.GetRubric(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, rb)
}

// PUT /api/rubrics/{id} — 改名 / 改条目。
func (s *Server) updateRubric(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var req rubricReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if err := s.m.pg.UpdateRubric(id, req.Name, req.Description, req.Items); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// DELETE /api/rubrics/{id} — 删除。已实例化到任务里的条目不受影响（任务内那份是
// 独立快照），所以删标准不会把历史任务的分值一起抹掉。
func (s *Server) deleteRubric(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err := s.m.pg.DeleteRubric(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/rubrics/parse — 把评分标准原文解析成条目草稿（不落库）。
func (s *Server) parseRubric(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text string `json:"text"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if strings.TrimSpace(req.Text) == "" {
		writeErr(w, 400, "请先粘贴评分标准原文")
		return
	}
	items, err := report.ParseScoreItems(r.Context(), s.m.pg, req.Text)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "count": len(items), "items": items})
}

// GET /api/tasks/{id}/rubrics — 这个任务挂了哪些标准集。
func (s *Server) getTaskRubrics(w http.ResponseWriter, r *http.Request) {
	taskID, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	ids, err := s.m.pg.TaskRubricIDs(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"rubric_ids": ids})
}

// POST /api/tasks/{id}/rubrics — 换标准（允许跑到一半换）。
//
// 语义见 db.SetTaskRubrics：已复核的保留、已声称的保留、纯待复核的旧条目清掉。
// 这里额外做一件事：换完把「评分项清单」的变化写进 activity，让人在时间线上
// 能看到「什么时候换了标准」——否则事后看报告分值对不上，无从追查。
func (s *Server) setTaskRubrics(w http.ResponseWriter, r *http.Request) {
	taskID, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var req struct {
		RubricIDs []int64 `json:"rubric_ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	added, removed, err := s.m.pg.SetTaskRubrics(taskID, req.RubricIDs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if t, ok := s.m.Task(strconv.FormatInt(taskID, 10)); ok {
		s.engine.emitActivity(t, db.Activity{
			Worker:  "planner",
			Kind:    "alert",
			Summary: scoreRubricChangeNote(req.RubricIDs, added, removed),
		})
		// 换了标准就得让 planner 重新看一遍：新的得分点要变成新的探索方向，
		// 否则它会带着旧清单一直跑到超时（plannerLoop 只响应 notify 事件）。
		s.notifyTask(taskID)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "added": added, "removed": removed, "rubric_ids": req.RubricIDs})
}

func scoreRubricChangeNote(ids []int64, added, removed int) string {
	if len(ids) == 0 {
		return "已取消评分标准：本任务改为按普通渗透测试执行，不再计分（已复核的条目保留）"
	}
	return "已更换评分标准：新增 " + strconv.Itoa(added) + " 条得分点、清理 " + strconv.Itoa(removed) + " 条未动过的旧条目（已复核/已声称的保留）"
}