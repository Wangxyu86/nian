package server

// 知识包 HTTP 接口：打包 → 审核 → 发布 → 撤回/恢复。
//
// 和 server/knowledge.go 的分工：那边是"文档 CRUD + 检索预览"，这里是"这批知识
// 能不能被 agent 用"的闸门。检索侧只认 status='active'（见 db/knowledge.go）。

import (
	"net/http"
	"strconv"
	"strings"

	"antifox/db"
)

// 取当前操作者（审计用）。
func (s *Server) operator(r *http.Request) string {
	if a := CurrentAccess(r); a != nil && strings.TrimSpace(a.User.Username) != "" {
		return a.User.Username
	}
	return "admin"
}

// GET /api/knowledge/packs
func (s *Server) listKnowledgePacks(w http.ResponseWriter, r *http.Request) {
	packs, err := s.m.pg.ListKnowledgePacks()
	if err != nil {
		writeErr(w, 500, "读取失败: "+err.Error())
		return
	}
	draft, active, archived, _ := s.m.pg.DocStatusCounts()
	cfg, _ := s.m.pg.GetKnowledgeConfig()
	requireReview := true
	if cfg != nil {
		requireReview = cfg.RequireReview
	}
	writeJSON(w, 200, map[string]any{
		"packs":          packs,
		"pending":        draft,
		"active":         active,
		"archived":       archived,
		"require_review": requireReview,
	})
}

// POST /api/knowledge/packs  {name, version, description}
func (s *Server) createKnowledgePack(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Name        string `json:"name"`
		Version     string `json:"version"`
		Description string `json:"description"`
	}
	if err := decode(r, &b); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	id, err := s.m.pg.CreateKnowledgePack(b.Name, b.Version, b.Description, s.operator(r))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id})
}

// GET /api/knowledge/packs/{id}
func (s *Server) getKnowledgePack(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	p, err := s.m.pg.GetKnowledgePack(id)
	if err != nil {
		writeErr(w, 404, "知识包不存在")
		return
	}
	docs, err := s.m.pg.PackDocs(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"pack": p, "docs": docs})
}

// POST /api/knowledge/packs/{id}/publish
func (s *Server) publishKnowledgePack(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	n, err := s.m.pg.PublishKnowledgePack(id, s.operator(r))
	if err != nil {
		writeErr(w, 500, "发布失败: "+err.Error())
		return
	}
	// 知识是全局资料，发布会改变每条任务 system prompt 里的【全局知识库】清单。
	// 正在跑的任务必须重新规划一轮才能用上，否则一直拿旧清单跑到超时。
	woke := s.notifyRunningTasks()
	writeJSON(w, 200, map[string]any{"ok": true, "published_docs": n, "woke_tasks": woke})
}

// POST /api/knowledge/packs/{id}/archive  —— 撤回整包（发错了的止损动作）
func (s *Server) archiveKnowledgePack(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	n, err := s.m.pg.ArchiveKnowledgePack(id)
	if err != nil {
		writeErr(w, 500, "撤回失败: "+err.Error())
		return
	}
	// 撤回同理：正在跑的任务需要重新规划才能意识到这些知识已经下线
	// （尤其是它刚依据这些知识制定了方向）。
	woke := s.notifyRunningTasks()
	writeJSON(w, 200, map[string]any{"ok": true, "archived_docs": n, "woke_tasks": woke})
}

// POST /api/knowledge/packs/{id}/restore —— 把撤回的包重新上线
func (s *Server) restoreKnowledgePack(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	n, err := s.m.pg.RestoreKnowledgePack(id, s.operator(r))
	if err != nil {
		writeErr(w, 500, "恢复失败: "+err.Error())
		return
	}
	woke := s.notifyRunningTasks()
	writeJSON(w, 200, map[string]any{"ok": true, "restored_docs": n, "woke_tasks": woke})
}

// POST /api/knowledge/packs/{id}/assign  {doc_ids: []int64}
func (s *Server) assignKnowledgePack(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var b struct {
		DocIDs []int64 `json:"doc_ids"`
	}
	if err := decode(r, &b); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	n, err := s.m.pg.AssignDocsToPack(id, b.DocIDs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "assigned": n})
}

// POST /api/knowledge/{id}/status  {status: draft|active|archived}
//
// 单篇审核：待审 → 放行（active）或 下线（archived）。放行后才可能被 agent 检索到。
func (s *Server) setKnowledgeDocStatus(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var b struct {
		Status string `json:"status"`
	}
	if err := decode(r, &b); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if err := s.m.pg.SetKnowledgeDocStatus(id, b.Status); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	go s.indexKnowledgeAsync(id)
	out, _ := s.m.pg.GetKnowledgeDoc(id)
	writeJSON(w, 200, out)
}

// PUT /api/knowledge/config 的补充开关：审核流程。
func (s *Server) setKnowledgeReview(w http.ResponseWriter, r *http.Request) {
	var b struct {
		RequireReview bool `json:"require_review"`
	}
	if err := decode(r, &b); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if err := s.m.pg.SetKnowledgeReview(b.RequireReview); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	cfg, _ := s.m.pg.GetKnowledgeConfig()
	writeJSON(w, 200, cfg)
}

var _ = db.KnowledgePack{}
