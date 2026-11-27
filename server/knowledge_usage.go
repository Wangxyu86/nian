package server

// 任务详情「知识」页的数据来源：这个任务到底用到了哪些知识。
//
// 两条来源、两种性质，必须在界面上分开标清楚：
//   - 项目知识：本任务上传、确定性注入 system prompt（模型一定看到过）；
//   - 全局知识库：不注入正文，只在 system 里给清单 + 摘要，正文靠 search_knowledge
//     按需检索。所以"清单里出现过"不等于"真的被读过"，这里用 injected / retrieved
//     两个标记区分，避免用户以为模型把整库都读了一遍。

import (
	"net/http"
	"strconv"
)

// GET /api/tasks/{id}/knowledge-usage
func (s *Server) taskKnowledgeUsage(w http.ResponseWriter, r *http.Request) {
	taskID, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if taskID <= 0 {
		writeErr(w, 400, "任务 id 无效")
		return
	}

	docs, err := s.m.pg.ListTaskProjectDocs(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	digests, err := s.m.pg.GlobalKnowledgeDigest(12)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	total, _ := s.m.pg.GlobalKnowledgeCount()
	retrieved, err := s.m.pg.TaskKnowledgeRetrieved(taskID, 50)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	writeJSON(w, 200, map[string]any{
		"project_docs":     projectDocCards(docs),
		"global_injected":  digests,
		"global_total":     total,
		"global_retrieved": retrieved,
		// 有项目知识时项目知识优先；没有时就以全局知识为主。前端据此决定展示顺序与文案。
		"project_preferred": len(docs) > 0,
	})
}