package db

// 任务「知识使用情况」的查询。
//
// 为什么要单独做这个：平台有两种知识来源——任务自己上传的项目知识（确定性注入，
// 必读）和全局知识库（语义检索/清单注入）。agent 到底用了哪一份、哪一条，如果
// 只能靠人去猜，出问题时（"它怎么知道这个口令的？""这条结论哪来的？"）根本无法
// 复盘。所以这里把"注入过的"和"检索命中的"都落成可查的数据。

import (
	"time"
)

// KnowledgeDigest 是全局知识的一条摘要，用于注入和展示。
type KnowledgeDigest struct {
	ID       int64  `json:"id"`
	Title    string `json:"title"`
	Category string `json:"category"`
	Source   string `json:"source"`
	Preview  string `json:"preview"`
}

// GlobalKnowledgeDigest 取全局知识库里已生效（status='active'）的文档摘要。
//
// 只取 active：draft 是待审核的，archived 是下线的，把这两类注入给 agent 等于
// 让未经人确认的内容混进决策依据。
func (d *DB) GlobalKnowledgeDigest(limit int) ([]KnowledgeDigest, error) {
	if limit <= 0 || limit > 50 {
		limit = 15
	}
	rows, err := d.Query(`SELECT id, title, coalesce(category,''), coalesce(source,''),
		left(content, 400)
		FROM knowledge_docs
		WHERE scope = 'global' AND status = 'active'
		ORDER BY updated_at DESC, id DESC
		LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []KnowledgeDigest{}
	for rows.Next() {
		var k KnowledgeDigest
		if err := rows.Scan(&k.ID, &k.Title, &k.Category, &k.Source, &k.Preview); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// GlobalKnowledgeCount 全局知识库已生效文档数（用于"还有 N 条未展示"的提示）。
func (d *DB) GlobalKnowledgeCount() (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM knowledge_docs WHERE scope='global' AND status='active'`).Scan(&n)
	return n, err
}

// KnowledgeUsage 是任务实际用过的一条知识（注入或检索命中）。
type KnowledgeUsage struct {
	DocID  int64     `json:"doc_id"`
	Title  string    `json:"title"`
	Kind   string    `json:"kind"` // injected | retrieved
	Hits   int       `json:"hits"`
	LastAt time.Time `json:"last_at"`
}

// TaskKnowledgeRetrieved 汇总某任务检索过的知识条目（来自 knowledge_retrieval_logs）。
//
// 同一份文档可能被不同意图检索过多次，这里按 doc 聚合，给出命中次数和最后一次时间——
// 人看的是"这条知识到底有没有被用上"，而不是一条条流水。
func (d *DB) TaskKnowledgeRetrieved(taskID int64, limit int) ([]KnowledgeUsage, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := d.Query(`
		SELECT x.doc_id,
		       coalesce(kd.title, '(已删除的文档)'),
		       count(*) AS hits,
		       max(x.created_at) AS last_at
		FROM knowledge_retrieval_logs l
		CROSS JOIN LATERAL unnest(l.doc_ids) AS x(doc_id)
		LEFT JOIN knowledge_docs kd ON kd.id = x.doc_id
		WHERE l.task_id = $1
		GROUP BY x.doc_id, kd.title
		ORDER BY hits DESC, last_at DESC
		LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []KnowledgeUsage{}
	for rows.Next() {
		var u KnowledgeUsage
		if err := rows.Scan(&u.DocID, &u.Title, &u.Hits, &u.LastAt); err != nil {
			return nil, err
		}
		u.Kind = "retrieved"
		out = append(out, u)
	}
	return out, rows.Err()
}