package db

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// 知识包：一次审核、一次发布、一次回滚。
//
// 这套东西存在的理由：知识库里的内容最终会进模型上下文，等于"能影响 agent 决策的
// 代码"。允许它半自动地实时更新，跟允许别人往你的部署里推代码没有区别。所以流程是
// 打包 → 审核 → 发布 → （出错时）整包回滚，而不是"上传即可检索"。

// CreateKnowledgePack 建一个空包（draft）。
func (d *DB) CreateKnowledgePack(name, version, description, createdBy string) (int64, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return 0, errors.New("知识包名称不能为空")
	}
	var id int64
	err := d.QueryRow(`INSERT INTO knowledge_packs (name, version, description, created_by)
		VALUES ($1,$2,$3,$4) RETURNING id`,
		name, strings.TrimSpace(version), strings.TrimSpace(description), createdBy).Scan(&id)
	return id, err
}

// ListKnowledgePacks 列出全部知识包，带文档统计。
func (d *DB) ListKnowledgePacks() ([]*KnowledgePack, error) {
	rows, err := d.Query(`SELECT p.id, p.name, p.version, p.description, p.status, p.created_by,
			COALESCE(p.published_by,''), p.published_at, p.created_at, p.updated_at,
			COALESCE(c.docs,0), COALESCE(c.drafts,0), COALESCE(c.actives,0)
		FROM knowledge_packs p
		LEFT JOIN (
			SELECT pack_id,
				COUNT(*) AS docs,
				COUNT(*) FILTER (WHERE status='draft') AS drafts,
				COUNT(*) FILTER (WHERE status='active') AS actives
			FROM knowledge_docs WHERE pack_id IS NOT NULL GROUP BY pack_id
		) c ON c.pack_id = p.id
		ORDER BY p.status='published' DESC, p.created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*KnowledgePack{}
	for rows.Next() {
		var p KnowledgePack
		var pubAt sql.NullTime
		if err := rows.Scan(&p.ID, &p.Name, &p.Version, &p.Description, &p.Status, &p.CreatedBy,
			&p.PublishedBy, &pubAt, &p.CreatedAt, &p.UpdatedAt, &p.Docs, &p.Drafts, &p.Actives); err != nil {
			return nil, err
		}
		if pubAt.Valid {
			t := pubAt.Time
			p.PublishedAt = &t
		}
		out = append(out, &p)
	}
	return out, rows.Err()
}

// GetKnowledgePack 取单个包。
func (d *DB) GetKnowledgePack(id int64) (*KnowledgePack, error) {
	var p KnowledgePack
	var pubAt sql.NullTime
	err := d.QueryRow(`SELECT id, name, version, description, status, created_by, COALESCE(published_by,''),
			published_at, created_at, updated_at FROM knowledge_packs WHERE id=$1`, id).
		Scan(&p.ID, &p.Name, &p.Version, &p.Description, &p.Status, &p.CreatedBy, &p.PublishedBy,
			&pubAt, &p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if pubAt.Valid {
		t := pubAt.Time
		p.PublishedAt = &t
	}
	return &p, nil
}

// AssignDocsToPack 把文档归入某个包。
func (d *DB) AssignDocsToPack(packID int64, docIDs []int64) (int, error) {
	if len(docIDs) == 0 {
		return 0, nil
	}
	res, err := d.Exec(`UPDATE knowledge_docs SET pack_id=$1, updated_at=now() WHERE id = ANY($2)`, packID, docIDs)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// PackDocs 列出包内文档（不含正文，列表用）。
func (d *DB) PackDocs(packID int64) ([]*KnowledgeDoc, error) {
	rows, err := d.Query(`SELECT id, scope, task_id, category, title, source, file_name, bytes, indexed, status, created_at, updated_at
		FROM knowledge_docs WHERE pack_id=$1 ORDER BY category, created_at`, packID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*KnowledgeDoc{}
	for rows.Next() {
		var doc KnowledgeDoc
		var tid sql.NullInt64
		if err := rows.Scan(&doc.ID, &doc.Scope, &tid, &doc.Category, &doc.Title, &doc.Source,
			&doc.FileName, &doc.Bytes, &doc.Indexed, &doc.Status, &doc.CreatedAt, &doc.UpdatedAt); err != nil {
			return nil, err
		}
		doc.PackID = &packID
		out = append(out, &doc)
	}
	return out, rows.Err()
}

// PublishKnowledgePack 发包：包内所有 draft 文档变 active，包状态变 published。
//
// 事务的意义：发布到一半失败会留下"半包生效"的状态——比没发出去更糟。
func (d *DB) PublishKnowledgePack(id int64, by string) (int, error) {
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	res, err := tx.Exec(`UPDATE knowledge_docs SET status='active', updated_at=now()
		WHERE pack_id=$1 AND status IN ('draft','archived')`, id)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if _, err := tx.Exec(`UPDATE knowledge_packs SET status='published', published_by=$2, published_at=now(), updated_at=now() WHERE id=$1`, id, by); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return int(n), nil
}

// ArchiveKnowledgePack 撤回发包：包内 active 文档全部下线，包标 archived。
//
// 这是"发错了"的止损动作：不是删除（删除丢证据、且无法回滚），而是下线。
func (d *DB) ArchiveKnowledgePack(id int64) (int, error) {
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE knowledge_docs SET status='archived', updated_at=now() WHERE pack_id=$1 AND status='active'`, id)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if _, err := tx.Exec(`UPDATE knowledge_packs SET status='archived', updated_at=now() WHERE id=$1`, id); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return int(n), nil
}

// RestoreKnowledgePack 把已撤回的包重新上线（回滚到上一次发布的内容）。
func (d *DB) RestoreKnowledgePack(id int64, by string) (int, error) {
	return d.PublishKnowledgePack(id, by)
}

// DocStatusCounts 返回各状态的文档数，供概览展示。
func (d *DB) DocStatusCounts() (draft, active, archived int, err error) {
	rows, err := d.Query(`SELECT status, COUNT(*) FROM knowledge_docs GROUP BY status`)
	if err != nil {
		return 0, 0, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return 0, 0, 0, err
		}
		switch st {
		case "draft":
			draft = n
		case "active":
			active = n
		case "archived":
			archived = n
		}
	}
	return draft, active, archived, rows.Err()
}

// 编译期占位：确保 time 在该文件被使用（模式变更时不会因未用导入而报错）。
var _ = time.Time{}
