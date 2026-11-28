package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

// ScopeRequest 是一行「范围扩展申请」。agent 只能写这张表，不能直接改
// company_scope：任何新增的授权范围都必须经人类在 UI 里批准后才生效。
type ScopeRequest struct {
	ID          int64  `json:"id"`
	TaskID      *int64 `json:"task_id,omitempty"`
	CompanyID   *int64 `json:"company_id,omitempty"`
	Kind        string `json:"kind"`
	Value       string `json:"value"`
	Raw         string `json:"raw"`
	Reason      string `json:"reason,omitempty"`
	Status      string `json:"status"`
	RequestedBy string `json:"requested_by"`
	DecidedBy   string `json:"decided_by,omitempty"`
	DecidedAt   string `json:"decided_at,omitempty"`
	Note        string `json:"note,omitempty"`
	CreatedAt   string `json:"created_at"`
}

// SetTaskCompany 把任务绑定到某个公司；绑定后 TaskScope 才会取到有效范围。
func (d *DB) SetTaskCompany(taskID, companyID int64) error {
	if taskID <= 0 {
		return fmt.Errorf("taskID 无效")
	}
	_, err := d.Exec(`UPDATE tasks SET company_id = NULLIF($2, 0) WHERE id = $1`, taskID, companyID)
	return err
}

// ActiveScope 返回某公司当前已确认生效的授权范围（只取 status='active'）。
func (s *CompanyStore) ActiveScope(companyID int64) ([]ParsedScope, error) {
	if companyID <= 0 {
		return nil, nil
	}
	rows, err := s.db.Query(`
SELECT kind, COALESCE(domain, ''), COALESCE(net::text, ''), raw
FROM company_scope
WHERE company_id = $1 AND status = 'active'
ORDER BY id`, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ParsedScope
	for rows.Next() {
		var p ParsedScope
		if err := rows.Scan(&p.Kind, &p.Domain, &p.Net, &p.Raw); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// TaskScopeRaw 返回任务实际生效的授权范围原文（一行一条），供注入 agent 提示词。
// 与 TaskScope 同源（任务级 scope_text 优先，否则公司 active 规则），但只取 Raw：
// 提示词里要的是操作员当初写的那行字，不是归一化后的 /32。
// 空返回 = 该任务没有声明范围（判定层会拦掉一切，见 guard 的「未配置即全拦」）。
func (d *DB) TaskScopeRaw(taskID int64) []string {
	rules, err := d.TaskScope(taskID)
	if err != nil || len(rules) == 0 {
		return nil
	}
	out := make([]string, 0, len(rules))
	seen := make(map[string]bool, len(rules))
	for _, r := range rules {
		raw := strings.TrimSpace(r.Raw)
		if raw == "" {
			if r.Net != "" {
				raw = r.Net
			} else if r.Domain != "" {
				raw = r.Domain
			}
		}
		if raw == "" || seen[raw] {
			continue
		}
		seen[raw] = true
		out = append(out, raw)
	}
	return out
}

// TaskScope 返回某任务实际生效的授权范围：任务归属公司（tasks.company_id）的
// active 规则。任务没有归属公司时返回空（→ 判定层放行，保持旧行为）。
func (d *DB) TaskScope(taskID int64) ([]ParsedScope, error) {
	if taskID <= 0 {
		return nil, nil
	}
	var (
		companyID sql.NullInt64
		scopeText string
	)
	if err := d.QueryRow(`SELECT company_id, COALESCE(scope_text,'') FROM tasks WHERE id = $1`, taskID).
		Scan(&companyID, &scopeText); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	// 任务级声明优先：只要本任务建的时候写明了范围，就只认它（以及此后被人工批准的
	// 扩范围申请——那些在批准时会追加进 scope_text）。**不继承同公司其他任务的历史范围**：
	// 实测踩过：任务只声明 127.0.0.1，却因为同公司早前批过 172.18.0.2，agent 直接就能打。
	if strings.TrimSpace(scopeText) != "" {
		if rules, _ := ParseScopeLines(scopeText); len(rules) > 0 {
			return rules, nil
		}
	}
	if !companyID.Valid || companyID.Int64 <= 0 {
		return nil, nil
	}
	return d.Companies().ActiveScope(companyID.Int64)
}

// SetTaskScopeText 记录本任务显式声明的授权范围（一行一条，可为空）。
// 与 tasks.company_id 并存：company_id 决定资产归属，scope_text 决定这个任务能打什么。
//
// 这里必须做规范化：ParseScopeLines 是按行切分的，而用户/前端常常是
// "127.0.0.1, 172.18.0.2" 这样用逗号写在一行里。原样存进去会导致整行解析失败、
// 任务的范围规则变成 0 条，于是连自己声明的目标都被拦（实测踩过这个坑）。
func (d *DB) SetTaskScopeText(taskID int64, text string) error {
	_, err := d.Exec(`UPDATE tasks SET scope_text = $2 WHERE id = $1`, taskID, NormalizeScopeText(text))
	return err
}

// NormalizeScopeText 把逗号/分号/制表符/空白统一成换行，并去掉空行与首尾空白。
func NormalizeScopeText(text string) string {
	fields := strings.FieldsFunc(text, func(r rune) bool {
		switch r {
		case ',', '，', ';', '；', '\t', '\r', '\n', ' ', '、':
			return true
		}
		return false
	})
	return strings.Join(fields, "\n")
}

// RequestScope 由 agent 提交一条范围扩展申请（pending，不生效）。
func (s *CompanyStore) RequestScope(taskID, companyID int64, raw, reason string) (*ScopeRequest, error) {
	p, err := ParseScopeLine(raw)
	if err != nil {
		return nil, err
	}
	value := p.Domain
	if value == "" {
		value = p.Net
	}
	req := &ScopeRequest{
		Kind: p.Kind, Value: value, Raw: raw, Reason: reason,
		Status: "pending", RequestedBy: "agent",
	}
	err = s.db.QueryRow(`
INSERT INTO scope_requests(task_id, company_id, kind, value, raw, reason, status, requested_by)
VALUES (NULLIF($1, 0), NULLIF($2, 0), $3, $4, $5, $6, 'pending', 'agent')
RETURNING id, created_at::text`,
		taskID, companyID, req.Kind, req.Value, req.Raw, req.Reason).
		Scan(&req.ID, &req.CreatedAt)
	if err != nil {
		return nil, err
	}
	return req, nil
}

// ListScopeRequests 列出申请，status 为空表示全部。
func (s *CompanyStore) ListScopeRequests(status string, limit int) ([]ScopeRequest, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	q := `
SELECT id, task_id, company_id, kind, value, raw, COALESCE(reason,''), status,
       requested_by, COALESCE(decided_by,''), COALESCE(decided_at::text,''),
       COALESCE(note,''), created_at::text
FROM scope_requests`
	args := []any{}
	if status != "" {
		q += ` WHERE status = $1`
		args = append(args, status)
	}
	q += ` ORDER BY created_at DESC LIMIT ` + fmt.Sprint(limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScopeRequest
	for rows.Next() {
		var r ScopeRequest
		if err := rows.Scan(&r.ID, &r.TaskID, &r.CompanyID, &r.Kind, &r.Value, &r.Raw,
			&r.Reason, &r.Status, &r.RequestedBy, &r.DecidedBy, &r.DecidedAt,
			&r.Note, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DecideScopeRequest 批准或拒绝一条申请。批准时把范围写入 company_scope
// （status='active'、source='request'、带确认人），拒绝只更新状态。
func (s *CompanyStore) DecideScopeRequest(id int64, approve bool, decidedBy, note string) error {
	if decidedBy == "" {
		decidedBy = "human"
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var (
		taskID, companyID sql.NullInt64
		kind, value, raw  string
		status            string
	)
	err = tx.QueryRow(`
SELECT task_id, company_id, kind, value, raw, status FROM scope_requests WHERE id = $1 FOR UPDATE`, id).
		Scan(&taskID, &companyID, &kind, &value, &raw, &status)
	if err != nil {
		return err
	}
	if status != "pending" {
		return fmt.Errorf("申请 #%d 已是 %s 状态", id, status)
	}

	newStatus := "rejected"
	if approve {
		newStatus = "approved"
		// 没有归属公司时无法落 company_scope —— 由调用方保证先归属。
		if !companyID.Valid || companyID.Int64 <= 0 {
			return fmt.Errorf("申请 #%d 缺少公司归属，无法批准", id)
		}
		var domain, netv any
		if kind == "domain" {
			domain = value
		} else {
			netv = value
		}
		if _, err := tx.Exec(`
INSERT INTO company_scope(company_id, kind, domain, net, raw, reason, status, source, confirmed_by, confirmed_at)
VALUES ($1, $2, $3, $4::cidr, $5, $6, 'active', 'request', $7, now())
ON CONFLICT DO NOTHING`,
			companyID.Int64, kind, domain, netv, raw, note, decidedBy); err != nil {
			return err
		}
		// 批准后把这条范围追加到任务自己的 scope_text：TaskScope 现在优先认任务级声明，
		// 不追加的话"批准了但仍被拦"。
		if taskID.Valid && taskID.Int64 > 0 {
			if _, err := tx.Exec(`
UPDATE tasks SET scope_text = CASE WHEN scope_text = '' THEN $2 ELSE scope_text || E'\n' || $2 END
WHERE id = $1`, taskID.Int64, raw); err != nil {
				return err
			}
		}
	}

	if _, err := tx.Exec(`
UPDATE scope_requests SET status = $2, decided_by = $3, decided_at = now(), note = $4
WHERE id = $1`, id, newStatus, decidedBy, note); err != nil {
		return err
	}
	return tx.Commit()
}

// ScopeAuditEntry 是一条工具调用级审计记录。
type ScopeAuditEntry struct {
	ID       int64    `json:"id"`
	TaskID   *int64   `json:"task_id,omitempty"`
	ToolName string   `json:"tool_name"`
	Targets  []string `json:"targets"`
	Decision string   `json:"decision"`
	Rule     string   `json:"rule,omitempty"`
	Reason   string   `json:"reason,omitempty"`
	CreatedAt string  `json:"created_at"`
}

// RecordScopeAudit 落一条 scope 判定审计（放行也记，便于事后复盘）。
func (d *DB) RecordScopeAudit(taskID int64, toolName string, targets []string, decision, rule, reason string) error {
	if targets == nil {
		targets = []string{}
	}
	b, err := json.Marshal(targets)
	if err != nil {
		return err
	}
	_, err = d.Exec(`
INSERT INTO scope_audit(task_id, tool_name, targets, decision, rule, reason)
VALUES (NULLIF($1, 0), $2, $3::jsonb, $4, $5, $6)`,
		taskID, toolName, string(b), decision, rule, reason)
	return err
}

// ListScopeAudit 列出最近的审计记录（可按任务过滤）。
func (d *DB) ListScopeAudit(taskID int64, limit int) ([]ScopeAuditEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT id, task_id, tool_name, targets::text, decision, COALESCE(rule,''), COALESCE(reason,''), created_at::text
FROM scope_audit`
	args := []any{}
	if taskID > 0 {
		q += ` WHERE task_id = $1`
		args = append(args, taskID)
	}
	q += ` ORDER BY id DESC LIMIT ` + fmt.Sprint(limit)
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScopeAuditEntry
	for rows.Next() {
		var e ScopeAuditEntry
		var tj string
		if err := rows.Scan(&e.ID, &e.TaskID, &e.ToolName, &tj, &e.Decision, &e.Rule, &e.Reason, &e.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(tj), &e.Targets)
		out = append(out, e)
	}
	return out, rows.Err()
}
