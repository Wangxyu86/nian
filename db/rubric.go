package db

// 评分标准集（知识库侧的「评分标准」分区）。
//
// 平台不内置任何评分标准：每年演练规则都变，硬编码一份等于把去年的规则套到今年。
// 所以标准是「数据」——用户上传当年原文，解析成结构化条目，存成一份标准集；
// 任务创建时选一份或多份，实例化进该任务的 score_items（任务内那份才是计分依据）。
//
// 为什么标准集与任务内条目要分开：
//   - 标准集是「规则原文的结构化版本」，可复用、可版本化（2025/2026 并存）；
//   - score_items 是「这个任务实际按哪几条打分」，允许人工微调（加一条本单位细则）。
//   如果只存一份，换标准就会连带抹掉人工调整，且历史任务的分值会跟着新标准漂移。

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// ScoreRubric 是一份评分标准集。
type ScoreRubric struct {
	ID          int64       `json:"id"`
	Name        string      `json:"name"`
	Description string      `json:"description"`
	Source      string      `json:"source"`      // upload | manual
	SourceName  string      `json:"source_name"` // 上传时的原始文件名
	Items       []ScoreItem `json:"items"`
	CreatedBy   string      `json:"created_by"`
	CreatedAt   time.Time   `json:"created_at"`
	UpdatedAt   time.Time   `json:"updated_at"`

	// 列表用的派生字段（不落库）
	ItemCount int `json:"item_count"`
	MaxPoints int `json:"max_points"`
}

// normalizeRubricItems 清洗标准集里的条目：丢掉没有 key/名称的、去重、负分归零、
// 强制回 pending（标准集里的条目不可能是"已声称"状态）。
func normalizeRubricItems(items []ScoreItem) []ScoreItem {
	out := make([]ScoreItem, 0, len(items))
	seen := make(map[string]bool, len(items))
	for _, it := range items {
		it.Key = strings.TrimSpace(it.Key)
		it.Name = strings.TrimSpace(it.Name)
		if it.Key == "" || it.Name == "" || seen[it.Key] {
			continue
		}
		seen[it.Key] = true
		if it.Points < 0 {
			it.Points = 0
		}
		if it.Cap < 0 {
			it.Cap = 0
		}
		it.TaskID = 0
		it.State = ScorePending
		it.FindingID = nil
		it.Evidence = ""
		it.Note = ""
		it.GroupName = strings.TrimSpace(it.GroupName)
		it.Requirement = strings.TrimSpace(it.Requirement)
		it.TargetHint = strings.TrimSpace(it.TargetHint)
		out = append(out, it)
	}
	return out
}

// maxPointsOf 按分组上限折算后的理论满分（没有上限的组直接累加）。
func maxPointsOf(items []ScoreItem) int {
	groupCap := map[string]int{}
	groupSum := map[string]int{}
	for _, it := range items {
		g := it.GroupName
		if g == "" {
			g = "未分组"
		}
		groupSum[g] += it.Points
		if it.Cap > 0 {
			if cap, ok := groupCap[g]; !ok || it.Cap < cap {
				groupCap[g] = it.Cap
			}
		}
	}
	total := 0
	for g, sum := range groupSum {
		if cap, ok := groupCap[g]; ok && cap > 0 && sum > cap {
			total += cap
			continue
		}
		total += sum
	}
	return total
}

// CreateRubric 新建一份评分标准集。
func (d *DB) CreateRubric(name, description, source, sourceName string, items []ScoreItem, by string) (int64, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return 0, fmt.Errorf("名称不能为空")
	}
	items = normalizeRubricItems(items)
	if len(items) == 0 {
		return 0, fmt.Errorf("至少要有一条评分项")
	}
	raw, err := json.Marshal(items)
	if err != nil {
		return 0, err
	}
	if source == "" {
		source = "manual"
	}
	var id int64
	err = d.QueryRow(`INSERT INTO score_rubrics (name, description, source, source_name, items, created_by)
		VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
		name, strings.TrimSpace(description), source, strings.TrimSpace(sourceName), raw, by).Scan(&id)
	return id, err
}

const rubricCols = `id, name, description, source, source_name, items, created_by, created_at, updated_at`

func scanRubric(sc interface{ Scan(...any) error }) (*ScoreRubric, error) {
	var r ScoreRubric
	var raw []byte
	if err := sc.Scan(&r.ID, &r.Name, &r.Description, &r.Source, &r.SourceName, &raw, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt); err != nil {
		return nil, err
	}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &r.Items)
	}
	r.ItemCount = len(r.Items)
	r.MaxPoints = maxPointsOf(r.Items)
	return &r, nil
}

// ListRubrics 列出所有标准集（含条目，前端要展示分值分布）。
func (d *DB) ListRubrics() ([]*ScoreRubric, error) {
	rows, err := d.Query(`SELECT ` + rubricCols + ` FROM score_rubrics ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ScoreRubric
	for rows.Next() {
		r, err := scanRubric(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetRubric 取一份标准集。
func (d *DB) GetRubric(id int64) (*ScoreRubric, error) {
	r, err := scanRubric(d.QueryRow(`SELECT `+rubricCols+` FROM score_rubrics WHERE id=$1`, id))
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("评分标准集 %d 不存在", id)
	}
	return r, err
}

// UpdateRubric 改名/改条目（改条目要重新实例化才会影响已建的任务）。
func (d *DB) UpdateRubric(id int64, name, description string, items []ScoreItem) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("名称不能为空")
	}
	items = normalizeRubricItems(items)
	if len(items) == 0 {
		return fmt.Errorf("至少要有一条评分项")
	}
	raw, err := json.Marshal(items)
	if err != nil {
		return err
	}
	_, err = d.Exec(`UPDATE score_rubrics SET name=$2, description=$3, items=$4, updated_at=now() WHERE id=$1`,
		id, name, strings.TrimSpace(description), raw)
	return err
}

// DeleteRubric 删除标准集（已实例化到任务里的条目不受影响，只断开来源）。
func (d *DB) DeleteRubric(id int64) error {
	_, err := d.Exec(`DELETE FROM score_rubrics WHERE id=$1`, id)
	return err
}

// TaskRubricIDs 取某个任务挂了哪些标准集。
func (d *DB) TaskRubricIDs(taskID int64) ([]int64, error) {
	rows, err := d.Query(`SELECT rubric_id FROM task_rubrics WHERE task_id=$1 ORDER BY rubric_id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// SetTaskRubrics 替换任务挂的标准集集合，并把它实例化进 score_items。
//
// 换标准时的取舍：
//   - 已复核(verified)的条目一律保留——那是人工确认过的历史，改标准不能抹账；
//   - 已声称(claimed)的保留，让人自己决定是否驳回；
//   - 纯 pending（谁都没动过）且来自已被移除的标准的条目，直接清掉，
//     否则换成新标准后旧条目会一直挂在"待复核"里干扰判断。
func (d *DB) SetTaskRubrics(taskID int64, rubricIDs []int64) (added, removed int, err error) {
	tx, err := d.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()

	// 记下旧的集合，用来判断哪些条目属于被移除的标准。
	oldIDs := map[int64]bool{}
	{
		rows, qerr := tx.Query(`SELECT rubric_id FROM task_rubrics WHERE task_id=$1`, taskID)
		if qerr != nil {
			return 0, 0, qerr
		}
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return 0, 0, err
			}
			oldIDs[id] = true
		}
		rows.Close()
	}

	if _, err = tx.Exec(`DELETE FROM task_rubrics WHERE task_id=$1`, taskID); err != nil {
		return 0, 0, err
	}

	// 清掉被移除标准留下的、没人动过的条目。
	for oldID := range oldIDs {
		keep := false
		for _, id := range rubricIDs {
			if id == oldID {
				keep = true
				break
			}
		}
		if keep {
			continue
		}
		res, derr := tx.Exec(`DELETE FROM score_items WHERE task_id=$1 AND rubric_id=$2 AND state='pending'`, taskID, oldID)
		if derr != nil {
			return 0, 0, derr
		}
		if n, _ := res.RowsAffected(); n > 0 {
			removed += int(n)
		}
	}

	for _, rid := range rubricIDs {
		var raw []byte
		var name string
		if err := tx.QueryRow(`SELECT items, name FROM score_rubrics WHERE id=$1`, rid).Scan(&raw, &name); err != nil {
			if err == sql.ErrNoRows {
				continue
			}
			return added, removed, err
		}
		if _, err := tx.Exec(`INSERT INTO task_rubrics (task_id, rubric_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, taskID, rid); err != nil {
			return added, removed, err
		}
		var items []ScoreItem
		if err := json.Unmarshal(raw, &items); err != nil {
			continue
		}
		for _, it := range items {
			it.TaskID = taskID
			it.Key = scopeKeyForRubric(it.Key, rid)
			res, ierr := tx.Exec(`INSERT INTO score_items
				(task_id, key, name, group_name, points, cap, requirement, target_hint, state, rubric_id)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'pending',$9)
				ON CONFLICT (task_id, key) DO NOTHING`,
				taskID, it.Key, it.Name, it.GroupName, it.Points, it.Cap, it.Requirement, it.TargetHint, rid)
			if ierr != nil {
				return added, removed, ierr
			}
			if n, _ := res.RowsAffected(); n > 0 {
				added++
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return added, removed, err
	}
	return added, removed, nil
}

// scopeKeyForRubric 给来自标准集的条目加来源前缀，避免两份标准里同名的 key 互相顶掉
// （例如省里和单位两份都有 web_admin）。人工导入的条目 key 不变。
func scopeKeyForRubric(key string, rubricID int64) string {
	return fmt.Sprintf("r%d_%s", rubricID, key)
}
