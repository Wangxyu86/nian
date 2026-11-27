package db

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// ScoreItem 是评分标准里的一条可判定项：把「演练评分表」从一段自然语言变成
// 机器能算的东西。每条对应一个得分点（例如"一般 Web 系统管理员权限 100 分"）。
//
// 关键约束：agent 只能把它推到 claimed（声称取得），必须经复核才能到 verified
// 并计分。这样"拿到了什么"不再由 planner 自己盖章。
type ScoreItem struct {
	ID          int64  `json:"id"`
	TaskID      int64  `json:"task_id"`
	Key         string `json:"key"`
	Name        string `json:"name"`
	GroupName   string `json:"group_name,omitempty"`
	Points      int    `json:"points"`
	Cap         int    `json:"cap,omitempty"`
	Requirement string `json:"requirement,omitempty"`
	// TargetHint 限定这条得分点必须由哪个目标取得（主机/IP/域名片段，可留空）。
	// 不填就只看证据本身；填了就在声称时校验证据来自哪个资产——否则模型很容易
	// 拿 A 系统的后台截图去声称 B 系统的管理员权限（实测出现过）。
	TargetHint string `json:"target_hint,omitempty"`
	State      string `json:"state"`
	FindingID  *int64 `json:"finding_id,omitempty"`
	Evidence   string `json:"evidence,omitempty"`
	Note       string `json:"note,omitempty"`
	CreatedAt  string `json:"created_at,omitempty"`
	UpdatedAt  string `json:"updated_at,omitempty"`
}

// 评分项状态。
const (
	ScorePending  = "pending"  // 尚未取得
	ScoreClaimed  = "claimed"  // agent 声称取得，等待复核
	ScoreVerified = "verified" // 复核通过，计入得分
	ScoreRejected = "rejected" // 证据不足，不计分
)

// ScoreGroup 是汇总后的一个分组（例如"服务器主机"）。
type ScoreGroup struct {
	Group     string `json:"group"`
	Points    int    `json:"points"`     // 该组已核实得分
	Cap       int    `json:"cap"`        // 该组上限（0=不限）
	CapPoints int    `json:"cap_points"` // 该组理论满分（=min(条目分值之和, cap)，cap=0 时取条目之和）
	Items     int    `json:"items"`
	Verified  int    `json:"verified"`
	Claimed   int    `json:"claimed"`
}

// ScoreSummary 是一次评分汇总。
type ScoreSummary struct {
	TaskID    int64        `json:"task_id"`
	Total     int          `json:"total"`      // 已核实总分
	Pending   int          `json:"pending"`    // 待复核的声称得分（值，不是条数）
	MaxPoints int          `json:"max_points"` // 理论满分
	Items     int          `json:"items"`
	Verified  int          `json:"verified"`
	Claimed   int          `json:"claimed"`
	Rejected  int          `json:"rejected"`
	Groups    []ScoreGroup `json:"groups"`
}

// CreateScoreItems 批量写入评分项。幂等：同 (task_id,key) 已存在则跳过，
// 返回真正新增的条数。用于把评分标准导入任务。
func (d *DB) CreateScoreItems(taskID int64, items []ScoreItem) (int, error) {
	if taskID <= 0 {
		return 0, fmt.Errorf("taskID 无效")
	}
	if len(items) == 0 {
		return 0, nil
	}
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	added := 0
	for _, it := range items {
		key := strings.TrimSpace(it.Key)
		name := strings.TrimSpace(it.Name)
		if key == "" || name == "" {
			continue
		}
		state := strings.TrimSpace(it.State)
		switch state {
		case ScoreClaimed, ScoreVerified, ScoreRejected:
		default:
			state = ScorePending
		}
		res, err := tx.Exec(`
INSERT INTO score_items (task_id, key, name, group_name, points, cap, requirement, target_hint, state, evidence, note)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
ON CONFLICT (task_id, key) DO NOTHING`,
			taskID, key, name, it.GroupName, it.Points, it.Cap, it.Requirement,
			strings.TrimSpace(it.TargetHint), state, it.Evidence, it.Note)
		if err != nil {
			return added, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			added++
		}
	}
	return added, tx.Commit()
}

const scoreItemCols = `id, task_id, key, name, group_name, points, cap, requirement, target_hint,
	state, finding_id, evidence, note, created_at, updated_at`

func scanScoreItem(sc interface{ Scan(...any) error }) (ScoreItem, error) {
	var it ScoreItem
	var fid sql.NullInt64
	var created, updated time.Time
	err := sc.Scan(&it.ID, &it.TaskID, &it.Key, &it.Name, &it.GroupName, &it.Points, &it.Cap,
		&it.Requirement, &it.TargetHint, &it.State, &fid, &it.Evidence, &it.Note, &created, &updated)
	if err != nil {
		return it, err
	}
	if fid.Valid {
		v := fid.Int64
		it.FindingID = &v
	}
	it.CreatedAt = created.UTC().Format(time.RFC3339)
	it.UpdatedAt = updated.UTC().Format(time.RFC3339)
	return it, nil
}

// ListScoreItems 返回某任务的评分项。
func (d *DB) ListScoreItems(taskID int64) ([]ScoreItem, error) {
	rows, err := d.Query(`SELECT `+scoreItemCols+` FROM score_items WHERE task_id = $1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScoreItem{}
	for rows.Next() {
		it, err := scanScoreItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// DescribeAssets 把一组资产 id 描述成"主机清单"文本，用于校验评分项的
// target_hint：证据到底来自哪台机器。查不到就返回空串（不阻断，只提示）。
func (d *DB) DescribeAssets(ids []int64) string {
	if len(ids) == 0 {
		return ""
	}
	rows, err := d.Query(`SELECT coalesce(url,'') || ' ' || coalesce(domain,'') || ' ' ||
		coalesce(ip,'') || ' ' || coalesce(page_title,'')
		FROM assets WHERE id = ANY($1)`, ids)
	if err != nil {
		return ""
	}
	defer rows.Close()
	var parts []string
	for rows.Next() {
		var s string
		if rows.Scan(&s) == nil && strings.TrimSpace(s) != "" {
			parts = append(parts, strings.TrimSpace(s))
		}
	}
	return strings.Join(parts, " | ")
}

// ClaimScoreItem 由 agent 声称「取得了某个得分点」：pending/rejected → claimed。
// 已经 claimed/verified 的不重复覆盖（幂等，避免反复调用把复核结论冲掉）。
//
// targetDesc 是这条证据关联的资产描述（来自 assets）。若评分项配了 target_hint，
// 就要求证据来自该目标 —— 防止"拿 A 系统的后台去声称 B 系统的管理员权限"。
func (d *DB) ClaimScoreItem(taskID int64, key string, findingID int64, evidence, targetDesc string) (bool, error) {
	key = strings.TrimSpace(key)
	if taskID <= 0 || key == "" {
		return false, fmt.Errorf("taskID/key 无效")
	}
	var hint string
	var state string
	if err := d.QueryRow(`SELECT coalesce(target_hint,''), state FROM score_items
		WHERE task_id = $1 AND key = $2`, taskID, key).Scan(&hint, &state); err != nil {
		if err == sql.ErrNoRows {
			return false, fmt.Errorf("评分项 %s 不存在", key)
		}
		return false, err
	}
	if hint = strings.TrimSpace(hint); hint != "" {
		if strings.TrimSpace(targetDesc) == "" {
			return false, fmt.Errorf(
				"评分项 %s 要求在 %s 上取证，但这发现没有关联任何资产；请用 asset_ids 指明证据来自哪台机器",
				key, hint)
		}
		if !strings.Contains(strings.ToLower(targetDesc), strings.ToLower(hint)) {
			return false, fmt.Errorf(
				"评分项 %s 要求在 %s 上取证，但这次的证据来自 %s —— 别拿别处的证据顶替（必要时为该目标单独建一条评分项）",
				key, hint, clipText(targetDesc, 120))
		}
	}
	var fid any
	if findingID > 0 {
		fid = findingID
	}
	res, err := d.Exec(`
UPDATE score_items SET
    state = 'claimed',
    finding_id = COALESCE($3, finding_id),
    evidence = CASE WHEN $4 = '' THEN evidence ELSE $4 END,
    updated_at = now()
WHERE task_id = $1 AND key = $2 AND state IN ('pending','rejected')`,
		taskID, key, fid, strings.TrimSpace(evidence))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func clipText(s string, max int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= max {
		return string(r)
	}
	return string(r[:max]) + "…"
}

// ReviewScoreItem 是人工/复核器对一条声称的裁定：approve → verified 计分，
// 否则 → rejected 不计分。
func (d *DB) ReviewScoreItem(taskID int64, key string, approve bool, note, reviewer string) (bool, error) {
	state := ScoreRejected
	if approve {
		state = ScoreVerified
	}
	noteText := strings.TrimSpace(note)
	if reviewer != "" {
		noteText = strings.TrimSpace(noteText + " [" + reviewer + "]")
	}
	res, err := d.Exec(`
UPDATE score_items SET state = $3, note = $4, updated_at = now()
WHERE task_id = $1 AND key = $2 AND state = 'claimed'`,
		taskID, key, state, noteText)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// TaskScoreTotals 是任务列表用的轻量汇总：一眼看出"这个任务现在值多少分"。
// 与 ScoreSummaryFor 的口径一致（组内按 cap 截断），只是批量取，避免 N+1。
// 口径：agent 声称即计入参考分（用户要求评分只作参考、不需要人工复核），
// 所以 Points 含 claimed + verified 两部分。
type TaskScoreTotals struct {
	Points  int // 参考得分
	Claimed int // 其中由 agent 声称的条数
	Items   int // 已声称 + 已核实的条目数
	Rubrics int // 挂了几份评分标准
}

// ScoreTotalsFor 批量取多个任务的得分汇总（任务列表专用）。
func (d *DB) ScoreTotalsFor(taskIDs []int64) (map[int64]TaskScoreTotals, error) {
	out := map[int64]TaskScoreTotals{}
	if len(taskIDs) == 0 {
		return out, nil
	}
	// 先按 (task, group) 聚合，再按组取上限 —— cap 是按组生效的，不能直接 sum(points)。
	rows, err := d.Query(`
WITH g AS (
  SELECT task_id,
         COALESCE(NULLIF(group_name,''),'未分类') AS g,
         SUM(CASE WHEN state='verified' THEN points ELSE 0 END) AS gp,
         SUM(CASE WHEN state='claimed'  THEN points ELSE 0 END) AS cp,
         MAX(cap) AS cap,
         COUNT(*) FILTER (WHERE state IN ('claimed','verified')) AS n
  FROM score_items WHERE task_id = ANY($1) GROUP BY task_id, 2
)
SELECT task_id,
       SUM(CASE WHEN cap > 0 THEN LEAST(gp + cp, cap) ELSE gp + cp END)::int,
       SUM(cp)::int,
       SUM(n)::int
FROM g GROUP BY task_id`, taskIDs)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var v TaskScoreTotals
		if err := rows.Scan(&id, &v.Points, &v.Claimed, &v.Items); err != nil {
			return out, err
		}
		out[id] = v
	}
	if err := rows.Err(); err != nil {
		return out, err
	}

	// 挂了几份标准（没挂=普通任务，前端据此决定要不要显示得分列）。
	rrows, err := d.Query(`SELECT task_id, COUNT(*)::int FROM task_rubrics
WHERE task_id = ANY($1) GROUP BY task_id`, taskIDs)
	if err != nil {
		return out, nil // 标准的表不存在也不该让列表挂掉
	}
	defer rrows.Close()
	for rrows.Next() {
		var id int64
		var n int
		if err := rrows.Scan(&id, &n); err != nil {
			return out, nil
		}
		v := out[id]
		v.Rubrics = n
		out[id] = v
	}
	return out, nil
}

// ScoreSummaryFor 汇总某任务的得分。分组上限按 cap 截断：同组已核实得分超过
// 上限时只按上限计（对应评分表里"上限 1000 分"的规则）。
func (d *DB) ScoreSummaryFor(taskID int64) (ScoreSummary, error) {
	items, err := d.ListScoreItems(taskID)
	if err != nil {
		return ScoreSummary{}, err
	}
	sum := ScoreSummary{TaskID: taskID, Items: len(items)}
	type acc struct {
		verifiedPoints, claimedPoints, sumPoints, capPoints, items, verifiedN, claimedN int
		cap                                                                             int
	}
	groups := map[string]*acc{}
	var order []string

	for _, it := range items {
		g := it.GroupName
		if g == "" {
			g = "未分类"
		}
		a, ok := groups[g]
		if !ok {
			a = &acc{}
			groups[g] = a
			order = append(order, g)
		}
		a.items++
		a.sumPoints += it.Points
		if it.Cap > a.cap {
			a.cap = it.Cap
		}
		switch it.State {
		case ScoreVerified:
			// verifiedPoints 是"已核实条目贡献的分值"，不是条数——条数是 verifiedN。
			a.verifiedPoints += it.Points
			a.verifiedN++
			sum.Verified++
		case ScoreClaimed:
			// agent 声称即计入参考分：用户明确要求评分板块只作参考、不需要人工复核。
			// 证据仍然是要过的（ClaimScoreItem 里的 target_hint 与 finding 校验），
			// 只是"这条算不算分"不再由人点头决定。
			a.claimedPoints += it.Points
			a.claimedN++
			sum.Claimed++
			sum.Pending += it.Points
		case ScoreRejected:
			sum.Rejected++
		}
	}

	for _, g := range order {
		a := groups[g]
		theoretical := a.sumPoints
		if a.cap > 0 && theoretical > a.cap {
			theoretical = a.cap
		}
		got := a.verifiedPoints + a.claimedPoints
		if a.cap > 0 && got > a.cap {
			got = a.cap
		}
		sum.Groups = append(sum.Groups, ScoreGroup{
			Group:     g,
			Points:    got,
			Cap:       a.cap,
			CapPoints: theoretical,
			Items:     a.items,
			Verified:  a.verifiedN,
			Claimed:   a.claimedN,
		})
		sum.Total += got
		sum.MaxPoints += theoretical
	}
	return sum, nil
}
