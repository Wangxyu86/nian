package db

import (
	"database/sql"
	"errors"
	"strings"
)

// normVulnClass 把漏洞分类归一化，用于判重：
//   - 去掉括号里的英文注释（如 "JWT弱密钥/令牌可伪造导致权限提升 (Broken Authentication)"）
//   - 合并空白、转小写
//
// 不同 worker 各自确认同一个洞时，vulnclass 往往一字不差，只是括号里的英文注记不同，
// 归一化后就能认出是同一个。
func normVulnClass(s string) string {
	if i := strings.IndexByte(s, '('); i > 0 {
		s = s[:i]
	}
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.Join(strings.Fields(s), " ")
}

// FindDuplicateFinding 找同一任务下已登记的「同一个漏洞」。
//
// 判重依据（任一条成立即视为重复）：
//  1. 归一化后的 vulnclass 完全相同；
//  2. 摘要前 24 个字符完全相同（摘要至少 24 字时才比，避免太短误判）。
//
// 背景：多个 worker 可能在不同意图里各自确认同一个洞（实测 lab2 的 JWT 弱密钥
// 被两个 worker 各报了一次），重复登记会让报告里出现两条同义条目、也会虚增
// "发现数"这个最容易被拿去当成绩的指标。
func (d *DB) FindDuplicateFinding(taskID int64, vulnclass, summary string) (int64, bool, error) {
	vc := normVulnClass(vulnclass)
	head := ""
	if rs := []rune(strings.TrimSpace(summary)); len(rs) >= 24 {
		head = string(rs[:24])
	}
	var id int64
	err := d.QueryRow(`
		SELECT id FROM findings
		WHERE task_id = $1
		  AND (
		    ($2 <> '' AND lower(btrim(regexp_replace(split_part(vulnclass, '(', 1), '\s+', ' ', 'g'))) = $2)
		    OR ($3 <> '' AND left(summary, 24) = $3)
		  )
		ORDER BY created_at DESC
		LIMIT 1`, taskID, vc, head).Scan(&id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, false, nil
		}
		return 0, false, err
	}
	return id, true, nil
}

// AppendFindingEvidence 把新证据追加到已有 finding：判重命中时不新建记录，
// 但证据不能丢 —— 两份证据都留着，人工复核时能看到不同 worker 各自拿到了什么。
func (d *DB) AppendFindingEvidence(id int64, extra string) error {
	extra = strings.TrimSpace(extra)
	if extra == "" {
		return nil
	}
	_, err := d.Exec(`
		UPDATE findings
		SET evidence = CASE WHEN evidence = '' THEN $2
		                    ELSE evidence || E'\n\n---\n\n' || $2 END
		WHERE id = $1`, id, extra)
	return err
}
