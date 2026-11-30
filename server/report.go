package server

// Human-grade .docx report: async pipeline (AI narrative + python-docx) layered
// on top of the existing Markdown quick-view. POST /generate kicks off generation,
// GET /status polls, GET /download serves the finished file. All per-task, in-memory.

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"antifox/db"
	"antifox/report"
)

type reportJob struct {
	Status    string    `json:"status"` // generating | done | failed
	Filename  string    `json:"filename,omitempty"`
	Error     string    `json:"error,omitempty"`
	StartedAt time.Time `json:"started_at"`
	path      string    // absolute path (not serialized)
}

// formatOrDocx 把空的 format 显示成 docx（日志用）：空值就是默认的 docx。
func formatOrDocx(format string) string {
	if format == "" {
		return "docx"
	}
	return format
}

// POST /api/report/generate?task=&company=&client=&title= — start async docx build.
func (s *Server) generateReport(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(taskRef(r))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format"))) // ""/docx | md
	snap := s.startReport(t, r.URL.Query(), format, "")
	writeJSON(w, 202, *snap)
}

// startReport 启动一次异步报告生成。人工点击与「任务终态自动出报告」共用这一条
// 路径，去重、日志、落库只有一个实现。source 仅用于日志区分来源（"" = 人工，
// "auto" = 引擎在 done/timeout 之后自动触发）。
func (s *Server) startReport(t *Task, q map[string][]string, format, source string) *reportJob {
	s.reportMu.Lock()
	if j := s.reportJobs[t.ID]; j != nil && j.Status == "generating" {
		snap := *j // copy under lock; the goroutine mutates *j concurrently
		s.reportMu.Unlock()
		return &snap
	}
	job := &reportJob{Status: "generating", StartedAt: time.Now()}
	s.reportJobs[t.ID] = job
	snap := *job
	s.reportMu.Unlock()

	in := s.buildReportInput(t, q)
	taskID := t.ID
	taskDesc := taskDescFor(t)
	startAt := job.StartedAt // goroutine 内只读快照，避免与锁外替换 job 竞争
	who := "人工"
	if source == "auto" {
		who = "自动"
	}
	log.Printf("[report] task %s 开始生成报告（format=%s，来源=%s）", t.ID, formatOrDocx(format), who)
	go func() {
		// A panic in the builder must not leave the job stuck in "generating" forever.
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("[report] task %s 报告生成异常: %v", taskID, rec)
				s.reportMu.Lock()
				job.Status = "failed"
				job.Error = fmt.Sprintf("报告生成异常：%v", rec)
				s.reportMu.Unlock()
			}
		}()
		var outPath string
		var err error
		if format == "md" || format == "markdown" {
			outPath, err = report.GenerateMarkdownFile(s.ctx, s.m.pg, in, filepath.Join(s.dataDir, "reports"), taskID)
		} else {
			outPath, err = report.GenerateDocx(s.ctx, s.m.pg, in, filepath.Join(s.dataDir, "reports"), taskID)
		}
		s.reportMu.Lock()
		if err != nil {
			job.Status = "failed"
			job.Error = err.Error()
			s.reportMu.Unlock()
			// 报告生成要跑 python-docx，实测一份 6 个漏洞的报告约 80 秒；之前这条路
			// 一行日志都没有，卡住时完全看不出是在跑还是死了。
			log.Printf("[report] task %s 报告生成失败（耗时 %s）: %v", taskID, time.Since(startAt).Round(time.Second), err)
			return
		}
		job.Status = "done"
		job.path = outPath
		job.Filename = filepath.Base(outPath)
		s.reportMu.Unlock()
		// persist to the reports list (report management page)
		var size int64
		if fi, e := os.Stat(outPath); e == nil {
			size = fi.Size()
		}
		log.Printf("[report] task %s 报告已生成: %s（%d 字节，耗时 %s）",
			taskID, filepath.Base(outPath), size, time.Since(startAt).Round(time.Second))
		tid, _ := strconv.ParseInt(taskID, 10, 64)
		_, _ = s.m.pg.AddReport(tid, taskDesc, filepath.Base(outPath), outPath, size, in.CompanyName)
	}()
	return &snap
}

// autoReportForTask 在任务进入终态（done/timeout）后自动出报告：演练现场没人会
// 记得点「生成报告」，而报告才是最终交付物。没有 finding 的任务不出（空报告只会
// 占地方），已有报告行或正在生成的直接跳过（不重复计费、不覆盖）。
func (s *Server) autoReportForTask(taskID string) {
	t := s.m.ResolveTask(taskID)
	if t == nil {
		log.Printf("[report] task %s 自动出报告跳过：任务已不在管理器里", taskID)
		return
	}
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil {
		return
	}
	if has, herr := s.m.pg.HasReportForTask(id); herr == nil && has {
		log.Printf("[report] task %s 自动出报告跳过：已有报告", taskID)
		return
	}
	if n, cerr := s.m.pg.CountFindingsForTask(id); cerr != nil || n == 0 {
		log.Printf("[report] task %s 自动出报告跳过：没有 finding（%v）", taskID, cerr)
		return
	}
	s.startReport(t, nil, "docx", "auto")
}

// GET /api/report/status?task= — poll async generation state.
func (s *Server) reportStatus(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(taskRef(r))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	s.reportMu.Lock()
	job := s.reportJobs[t.ID]
	if job == nil {
		s.reportMu.Unlock()
		writeJSON(w, 200, map[string]any{"status": "idle"})
		return
	}
	snap := *job // copy under lock; the goroutine may be mutating *job
	s.reportMu.Unlock()
	writeJSON(w, 200, snap)
}

// GET /api/report/download?task= — stream the finished .docx.
func (s *Server) downloadReport(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(taskRef(r))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	s.reportMu.Lock()
	job := s.reportJobs[t.ID]
	var status, path, filename string
	if job != nil {
		status, path, filename = job.Status, job.path, job.Filename
	}
	s.reportMu.Unlock()
	if job == nil || status != "done" || path == "" {
		writeErr(w, 404, "报告尚未生成")
		return
	}
	w.Header().Set("Content-Type", reportContentType(path))
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	http.ServeFile(w, r, path)
}

// reportContentType 按扩展名给出报告下载的 MIME（支持 .docx / .md / .zip[MD 交付包]）。
func reportContentType(path string) string {
	switch {
	case strings.HasSuffix(strings.ToLower(path), ".zip"):
		return "application/zip"
	case strings.HasSuffix(strings.ToLower(path), ".md"):
		return "text/markdown; charset=utf-8"
	default:
		return "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	}
}

// taskDescFor picks the label stored alongside a generated report. Tasks created
// without a description carry the placeholder "未命名任务", which tells a reader
// nothing — fall back to the task name, then to a short slice of the goal.
func taskDescFor(t *Task) string {
	if d := strings.TrimSpace(t.Description); d != "" && d != "未命名任务" {
		return d
	}
	if n := strings.TrimSpace(t.Name); n != "" {
		return n
	}
	g := strings.TrimSpace(t.Goal)
	if r := []rune(g); len(r) > 40 {
		g = string(r[:40]) + "…"
	}
	return g
}

// buildReportInput flattens the task's confirmed findings + global asset counts
// into the report input, with optional query overrides for the cover metadata.
func (s *Server) buildReportInput(t *Task, q map[string][]string) *report.GenInput {
	get := func(k string) string {
		if v := q[k]; len(v) > 0 {
			return strings.TrimSpace(v[0])
		}
		return ""
	}
	// Optional named template: preset cover/org metadata + default language.
	var tmpl *db.ReportTemplate
	if tid, _ := strconv.ParseInt(get("template_id"), 10, 64); tid > 0 {
		tmpl, _ = s.m.pg.GetReportTemplate(tid)
	}
	locale := get("locale") // "" | zh-CN | zh-TW | en-US
	if locale == "" && tmpl != nil {
		locale = tmpl.Locale
	}
	// Only reuse the persisted (Chinese) enrichment for zh-CN reports; for zh-TW/
	// en-US we regenerate per-finding so the whole report is in the target language.
	reuseEnrichment := locale == "" || strings.EqualFold(locale, "zh-CN")
	// Optional subset: ?finding_ids=12,15,18 selects specific findings (node IDs).
	idFilter := parseInt64Set(get("finding_ids"))

	nodes, _ := t.Store.ListByKind(db.KindFinding, 500)
	findings := make([]report.FindingInput, 0, len(nodes))
	for _, n := range nodes {
		if idFilter != nil && !idFilter[n.ID] {
			continue
		}
		var p struct {
			VulnClass string `json:"vulnclass"`
			Severity  string `json:"severity"`
			Summary   string `json:"summary"`
			Evidence  struct {
				PoC string `json:"poc"`
			} `json:"evidence"`
			Reproduction json.RawMessage `json:"reproduction"` // 就地记录的结构化复现过程(可空)
		}
		_ = json.Unmarshal(n.Payload, &p)
		fi := report.FindingInput{
			NodeID:    n.ID,
			VulnClass: p.VulnClass, Severity: p.Severity, Summary: p.Summary,
			PoC: p.Evidence.PoC, CreatedAt: n.CreatedAt,
			Reproduction: p.Reproduction, // authoritative test_process — rendered verbatim, AI skips rebuild
		}
		// Reuse persisted enrichment (from the findings page "AI 分析") so the report
		// is consistent with what the user reviewed and skips a redundant LLM call.
		if enr, _ := s.m.pg.GetFindingEnrichment(n.ID); enr != nil {
			if reuseEnrichment {
				fi.Enrichment = reportEnrichmentFromDB(enr)
			}
			if strings.TrimSpace(enr.Severity) != "" {
				fi.Severity = enr.Severity // honor human severity override (language-agnostic)
			}
		}
		// No persisted enrichment to reuse (fresh finding, or zh-TW/en-US
		// regeneration) → ground the on-the-fly narrative in the real work
		// transcript, same as the findings-page "AI 分析".
		if fi.Enrichment == nil {
			fi.Transcript = s.m.pg.FindingSourceTranscript(n.ID, 40000)
		}
		findings = append(findings, fi)
	}
	counts := map[string]int{}
	if a := s.m.Assets(); a != nil {
		if c, err := a.CountsByType(); err == nil {
			counts = c
		}
	}
	// 项目名(封面/标题)用【短任务名】，绝不用整段描述——否则用户把目标系统清单写进
	// 描述时会被灌进封面"项目名称"、撑爆封面(整段描述当标题会很乱)。完整描述另经 Scope 喂 AI。
	project := defaultStrSrv(t.Name, "渗透测试项目")
	if len([]rune(project)) > 40 { // 名称异常长(误填清单)→ 回退,别撑爆封面
		project = "渗透测试项目"
	}

	// Resolve org-level cover metadata. Precedence: explicit query param >
	// selected template > singleton report settings > built-in default.
	rs, _ := s.m.pg.GetReportSettings()
	var personnel []report.PersonInput
	companyName, companyEn, cvss, logoRel := "", "", "3.1", ""
	if rs != nil {
		_ = json.Unmarshal(rs.Personnel, &personnel)
		companyName, companyEn = rs.CompanyName, rs.CompanyNameEn
		cvss = defaultStrSrv(rs.CVSSVersion, "3.1")
		logoRel = rs.LogoPath
	}
	if tmpl != nil {
		if strings.TrimSpace(tmpl.CompanyName) != "" {
			companyName = tmpl.CompanyName
		}
		if strings.TrimSpace(tmpl.CompanyNameEn) != "" {
			companyEn = tmpl.CompanyNameEn
		}
		cvss = defaultStrSrv(tmpl.CVSSVersion, cvss)
		if strings.TrimSpace(tmpl.LogoPath) != "" {
			logoRel = tmpl.LogoPath
		}
		var tp []report.PersonInput
		if json.Unmarshal(tmpl.Personnel, &tp) == nil && len(tp) > 0 {
			personnel = tp
		}
	}
	logoPath := ""
	if strings.TrimSpace(logoRel) != "" {
		logoPath = filepath.Join(s.dataDir, logoRel) // stored relative → absolute for python
	}
	return &report.GenInput{
		CompanyName:   defaultStrSrv(get("company"), companyName),
		CompanyNameEn: companyEn,
		ClientName:    get("client"),
		ProjectName:   defaultStrSrv(get("project"), project),
		Scope:         strings.TrimSpace(t.Description), // 完整目标系统清单/范围→喂 AI 叙述,不上封面

		ReportTitle: get("title"), // empty → BuildDoc applies locale-aware "<project> <报告词>"
		Version:     defaultStrSrv(get("version"), "V1.0"),
		Locale:      defaultStrSrv(locale, "zh-CN"),
		CVSSVersion: cvss,
		LogoPath:    logoPath,
		Personnel:   personnel,
		Findings:    findings,
		AssetCounts: counts,
		SkillDir:    s.skillDir,
		DataDir:     s.dataDir,   // 用于客户报告脱敏内部 scratch 路径
		TaskID:      taskIDOf(t), // 报告里带上演练评分项的得分情况（没导入评分项时该节不出现）
	}
}

// taskIDOf 把任务的字符串 ID 转成 int64（报告查评分项用；转不动就返回 0＝不统计）。
func taskIDOf(t *Task) int64 {
	if t == nil {
		return 0
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return 0
	}
	return id
}

func defaultStrSrv(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return v
}

// parseInt64Set parses "12,15,18" into a set. Returns nil when empty so callers
// treat "no filter" as "all findings".
func parseInt64Set(csv string) map[int64]bool {
	csv = strings.TrimSpace(csv)
	if csv == "" {
		return nil
	}
	set := map[int64]bool{}
	for _, p := range strings.Split(csv, ",") {
		if id, err := strconv.ParseInt(strings.TrimSpace(p), 10, 64); err == nil {
			set[id] = true
		}
	}
	if len(set) == 0 {
		return nil
	}
	return set
}
