// side_questions.go：旁路提问（/btw）的生命周期与 HTTP 接口。
//
// 它解决的是一个具体的现场问题：任务正在跑，指挥员走过来问「现在打到哪了」。
// 没有这个能力，你只能等任务结束看报告，或者把它暂停下来问 —— 后者会让一个
// 正在收敛的任务白烧几百万 token 重来。
//
// 设计上刻意做窄：
//   - 它不创建 agent session、不接工具执行器，所以它不是「另一个 agent」；
//   - 它不写主 transcript、不写活动流、不写任务图，所以问几次都不会污染任务本身；
//   - 回答基于「提交那一刻的请求快照」，而不是重新读一遍库 —— 快照里就是那个 agent
//     当时真正看到的 system + 全部消息，问出来的东西才和它的实际认知一致；
//   - 没有快照就明确拒绝（409），不拿任务描述之类的东西凑一个听起来合理的答案。
//
// 主要函数：
//   - initSideQuestions / flushSideSnapshots：订阅快照并异步落库。
//   - sideSnapshot：按父会话键取最新快照（内存优先，回落到库）。
//   - sideParent / registerSideRoutes：解析 URL 里的父级、注册路由。
//   - handleSideQuestions：列表 / 提问 / 清空（GET / POST / DELETE）。
//   - runSide：跑一轮旁路回答并持续落盘进度。
//   - sideEvents / cancelSideRequest：SSE 事件流与停止。
package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"antifox/agent"
	pgdb "antifox/db"
	"antifox/engine/llm"
	"antifox/engine/transcript"
	"antifox/sidequestion"
)

type sideRun struct {
	key    string
	parent sidequestion.Parent
	cancel context.CancelFunc
	done   chan struct{}
}

type sideQuestionState struct {
	mu sync.Mutex
	// commands 保护「准入 / 清空」这类短操作，绝不保护推理本身 ——
	// 否则一次慢回答会把整个旁路通道堵住。
	commands     sync.Mutex
	pending      map[string]sidequestion.Snapshot
	latest       map[string]sidequestion.Snapshot
	seen         map[string][2]int64
	runs         map[string]sideRun
	done         chan struct{}
	outputTokens int
}

// sideModel 把一份 LLM 配置压成旁路提问用的模型身份。
//
// Identity 是配置内容的哈希，不是配置本身 —— 它用来判「这份快照还能不能用」：
// 如果操作员之后改了 base_url 或换了模型，旧快照里那套 system 提示词就是针对另一个
// 模型写的，此时继续拿它回答会得到似是而非的东西，宁可让他重跑一次任务。
//
// 二开的 agent.Config 没有 Thinking/Stream 这类字段（思考模式由 ReasoningEffort
// 推导），所以这里只哈希实际影响输出的那几项。
func sideModel(cfg agent.Config, id int64, name string) sidequestion.Model {
	b, _ := json.Marshal([]any{
		cfg.Format, cfg.BaseURL, cfg.Model, cfg.ReasoningEffort,
		cfg.ContextWindowK, cfg.SessionHeaderKey,
	})
	h := sha256.Sum256(b)
	return sidequestion.Model{
		ProfileID:    id,
		Name:         name,
		Format:       string(cfg.Format),
		Model:        cfg.Model,
		Identity:     hex.EncodeToString(h[:]),
		Streaming:    true,
		WindowTokens: cfg.CompactionWindow(),
	}
}

func (s *Server) initSideQuestions() {
	s.side = &sideQuestionState{
		pending: map[string]sidequestion.Snapshot{},
		latest:  map[string]sidequestion.Snapshot{},
		seen:    map[string][2]int64{},
		runs:    map[string]sideRun{},
		done:    make(chan struct{}),
	}
	if n, err := strconv.Atoi(os.Getenv("ANTIFOX_BTW_MAX_OUTPUT_TOKENS")); err == nil && n >= 256 && n <= 32768 {
		s.side.outputTokens = n
	}
	if s.m.pg == nil {
		log.Printf("[btw] 未启用：manager 没有 PG 连接，旁路提问的快照无处落库")
		close(s.side.done)
		return
	}
	// 上次进程退出时还挂着的提问，状态会永远停在 running，界面上是一个转不完的圈。
	if err := s.m.pg.InterruptSideRequests(s.ctx); err != nil {
		log.Printf("[btw] recover: %v", err)
	}
	s.ctx = sidequestion.WithPublisher(s.ctx, publishSideSnapshot(s))
	agent.SetSidePublisher(publishSideSnapshot(s), s.sideModelFor)
	log.Printf("[btw] 已启用：快照订阅已挂到 agent 侧（worker/planner 的模型调用会被记录）")
	go func() {
		defer close(s.side.done)
		tick := time.NewTicker(250 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-tick.C:
				s.flushSideSnapshots()
			case <-s.ctx.Done():
				s.flushSideSnapshots()
				return
			}
		}
	}()
}

// publishSideSnapshot 是 agent 侧发来的快照进入服务端的唯一入口。
//
// 两级去重：RunID 更大即更新；RunID 相同则比 Version。去掉这一层，worker 每轮
// 工具循环都会发一次快照，落库会被自己的高频写入打爆。
//
// RunID=0 保留给「任务上下文兜底」用 —— 那种快照是每次请求现拼的，让它进缓存
// 就会盖掉真正的 agent 快照。
func publishSideSnapshot(s *Server) sidequestion.Publisher {
	return func(snap sidequestion.Snapshot) {
		if snap.RunID == 0 || s.side == nil {
			return
		}
		s.side.mu.Lock()
		defer s.side.mu.Unlock()
		key := snap.Parent.Key()
		if old, ok := s.side.seen[key]; ok && (old[0] > snap.RunID || old[0] == snap.RunID && old[1] >= snap.Version) {
			return
		}
		s.side.latest[key] = snap
		s.side.seen[key] = [2]int64{snap.RunID, snap.Version}
		s.side.pending[key] = snap
	}
}

func (s *Server) flushSideSnapshots() {
	if s.side == nil || s.m.pg == nil {
		return
	}
	s.side.commands.Lock()
	defer s.side.commands.Unlock()
	s.side.mu.Lock()
	pending := s.side.pending
	s.side.pending = map[string]sidequestion.Snapshot{}
	s.side.mu.Unlock()
	for key, snap := range pending {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err := s.m.pg.SaveSideSnapshot(ctx, snap)
		cancel()
		s.side.mu.Lock()
		if err == nil || errors.Is(err, pgdb.ErrSideParentGone) {
			if cur, ok := s.side.latest[key]; ok && cur.RunID == snap.RunID && cur.Version == snap.Version {
				delete(s.side.latest, key)
			}
		} else if newer, ok := s.side.pending[key]; !ok || newer.RunID < snap.RunID || newer.RunID == snap.RunID && newer.Version < snap.Version {
			// 写失败就放回队列（但只放更新的一份），下一轮再试 —— 丢一份检查点
			// 意味着操作员之后问到的是过期上下文。
			s.side.pending[key] = snap
		}
		s.side.mu.Unlock()
		if err != nil && !errors.Is(err, pgdb.ErrSideParentGone) {
			log.Printf("[btw] checkpoint persistence: %v", err)
		}
	}
}

// sideSnapshot 取某个父会话的最新快照：内存（还没落盘的）优先，其次库。
func (s *Server) sideSnapshot(ctx context.Context, p sidequestion.Parent) (*sidequestion.Snapshot, error) {
	s.side.mu.Lock()
	snap, ok := s.side.latest[p.Key()]
	s.side.mu.Unlock()
	if ok && snap.RunID > 0 {
		return &snap, nil
	}
	stored, err := s.m.pg.SideSnapshot(ctx, p.Key())
	if err != nil || stored != nil {
		return stored, err
	}
	return nil, nil
}

func (s *Server) cancelSideWhere(match func(sidequestion.Parent) bool) []<-chan struct{} {
	if s.side == nil {
		return nil
	}
	s.side.mu.Lock()
	defer s.side.mu.Unlock()
	var done []<-chan struct{}
	for _, run := range s.side.runs {
		if match(run.parent) {
			run.cancel()
			done = append(done, run.done)
		}
	}
	return done
}

// cancelWorkerSide 在某个意图的 worker 结束时收掉挂在它上面的提问 ——
// 那个 worker 已经不在了，它的快照也不再被更新，继续答下去只会答到旧状态。
func (s *Server) cancelWorkerSide(taskID string, expID, iid int64) {
	if s.side == nil {
		return
	}
	id, _ := strconv.ParseInt(taskID, 10, 64)
	p := sidequestion.Parent{TaskID: id, ExplorationID: expID, IntentID: iid}
	s.side.commands.Lock()
	defer s.side.commands.Unlock()
	s.cancelSideWhere(func(parent sidequestion.Parent) bool { return parent == p })
}

// sideProvider 按快照里记的模型身份重建 provider，并校验它没被改过。
// sideModelFor 给 agent 侧算「这个任务这次跑的是哪份模型配置」。
//
// 为什么要绕这一道：快照必须带上与 sideProvider 校验时完全相同的 Identity，
// 否则旁路提问每次都会判成「模型配置已变化」而拒答。任务绑了 profile 就用那份，
// 没绑就用当前全局配置 —— 与 sideProvider 的两条分支一一对应。
func (s *Server) sideModelFor(taskID int64) sidequestion.Model {
	if s.m != nil {
		if t, ok := s.m.Task(strconv.FormatInt(taskID, 10)); ok && t != nil && t.LLMProfileID != nil {
			if cfg, found := s.loadProfileConfig(*t.LLMProfileID); found {
				return sideModel(cfg, *t.LLMProfileID, "")
			}
		}
	}
	s.cfgMu.Lock()
	cur := s.llmCfg
	s.cfgMu.Unlock()
	return sideModel(cur, 0, "")
}

// sideProvider 按快照里的模型身份重建一个 provider，供旁路提问使用。
func (s *Server) sideProvider(model sidequestion.Model) (llm.Provider, error) {
	var (
		p   llm.Provider
		cfg agent.Config
		ok  bool
	)
	if model.ProfileID > 0 {
		current, exists := s.loadProfileConfig(model.ProfileID)
		if !exists || sideModel(current, model.ProfileID, model.Name).Identity != model.Identity {
			return nil, errors.New("模型配置已删除或变化，请先运行主 Agent 更新上下文")
		}
		p, cfg, ok = s.providerForProfile(model.ProfileID)
	} else {
		// 没绑 profile 的快照：按当前全局配置现场建一个 provider。
		// 不能缓存 —— 全局配置随时可能在设置页改掉，缓存会让「配置已变化」的
		// 判断失效（Identity 比较就会永远相等）。
		s.cfgMu.Lock()
		cur, on := s.llmCfg, s.llmOn
		s.cfgMu.Unlock()
		if !on {
			return nil, errors.New("模型配置已删除或变化，请先运行主 Agent 更新上下文")
		}
		built, err := cur.NewProvider()
		if err != nil {
			return nil, errors.New("模型配置已删除或变化，请先运行主 Agent 更新上下文")
		}
		cfg, p, ok = cur, built, true
	}
	if !ok || p == nil || sideModel(cfg, model.ProfileID, model.Name).Identity != model.Identity {
		return nil, errors.New("模型配置已删除或变化，请先运行主 Agent 更新上下文")
	}
	return p, nil
}

// sideParent 解析 URL 里的父级。二开只有任务这一种父级：
//   - /api/tasks/{id}/chat/side-questions      → 任务主会话
//   - /api/tasks/{id}/intents/{iid}/side-questions → 某个意图的 worker
func (s *Server) sideParent(w http.ResponseWriter, r *http.Request, kind string) (sidequestion.Parent, bool) {
	p := sidequestion.Parent{}
	if s.side == nil || s.m.pg == nil {
		writeErr(w, 503, "旁路服务不可用")
		return p, false
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "id 无效")
		return p, false
	}
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "任务不存在")
		return p, false
	}
	p.TaskID, p.ExplorationID = id, t.ExpID
	if kind == "worker" {
		iid, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
		if err != nil || iid <= 0 {
			writeErr(w, 400, "意图 id 无效")
			return p, false
		}
		n, err := t.Store.GetNode(iid)
		if err != nil {
			writeErr(w, 500, err.Error())
			return p, false
		}
		if n == nil || n.Kind != pgdb.KindIntent {
			writeErr(w, 404, "意图不存在")
			return p, false
		}
		p.IntentID = iid
	}
	return p, true
}

func (s *Server) registerSideRoutes(mux *http.ServeMux) {
	for _, route := range []struct{ path, kind string }{
		{"/api/tasks/{id}/chat", "main"},
		{"/api/tasks/{id}/intents/{iid}", "worker"},
	} {
		for _, method := range []string{"GET", "POST", "DELETE"} {
			mux.HandleFunc(method+" "+route.path+"/side-questions", func(w http.ResponseWriter, r *http.Request) {
				if p, ok := s.sideParent(w, r, route.kind); ok {
					s.handleSideQuestions(w, r, p)
				}
			})
		}
	}
	mux.HandleFunc("GET /api/side-questions/{requestID}/events", s.sideEvents)
	mux.HandleFunc("POST /api/side-questions/{requestID}/cancel", s.cancelSideRequest)
}

func (s *Server) handleSideQuestions(w http.ResponseWriter, r *http.Request, p sidequestion.Parent) {
	key := p.Key()
	if r.Method == "DELETE" {
		s.side.commands.Lock()
		defer s.side.commands.Unlock()
		s.side.mu.Lock()
		for _, run := range s.side.runs {
			if run.key == key {
				run.cancel()
			}
		}
		s.side.mu.Unlock()
		if err := s.m.pg.ClearSideHistory(r.Context(), key); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]bool{"cleared": true})
		return
	}

	snap, err := s.sideSnapshot(r.Context(), p)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	if r.Method == "GET" {
		before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
		items, err := s.m.pg.SideHistory(r.Context(), key, before, 21)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		var next int64
		if len(items) > 20 {
			items = items[:20]
			next = items[len(items)-1].Ordinal
		}
		current, err := s.m.pg.CurrentSideRequest(r.Context(), key)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		var meta any
		if snap != nil {
			_, modelErr := s.sideProvider(snap.Model)
			reason := ""
			if modelErr != nil {
				reason = modelErr.Error()
			}
			meta = map[string]any{
				"captured_at": snap.CapturedAt,
				"model":       snap.Model,
				"available":   modelErr == nil,
				"reason":      reason,
			}
		}
		writeJSON(w, 200, map[string]any{
			"items":       items,
			"current":     current,
			"next_cursor": next,
			"snapshot":    meta,
		})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	var in struct {
		Question string `json:"question"`
		ClientID string `json:"client_request_id"`
	}
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		writeErr(w, 400, "请求体不是合法的 JSON")
		return
	}
	in.Question = strings.TrimSpace(in.Question)
	if in.Question == "" || len([]rune(in.Question)) > 4000 || !validSideClientID(in.ClientID) {
		writeErr(w, 400, "问题须为 1–4000 字符，并提供有效请求 ID")
		return
	}

	s.side.commands.Lock()
	defer s.side.commands.Unlock()

	// 幂等：同一个 client_request_id 重发同一问题，返回原来那条，不新起一轮。
	if existing, err := s.m.pg.ExistingSideRequest(r.Context(), key, in.ClientID); err != nil {
		writeErr(w, 500, err.Error())
		return
	} else if existing != nil {
		if existing.Question != in.Question {
			writeErr(w, 409, "同一请求 ID 不能用于不同问题")
			return
		}
		writeJSON(w, 200, existing)
		return
	}
	if snap == nil {
		writeErr(w, 409, sideMissingSnapshotMessage(p))
		return
	}
	provider, err := s.sideProvider(snap.Model)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	s.side.mu.Lock()
	full := len(s.side.runs) >= 4
	busy := false
	for _, run := range s.side.runs {
		if run.key == key {
			busy = true
		}
	}
	s.side.mu.Unlock()
	if busy {
		writeErr(w, 409, pgdb.ErrSideBusy.Error())
		return
	}
	if full {
		writeErr(w, 429, "旁路提问已达并发上限（4 个），请稍后重试")
		return
	}
	if err = s.m.pg.SaveSideSnapshot(r.Context(), *snap); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	e, created, err := s.m.pg.StartSideRequest(r.Context(), *snap, in.ClientID, in.Question)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	if created {
		ctx, cancel := context.WithTimeout(s.ctx, 120*time.Second)
		s.side.mu.Lock()
		s.side.runs[e.ID] = sideRun{key: key, parent: p, cancel: cancel, done: make(chan struct{})}
		s.side.mu.Unlock()
		go s.runSide(ctx, cancel, *e, p, provider, *snap)
	}
	writeJSON(w, 202, e)
}

// validSideClientID 校验幂等键。它只用来去重，不参与任何路径或 SQL 拼接，
// 所以只要求「非空、不超长、无控制字符」—— 前端用 crypto.randomUUID() 生成。
func validSideClientID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == ' ' {
			return false
		}
	}
	return true
}

func sideMissingSnapshotMessage(p sidequestion.Parent) string {
	if p.IntentID > 0 {
		return "这个意图的 worker 还没有可用的上下文快照：它可能还没开始跑，或者刚启动还没发起第一次模型调用。等它跑起来再问。"
	}
	return "这个任务还没有可用的上下文快照：先让它跑起来（规划者至少完成一次模型调用），之后才能问它当前的情况。"
}

func (s *Server) runSide(ctx context.Context, cancel context.CancelFunc, e sidequestion.Exchange, parent sidequestion.Parent, provider llm.Provider, snapshot sidequestion.Snapshot) {
	defer cancel()
	defer func() {
		s.side.mu.Lock()
		if run, ok := s.side.runs[e.ID]; ok {
			close(run.done)
		}
		delete(s.side.runs, e.ID)
		s.side.mu.Unlock()
	}()
	ctx = transcript.WithSessionID(ctx, fmt.Sprintf("exp%d-btw-%s", parent.ExplorationID, e.ID))
	// 与主链共享一把「回答已落地」的观察：操作员在面板上点了停止 / 清空，
	// 或者任务被删掉，这边的推理都要跟着断，而不是把算力烧在一个没人要的答案上。
	go func() {
		tick := time.NewTicker(500 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				row, err := s.m.pg.SideRequest(ctx, e.ID)
				if err == nil && (row == nil || !row.Running()) {
					cancel()
					return
				}
			}
		}
	}()
	lastSave := time.Now()
	persist := func() (bool, error) {
		e.Sequence++
		writeCtx, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		ok, err := s.m.pg.UpdateSideRequest(writeCtx, e)
		if err != nil {
			log.Printf("[btw] answer persistence: %v", err)
			return true, err
		}
		return ok, nil
	}
	memory, runErr := s.m.pg.SideMemory(ctx, e)
	var answer sidequestion.Answer
	if runErr == nil {
		answer, e.Context, runErr = (sidequestion.SideQuestionService{Provider: provider}).Respond(
			ctx, snapshot, e.Question,
			sidequestion.Replay{
				Memory: memory,
				Load: func(ctx context.Context, after int64) ([]sidequestion.Exchange, error) {
					return s.m.pg.SideReplayPage(ctx, e, after)
				},
				Save: func(ctx context.Context, memory sidequestion.Memory) error {
					return s.m.pg.SaveSideMemory(ctx, e, memory)
				},
			},
			sidequestion.ContextOptions{OutputTokens: s.side.outputTokens},
			func(a sidequestion.Answer, info sidequestion.ContextInfo) {
				phaseChanged := e.Context.Phase != info.Phase
				e.Answer, e.Usage, e.Context = a.Text, a.Usage, info
				if phaseChanged || time.Since(lastSave) >= 250*time.Millisecond {
					lastSave = time.Now()
					if ok, _ := persist(); !ok {
						cancel()
					}
				}
			},
		)
	}
	e.Answer, e.Usage = answer.Text, answer.Usage
	e.Status = "completed"
	if ctx.Err() != nil {
		e.Status, e.Error = "cancelled", "回答已停止"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			e.Status, e.Error = "failed", "旁路回答超过 120 秒，已停止"
		}
	} else if runErr != nil {
		e.Status, e.Error = "failed", runErr.Error()
	}
	for attempt := 0; attempt < 3; attempt++ {
		if _, err := persist(); err == nil {
			break
		}
		if attempt < 2 {
			time.Sleep(100 * time.Millisecond)
		}
	}
}

func (s *Server) cancelSideRequest(w http.ResponseWriter, r *http.Request) {
	e, err := s.m.pg.SideRequest(r.Context(), r.PathValue("requestID"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if e == nil {
		writeErr(w, 404, "旁路问答不存在")
		return
	}
	s.side.mu.Lock()
	if run, ok := s.side.runs[e.ID]; ok {
		run.cancel()
	}
	s.side.mu.Unlock()
	writeJSON(w, 200, map[string]bool{"cancelled": true})
}

// sideEvents 是 SSE 事件流：每 250ms 看一眼库里的最新状态，Sequence 变了就推一帧。
//
// 关键取舍：这里推的是「落盘后的状态」，而不是直接转发模型的 token 流。
// 好处是刷新页面、断网重连、换设备都能从同一份状态继续看到完整答案；
// 代价是比直连多 250ms 的延迟 —— 对一个「顺手问一句」的场景完全够用。
func (s *Server) sideEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "服务端不支持流式输出")
		return
	}
	id := r.PathValue("requestID")
	first, err := s.m.pg.SideRequest(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if first == nil {
		writeErr(w, 404, "旁路问答不存在")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	seq := int64(-1)
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	for {
		e := first
		first = nil
		if e == nil {
			e, err = s.m.pg.SideRequest(r.Context(), id)
		}
		if err != nil {
			return
		}
		if e == nil {
			fmt.Fprint(w, "event: cleared\ndata: {}\n\n")
			flusher.Flush()
			return
		}
		if e.Sequence > seq {
			b, _ := json.Marshal(e)
			fmt.Fprintf(w, "id: %d\nevent: snapshot\ndata: %s\n\n", e.Sequence, b)
			flusher.Flush()
			seq = e.Sequence
		}
		if !e.Running() {
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-s.ctx.Done():
			return
		case <-tick.C:
		case <-heartbeat.C:
			fmt.Fprint(w, ": keepalive\n\n")
			flusher.Flush()
		}
	}
}
