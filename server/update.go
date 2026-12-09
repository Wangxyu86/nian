package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"nian/config"
	"nian/selfupdate"
)

// HTTP face for one-click updates. The actual download/verify/swap lives in the
// selfupdate package; this file owns the auth boundary, concurrency mutex, progress
// broadcast, and telling main "time to exit for a restart".
//
// The restart is not performed here: after staging, the process exits with
// selfupdate.ExitRestart and a supervisor (start.sh / systemd RestartForceExitStatus=75
// / the Docker entrypoint loop) relaunches it.

// BuildVersion is the backend version, injected from cmd/nian via -ldflags. "dev"
// for local builds, which disables one-click update (CompareVersions is "not comparable").
var BuildVersion = "dev"

// ── restart signaling ──
var (
	restartOnce sync.Once
	restartCh   = make(chan struct{})
)

// RestartRequested is closed when staging/rollback is ready and main should exit with
// ExitRestart.
func RestartRequested() <-chan struct{} { return restartCh }

func requestRestart() { restartOnce.Do(func() { close(restartCh) }) }

// ── boot state (how the last upgrade went) ──
var (
	bootStateMu sync.Mutex
	bootState   selfupdate.State
)

// SetBootUpdateState is called once by main at startup.
func SetBootUpdateState(st selfupdate.State) {
	bootStateMu.Lock()
	bootState = st
	bootStateMu.Unlock()
}

func bootUpdateState() selfupdate.State {
	bootStateMu.Lock()
	defer bootStateMu.Unlock()
	return bootState
}

// ── release lookup cache ──
// The top-bar "update available" hint checks on every full page load, but the
// unauthenticated GitHub API is 60/hour/IP — so cache it. An explicit "check" forces a refresh.
type releaseCache struct {
	mu    sync.Mutex
	rel   *selfupdate.Release
	err   error
	at    time.Time
	repo  string // 缓存对应的发布源；更新地址一改就必须重查，否则会拿旧仓库的结果
	token string // 缓存对应的令牌；换了令牌（或从无到有）同样必须重查
}

const (
	releaseTTL     = 30 * time.Minute
	releaseErrTTL  = 2 * time.Minute // cache failures briefly so a GitHub outage doesn't hang every load
	releaseTimeout = 20 * time.Second
)

var relCache = &releaseCache{}

// invalidate 丢弃缓存（更新地址或令牌变更后调用）。
func (c *releaseCache) invalidate() {
	c.mu.Lock()
	c.rel, c.err, c.at, c.repo, c.token = nil, nil, time.Time{}, "", ""
	c.mu.Unlock()
}

// lastAt 返回最近一次真正发起检查的时间（0 表示还没查过）。
func (c *releaseCache) lastAt() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *releaseCache) get(ctx context.Context, client *http.Client, repo string, token string, force bool) (*selfupdate.Release, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if repo != c.repo || token != c.token {
		force = true // 发布源或令牌变了，旧结果不能复用
	}
	if !force {
		ttl := releaseTTL
		if c.err != nil {
			ttl = releaseErrTTL
		}
		if !c.at.IsZero() && time.Since(c.at) < ttl {
			return c.rel, c.err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, releaseTimeout)
	defer cancel()
	rel, err := selfupdate.FetchLatestAuth(ctx, client, repo, token)
	// A cancelled request (user closed the tab) isn't a GitHub problem — don't cache it.
	if err != nil && ctx.Err() != nil && errors.Is(ctx.Err(), context.Canceled) {
		return c.rel, err
	}
	c.rel, c.err, c.at, c.repo, c.token = rel, err, time.Now(), repo, token
	return rel, err
}

// ── progress hub (SSE) ──
type updateProgress struct {
	Phase   selfupdate.Phase `json:"phase"`
	Percent int              `json:"percent"` // meaningful while downloading; -1 otherwise
	Message string           `json:"message"`
	Version string           `json:"version,omitempty"`
	Error   string           `json:"error,omitempty"`
}

type updateHub struct {
	mu      sync.Mutex
	running bool // also the apply mutex: a second /apply while running → 409
	cur     updateProgress
	subs    map[chan updateProgress]struct{}
}

var updHub = &updateHub{
	cur:  updateProgress{Phase: selfupdate.PhaseIdle, Percent: -1},
	subs: map[chan updateProgress]struct{}{},
}

func (h *updateHub) begin(version string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.running {
		return false
	}
	h.running = true
	h.cur = updateProgress{Phase: selfupdate.PhaseDownload, Percent: 0, Message: "preparing…", Version: version}
	h.fanout(h.cur)
	return true
}

func (h *updateHub) finish(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.running = false
	if err != nil {
		h.cur = updateProgress{Phase: selfupdate.PhaseFailed, Percent: -1, Message: "update failed", Error: err.Error(), Version: h.cur.Version}
	} else {
		h.cur = updateProgress{Phase: selfupdate.PhaseStaged, Percent: 100, Message: "new version ready, restarting…", Version: h.cur.Version}
	}
	h.fanout(h.cur)
}

func (h *updateHub) publish(ph selfupdate.Phase, pct int, msg string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cur = updateProgress{Phase: ph, Percent: pct, Message: msg, Version: h.cur.Version}
	h.fanout(h.cur)
}

// fanout must be called with h.mu held. Subscriber channels are buffered; a full one is
// skipped — progress is droppable, and a stuck SSE connection must never block the update.
func (h *updateHub) fanout(p updateProgress) {
	for ch := range h.subs {
		select {
		case ch <- p:
		default:
		}
	}
}

func (h *updateHub) snapshot() (updateProgress, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cur, h.running
}

func (h *updateHub) subscribe() (<-chan updateProgress, func()) {
	ch := make(chan updateProgress, 64)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			h.mu.Lock()
			delete(h.subs, ch)
			h.mu.Unlock()
			close(ch)
		})
	}
}

// updateClient builds the GitHub client (direct, or via NIAN_UPDATE_PROXY/HTTPS_PROXY).
func updateClient() *http.Client { return selfupdate.NewClient("") }

// ── 更新源与自动检查（设置项，存在 settings 表） ──
const (
	settingUpdateSource    = "update_source"           // GitHub owner/repo；空 = 内置默认
	settingUpdateAutoCheck = "update_auto_check"       // 是否定时自动检查
	settingUpdateIntervalH = "update_check_interval_h" // 自动检查间隔（小时，1..168）
	settingUpdateToken     = "update_token"            // GitHub 只读令牌；空 = 匿名（仅公开仓库可用）
)

// updateRepo 返回当前生效的发布源：设置里存的值（已归一），空/非法回退内置默认。
func (s *Server) updateRepo() string {
	if s.m.pg == nil {
		return selfupdate.DefaultRepo
	}
	v, ok, err := s.m.pg.GetSetting(settingUpdateSource)
	if err != nil || !ok {
		return selfupdate.DefaultRepo
	}
	r, err := selfupdate.NormalizeRepo(v)
	if err != nil || r == "" {
		return selfupdate.DefaultRepo
	}
	return r
}

// updateToken 返回当前生效的 GitHub 只读令牌（空 = 匿名访问）。
//
// 优先级（高 → 低）：
//  1. 环境变量 NIAN_UPDATE_TOKEN（兼容 ANTIFOX_UPDATE_TOKEN）——运维可在 systemd 注入，
//     不必把令牌写进数据库，也便于容器化部署轮换；
//  2. 数据库设置 update_token——界面上手动配置；
//  3. 发布包内置的密文令牌——开箱即用，让「从 GitHub 下载的包」第一次启动就能检查更新。
//
// 之所以把内置放最后：它属于「这份安装包的作者给的」默认值，任何显式配置都应当覆盖它。
func (s *Server) updateToken() string {
	if v := config.EnvCompat("UPDATE_TOKEN"); v != "" {
		return v
	}
	if s.m.pg != nil {
		if v, ok, err := s.m.pg.GetSetting(settingUpdateToken); err == nil && ok {
			if tok := strings.TrimSpace(v); tok != "" {
				return tok
			}
		}
	}
	return selfupdate.BuiltinToken()
}

// updateTokenSource 返回令牌来源，供界面区分「内置 / 环境变量 / 手动配置」。
func (s *Server) updateTokenSource() string {
	if config.EnvCompat("UPDATE_TOKEN") != "" {
		return "env"
	}
	if s.m.pg != nil {
		if v, ok, err := s.m.pg.GetSetting(settingUpdateToken); err == nil && ok && strings.TrimSpace(v) != "" {
			return "config"
		}
	}
	if selfupdate.HasBuiltinToken() {
		return "builtin"
	}
	return ""
}

// updateTokenHint 返回给界面看的令牌指纹：只暴露末 4 位，用于确认"配的是哪一把"。
func updateTokenHint(tok string) string {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return ""
	}
	if len(tok) <= 4 {
		return "****"
	}
	return "…" + tok[len(tok)-4:]
}

// updateAutoCheckOn 返回是否开启自动检查（默认开）。
func (s *Server) updateAutoCheckOn() bool {
	if s.m.pg == nil {
		return false
	}
	return s.m.pg.GetBool(settingUpdateAutoCheck, true)
}

// updateIntervalH 返回自动检查间隔小时数（默认 6，夹在 1..168）。
func (s *Server) updateIntervalH() int {
	h := 6
	if s.m.pg != nil {
		h = s.m.pg.GetInt(settingUpdateIntervalH, 6)
	}
	if h < 1 {
		h = 1
	}
	if h > 168 {
		h = 168
	}
	return h
}

// PUT /api/update/config — 设置更新地址与自动检查（管理员专属，见 rbac_enforce 的 /update 前缀）。
func (s *Server) updateConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Source        *string `json:"source"`         // owner/repo 或 https://github.com/owner/repo；""=恢复默认
		AutoCheck     *bool   `json:"auto_check"`     // 定时自动检查
		IntervalHours *int    `json:"interval_hours"` // 1..168
		Token         *string `json:"token"`          // GitHub 只读令牌；""=清除（git 私有仓库访问用）
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if s.m.pg == nil {
		writeErr(w, 500, "数据库未就绪")
		return
	}
	if req.Source != nil {
		repo, err := selfupdate.NormalizeRepo(strings.TrimSpace(*req.Source))
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if err := s.m.pg.SetSetting(settingUpdateSource, repo); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		relCache.invalidate() // 地址变了，立刻作废旧结果
	}
	if req.IntervalHours != nil {
		h := *req.IntervalHours
		if h < 1 || h > 168 {
			writeErr(w, 400, "自动检查间隔需在 1～168 小时之间")
			return
		}
		if err := s.m.pg.SetSetting(settingUpdateIntervalH, strconv.Itoa(h)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.AutoCheck != nil {
		if err := s.m.pg.SetBool(settingUpdateAutoCheck, *req.AutoCheck); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.Token != nil {
		if err := s.m.pg.SetSetting(settingUpdateToken, strings.TrimSpace(*req.Token)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		relCache.invalidate() // 令牌变了，立刻作废旧结果（否则仍显示上一把令牌的判定）
	}
	repo := s.updateRepo()
	tok := s.updateToken()
	log.Printf("[update] 配置已更新：源=%s 自动检查=%v 间隔=%dh 令牌=%s", repo, s.updateAutoCheckOn(), s.updateIntervalH(), boolLabel(tok != ""))
	writeJSON(w, 200, map[string]any{
		"repo":             repo,
		"repo_default":     selfupdate.DefaultRepo,
		"repo_custom":      repo != selfupdate.DefaultRepo,
		"auto_check":       s.updateAutoCheckOn(),
		"check_interval_h": s.updateIntervalH(),
		"token_set":        tok != "",
		"token_hint":       updateTokenHint(tok),
		"token_source":     s.updateTokenSource(),
	})
}

// boolLabel 只用于日志，避免把令牌值打出去。
func boolLabel(v bool) string {
	if v {
		return "已配置"
	}
	return "未配置"
}

// StartUpdateAutoCheck 起一个后台循环：启动后 2 分钟先查一次，之后按设置的小时数周期检查。
// 只读不下载：发现新版本只记日志并在界面上显示，真正的升级仍由用户点「立即更新」。
func (s *Server) StartUpdateAutoCheck() {
	if s.m.pg == nil {
		return
	}
	go func() {
		timer := time.NewTimer(2 * time.Minute)
		defer timer.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-timer.C:
			}
			if s.updateAutoCheckOn() {
				s.autoUpdateCheck()
			}
			timer.Reset(time.Duration(s.updateIntervalH()) * time.Hour)
		}
	}()
}

func (s *Server) autoUpdateCheck() {
	ctx, cancel := context.WithTimeout(s.ctx, releaseTimeout)
	defer cancel()
	repo := s.updateRepo()
	tok := s.updateToken()
	rel, err := relCache.get(ctx, updateClient(), repo, tok, true)
	if err != nil {
		log.Printf("[update] 自动检查失败（源=%s，令牌=%s）：%v", repo, boolLabel(tok != ""), err)
		return
	}
	if cmp, ok := selfupdate.CompareVersions(BuildVersion, rel.TagName); ok && cmp < 0 {
		log.Printf("[update] 自动检查：发现新版本 %s（当前 %s），可在「系统配置 → 版本与更新」一键升级", rel.TagName, BuildVersion)
		return
	}
	log.Printf("[update] 自动检查：已是最新（%s，源=%s）", rel.TagName, repo)
}

// GET /api/update/check — latest release vs current version.
func (s *Server) updateCheck(w http.ResponseWriter, r *http.Request) {
	mode := "binary"
	if selfupdate.InDocker() {
		mode = "docker"
	}
	boot := bootUpdateState()
	repo := s.updateRepo()
	tok := s.updateToken()
	out := map[string]any{
		"current":          BuildVersion,
		"mode":             mode,
		"os":               runtime.GOOS,
		"arch":             runtime.GOARCH,
		"has_backup":       selfupdate.HasBackup(),
		"repo":             repo,
		"repo_default":     selfupdate.DefaultRepo,
		"repo_custom":      repo != selfupdate.DefaultRepo,
		"auto_check":       s.updateAutoCheckOn(),
		"check_interval_h": s.updateIntervalH(),
		"token_set":        tok != "",
		"token_hint":       updateTokenHint(tok),
		"token_source":     s.updateTokenSource(), // env | config | builtin | ""（匿名）
		"token_env":        config.EnvCompat("UPDATE_TOKEN") != "", // 令牌由环境变量提供时，界面不允许在此覆盖
		"boot_notice":      boot.Detail,
		"rolled_back":      boot.RolledBack,
	}
	force := r.URL.Query().Get("force") != ""
	rel, err := relCache.get(r.Context(), updateClient(), repo, tok, force)
	if at := relCache.lastAt(); !at.IsZero() {
		out["last_check_at"] = at.Format(time.RFC3339)
	}
	if err != nil {
		out["error"] = err.Error()
		writeJSON(w, 200, out)
		return
	}
	out["latest"] = rel.TagName
	out["notes"] = rel.Body
	out["html_url"] = rel.HTMLURL
	if !rel.PublishedAt.IsZero() {
		out["published_at"] = rel.PublishedAt.Format(time.RFC3339)
	}
	asset := selfupdate.AssetName(rel.TagName, runtime.GOOS, runtime.GOARCH)
	out["asset"] = asset
	if a, ok := rel.FindAsset(asset); ok {
		out["asset_available"] = true
		out["size"] = a.Size
	} else {
		out["asset_available"] = false
	}
	cmp, comparable := selfupdate.CompareVersions(BuildVersion, rel.TagName)
	out["comparable"] = comparable
	out["has_update"] = comparable && cmp < 0
	if !comparable {
		out["reason"] = fmt.Sprintf("current version %q is not a released version; one-click update is disabled", BuildVersion)
	}
	writeJSON(w, 200, out)
}

// POST /api/update/apply — download + stage, then exit for the supervisor to restart.
// Returns 202 immediately; the (minutes-long) download runs in the background on s.ctx.
func (s *Server) updateApply(w http.ResponseWriter, r *http.Request) {
	if selfupdate.InDocker() {
		writeErr(w, 400, "running in Docker — update by pulling a new image (docker compose pull), not in-place")
		return
	}
	rel, err := relCache.get(r.Context(), updateClient(), s.updateRepo(), s.updateToken(), false)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	cmp, comparable := selfupdate.CompareVersions(BuildVersion, rel.TagName)
	if !comparable {
		writeErr(w, 400, fmt.Sprintf("current version %q is not a released version; one-click update is disabled", BuildVersion))
		return
	}
	if cmp >= 0 {
		writeErr(w, 400, fmt.Sprintf("already on the latest version %s", BuildVersion))
		return
	}
	if !updHub.begin(rel.TagName) {
		writeErr(w, 409, "an update is already in progress")
		return
	}
	go func() {
		// s.ctx, not the request ctx: the HTTP response returns immediately and would
		// otherwise cancel the download.
		// 令牌随 StageAuth 一起转交：私有仓库的 release 资产同样需要认证。
		err := selfupdate.StageAuth(s.ctx, updateClient(), rel, BuildVersion, s.updateToken(), func(ph selfupdate.Phase, pct int, msg string) {
			updHub.publish(ph, pct, msg)
		})
		updHub.finish(err)
		if err != nil {
			log.Printf("[update] update failed: %v", err)
			return
		}
		log.Printf("[update] %s → %s staged, exiting to complete the swap", BuildVersion, rel.TagName)
		time.Sleep(1500 * time.Millisecond) // let the last progress reach the client
		requestRestart()
	}()
	writeJSON(w, 202, map[string]any{"ok": true, "target": rel.TagName})
}

// POST /api/update/rollback — go back to the previous version (the pre-swap backup).
func (s *Server) updateRollback(w http.ResponseWriter, r *http.Request) {
	if _, running := updHub.snapshot(); running {
		writeErr(w, 409, "an update is in progress; cannot roll back")
		return
	}
	if err := selfupdate.Rollback(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	log.Printf("[update] rolled back to the previous version, exiting to complete the switch")
	writeJSON(w, 202, map[string]any{"ok": true})
	go func() {
		time.Sleep(500 * time.Millisecond)
		requestRestart()
	}()
}

// GET /api/update/stream — SSE progress. Auth via ?token= (EventSource can't set headers).
func (s *Server) updateStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	send := func(p updateProgress) {
		b, _ := json.Marshal(p)
		fmt.Fprintf(w, "data: %s\n\n", b)
		flusher.Flush()
	}
	cur, _ := updHub.snapshot()
	send(cur) // current state immediately, so a late subscriber isn't blank

	ch, cancel := updHub.subscribe()
	defer cancel()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case p, ok := <-ch:
			if !ok {
				return
			}
			send(p)
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}
