// llmretry.go：LLM「重试与退避」策略的服务端解析与下发。
//
// 五层里：
//   - 建连 / 空响应是「跟着端点走」的，直接写进 agent.Config.Retry；
//   - 熔断是进程级的，推给 llmpool.Registry（失败路径上不能读 DB）；
//   - 意图重跑在 engine 收尾时现读（低频路径）。
//
// 全局策略读一次 DB 一行 settings，调用点都在低频路径，不值得再加缓存；
// 熔断参数是例外——它在失败路径上每次都要用，所以由 applyRetryPolicy 推进 Registry。
package server

import (
	"encoding/json"
	"net/http"
	"time"

	"antifox/agent"
	"antifox/db"
)

// retryPolicy reads the global policy; a nil DB yields the zero policy (all
// layers on their built-in defaults).
func (s *Server) retryPolicy() db.LLMRetryPolicy {
	if s.m == nil || s.m.pg == nil {
		return db.LLMRetryPolicy{}
	}
	return s.m.pg.LLMRetryPolicy()
}

// withRetry stamps the global retry layers onto a Config built from a profile.
// The per-request layers travel inside Config so every provider construction
// site (global apply, per-task profile, LLM test) gets them without extra wiring.
func (s *Server) withRetry(cfg agent.Config) agent.Config {
	pol := s.retryPolicy()
	cfg.Retry = agent.RetryConfig{
		ConnectAttempts: pol.Connect.Attempts,
		ConnectInterval: pol.Connect.Interval(),
		EmptyAttempts:   pol.Empty.Attempts,
		EmptyInterval:   pol.Empty.Interval(),
		StreamAttempts:  pol.Stream.Attempts,
		StreamInterval:  pol.Stream.Interval(),
	}
	return cfg
}

// applyRetryPolicy pushes the process-wide layers of the policy into the objects
// that consume them on a hot path: the circuit-breaker registry. Called at
// startup and whenever the policy is saved.
func (s *Server) applyRetryPolicy() {
	pol := s.retryPolicy()
	if s.llmHealth != nil {
		s.llmHealth.SetPolicy(pol.Breaker.Attempts, pol.Breaker.Interval())
	}
}

// modelErrorRetryPolicy resolves the intent-level replay knobs (layer ⑤): how
// many times a model_error work is re-run and how long to back off between runs.
func (e *Engine) modelErrorRetryPolicy() (retries int, backoff time.Duration) {
	retries, backoff = modelErrorRetries, modelErrorRetryBackoff
	if e == nil || e.m == nil || e.m.pg == nil {
		return retries, backoff
	}
	rule := e.m.pg.LLMRetryPolicy().Intent
	if rule.Attempts != 0 {
		retries = max(rule.Attempts, 0)
	}
	if d := rule.Interval(); d > 0 {
		backoff = d
	}
	return retries, backoff
}

// ── HTTP ────────────────────────────────────────────────────────────────────
// retryPolicyResp is the wire shape of GET /api/llm/retry-policy. defaults 与
// policy 并列返回，前端才能显示「留空时实际会怎样」，而不是让你猜。
type retryPolicyResp struct {
	Policy   db.LLMRetryPolicy `json:"policy"`
	Defaults db.LLMRetryPolicy `json:"defaults"`
}

func (s *Server) getLLMRetryPolicy(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, retryPolicyResp{
		Policy:   s.retryPolicy(),
		Defaults: defaultRetryPolicy(),
	})
}

func (s *Server) saveLLMRetryPolicy(w http.ResponseWriter, r *http.Request) {
	var body db.LLMRetryPolicy
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误: "+err.Error())
		return
	}
	body = body.Clamped()
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "数据库未就绪")
		return
	}
	if err := s.m.pg.SetLLMRetryPolicy(body); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存失败: "+err.Error())
		return
	}
	s.applyRetryPolicy()
	writeJSON(w, http.StatusOK, retryPolicyResp{Policy: body, Defaults: defaultRetryPolicy()})
}

// defaultRetryPolicy is what the engine does when a rule is left unset. It mirrors
// the built-in constants (llm.retries()=3, emptyResponseRetries=2, softTripAfter=3,
// modelErrorRetries=2/3s) so the UI can explain "留空" precisely.
func defaultRetryPolicy() db.LLMRetryPolicy {
	return db.LLMRetryPolicy{
		Connect: db.RetryRule{Attempts: 3},
		Empty:   db.RetryRule{Attempts: 2},
		Stream:  db.RetryRule{Attempts: 2},
		Breaker: db.RetryRule{Attempts: 3},
		Intent:  db.RetryRule{Attempts: 2, IntervalMS: 3000},
	}
}
