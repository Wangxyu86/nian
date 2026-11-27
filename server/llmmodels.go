package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// listLLMModels 让配置页能「对着 API 自动列模型」，而不是让人手抄模型名。
//
// 现实里模型列表的路径并不统一：
//   - OpenAI 兼容（本平台主力）：GET {base}/models，Bearer 鉴权，回 {"data":[{"id":"..."}]}
//   - Anthropic：GET {base}/v1/models，x-api-key 鉴权
//   - 很多「Anthropic 兼容」的第三方（DeepSeek 等）模型列表只挂在 OpenAI 那侧，
//     所以 anthropic 路径拿不到时，再去掉 /anthropic 段用 Bearer 试一次。
//
// 返回一律 200 + {"ok":...,"models":[...],"error":...}，让前端把失败原因直接显示出来，
// 不要用一个 400 让用户猜「到底哪一步错了」。
func (s *Server) listLLMModels(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Provider  string `json:"provider"`
		Format    string `json:"format"`
		BaseURL   string `json:"base_url"`
		APIKey    string `json:"api_key"`
		Proxy     string `json:"proxy"`
		ProfileID *int64 `json:"profile_id"`
	}
	if err := decode(r, &req); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "请求格式错误：" + err.Error()})
		return
	}

	apiKey := strings.TrimSpace(req.APIKey)
	baseURL := strings.TrimSpace(req.BaseURL)
	proxy := strings.TrimSpace(req.Proxy)
	format := strings.ToLower(strings.TrimSpace(req.Format))
	if format == "" {
		format = strings.ToLower(strings.TrimSpace(req.Provider))
	}

	// 编辑已有配置时用户往往没重输 Key：允许按 profile_id 取回库里的 Key/地址。
	if req.ProfileID != nil && *req.ProfileID > 0 {
		if p, err := s.m.pg.ProfileByID(*req.ProfileID); err == nil && p != nil {
			if apiKey == "" {
				apiKey = strings.TrimSpace(p.APIKey)
			}
			if baseURL == "" {
				baseURL = strings.TrimSpace(p.BaseURL)
			}
			if proxy == "" {
				proxy = strings.TrimSpace(p.Proxy)
			}
			if format == "" {
				format = strings.ToLower(strings.TrimSpace(p.Format))
			}
		}
	}
	if apiKey == "" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "还没有 API Key：先填 Key，或先保存这个配置再点获取"})
		return
	}

	base := strings.TrimRight(baseURL, "/")
	bearer := func() http.Header {
		h := http.Header{}
		h.Set("Authorization", "Bearer "+apiKey)
		return h
	}
	anthropic := func() http.Header {
		h := http.Header{}
		h.Set("x-api-key", apiKey)
		h.Set("anthropic-version", "2023-06-01")
		return h
	}

	type candidate struct {
		url string
		hdr http.Header
	}
	var cands []candidate
	if strings.Contains(format, "anthropic") {
		if base == "" {
			base = "https://api.anthropic.com"
		}
		root := strings.TrimRight(strings.TrimSuffix(base, "/v1/messages"), "/")
		cands = append(cands, candidate{root + "/v1/models", anthropic()})
		if stripped := strings.TrimRight(strings.TrimSuffix(root, "/anthropic"), "/"); stripped != root {
			cands = append(cands,
				candidate{stripped + "/models", bearer()},
				candidate{stripped + "/v1/models", bearer()},
			)
		}
	} else {
		if base == "" {
			base = "https://api.openai.com/v1"
		}
		// 容忍用户把完整的 /chat/completions 或 /responses 也粘进来。
		root := strings.TrimRight(strings.TrimSuffix(strings.TrimSuffix(base, "/chat/completions"), "/responses"), "/")
		cands = append(cands, candidate{root + "/models", bearer()})
		// 有些代理把 /v1 放在路径里但模型列表在上一级，多试一条不算贵。
		if strings.HasSuffix(root, "/v1") {
			cands = append(cands, candidate{strings.TrimSuffix(root, "/v1") + "/models", bearer()})
		}
	}

	client := &http.Client{Timeout: 20 * time.Second}
	if proxy != "" {
		u, err := url.Parse(proxy)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "代理地址不合法：" + err.Error()})
			return
		}
		client.Transport = &http.Transport{Proxy: http.ProxyURL(u)}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()

	var lastErr string
	emptyOK := false
	for _, c := range cands {
		hr, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
		if err != nil {
			lastErr = "构建请求失败：" + err.Error()
			continue
		}
		hr.Header = c.hdr
		resp, err := client.Do(hr)
		if err != nil {
			lastErr = describeModelListErr(c.url, "请求失败："+err.Error())
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			snippet := strings.TrimSpace(string(body))
			if len(snippet) > 240 {
				snippet = snippet[:240] + "…"
			}
			lastErr = describeModelListErr(c.url, fmt.Sprintf("API 返回 %d：%s", resp.StatusCode, snippet))
			continue
		}
		models, err := parseModelList(body)
		if err != nil {
			lastErr = describeModelListErr(c.url, "解析响应失败："+err.Error())
			continue
		}
		if len(models) > 0 {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "models": models, "endpoint": c.url})
			return
		}
		emptyOK = true // 200 但没模型 id：换下一个候选端点
	}
	if emptyOK {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "models": []string{}, "error": "接口通了但没返回任何模型"})
		return
	}
	if lastErr == "" {
		lastErr = "没拿到模型列表"
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": lastErr})
}

// describeModelListErr 把出错的端点也带上：同一个 Key 在 /models 通、在 /v1/models 不通
// 是很常见的事，不写清楚端点，用户只会看到一句「请求失败」。
func describeModelListErr(endpoint, msg string) string {
	return fmt.Sprintf("%s（%s）", msg, endpoint)
}

// parseModelList 兼容两种返回：{"data":[{"id":...}]} 与裸数组 [{"id":...}] / ["id",...]。
func parseModelList(body []byte) ([]string, error) {
	var wrapped struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &wrapped); err == nil && len(wrapped.Data) > 0 {
		out := make([]string, 0, len(wrapped.Data))
		for _, m := range wrapped.Data {
			if id := strings.TrimSpace(m.ID); id != "" {
				out = append(out, id)
			}
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	var arr []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal(body, &arr); err == nil {
		out := make([]string, 0, len(arr))
		for _, m := range arr {
			id := strings.TrimSpace(m.ID)
			if id == "" {
				id = strings.TrimSpace(m.Name)
			}
			if id != "" {
				out = append(out, id)
			}
		}
		return out, nil
	}
	var plain []string
	if err := json.Unmarshal(body, &plain); err == nil {
		return plain, nil
	}
	return nil, fmt.Errorf("不是预期的模型列表格式")
}
