package llm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// 「断流重试」层的参数解析：0=默认 2 次，负=关闭，>0=用该值；间隔 0=指数退避。
func TestStreamRetriesResolution(t *testing.T) {
	cases := []struct {
		name     string
		cfg      Config
		wantN    int
		wantWait bool // true 表示期望固定间隔
	}{
		{"未配置走默认 2 次", Config{}, 2, false},
		{"关闭", Config{StreamRetries: -1}, 0, false},
		{"自定义 3 次", Config{StreamRetries: 3}, 3, false},
		{"固定间隔", Config{StreamRetries: 1, StreamInterval: 150 * time.Millisecond}, 1, true},
	}
	for _, c := range cases {
		if got := c.cfg.streamRetries(); got != c.wantN {
			t.Errorf("%s: streamRetries() = %d，想要 %d", c.name, got, c.wantN)
		}
		d := c.cfg.streamDelay(0)
		if c.wantWait && d != c.cfg.StreamInterval {
			t.Errorf("%s: streamDelay 应为固定 %v，得到 %v", c.name, c.cfg.StreamInterval, d)
		}
		if !c.wantWait && c.cfg.StreamInterval == 0 && d <= 0 {
			t.Errorf("%s: 指数退避应大于 0，得到 %v", c.name, d)
		}
	}
}

// dropThenOK 模拟「第一次连上就断流（尚未吐出内容）、第二次正常」的网关。
// 断流重试必须让消费方拿到完整内容，而不是把半截流当失败。
func TestStreamRetriesAfterEarlyDrop(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			// 声明 1000 字节却只写一小段就返回：客户端读 body 会得到 unexpected EOF，
			// 相当于「连上了但流断在半路」。
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Content-Length", "1000")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"role\":\"assistant\"}}]}\n\n"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n"))
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
	}))
	defer srv.Close()

	p, err := NewProvider(Config{
		Format:         FormatOpenAI,
		BaseURL:        srv.URL,
		APIKey:         "k",
		HTTPClient:     srv.Client(),
		MaxRetries:     -1, // 关掉建连重试，隔离出断流层
		EmptyRetries:   -1, // 也关掉空响应层
		StreamRetries:  1,
		StreamInterval: time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}

	var text strings.Builder
	for ev, e := range p.Stream(context.Background(), CompletionRequest{}) {
		if e != nil {
			t.Fatalf("断流重试后不该报错，得到: %v（已收到 %q）", e, text.String())
		}
		if ev.Type == SETextDelta {
			text.WriteString(ev.Text)
		}
	}
	if got := text.String(); got != "hi" {
		t.Fatalf("文本 = %q，想要 %q", got, "hi")
	}
	if n := calls.Load(); n != 2 {
		t.Fatalf("请求次数 = %d，想要 2（首次断流 + 一次重试）", n)
	}
}

// 关掉断流重试时必须直接暴露错误，不能静默吞掉。
func TestStreamDropSurfacedWhenRetriesDisabled(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"role\":\"assistant\"}}]}\n\n"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}))
	defer srv.Close()

	p, err := NewProvider(Config{
		Format:        FormatOpenAI,
		BaseURL:       srv.URL,
		APIKey:        "k",
		HTTPClient:    srv.Client(),
		MaxRetries:    -1,
		EmptyRetries:  -1,
		StreamRetries: -1,
	})
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	var sawErr bool
	for _, e := range p.Stream(context.Background(), CompletionRequest{}) {
		if e != nil {
			sawErr = true
		}
	}
	if !sawErr {
		t.Fatal("关掉断流重试时应当报错")
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("请求次数 = %d，想要 1", n)
	}
}
