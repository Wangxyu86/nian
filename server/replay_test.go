package server

import (
	"net/http"
	"testing"
)

func TestParseRecordedRequestBasic(t *testing.T) {
	raw := "POST /api/orders?user_id=1 HTTP/1.1\n" +
		"Host: api.example.com\n" +
		"Cookie: sid=abc\n" +
		"Content-Type: application/json\n" +
		"\n" +
		`{"amount":1}`

	method, target, h, body := parseRecordedRequest(raw)
	if method != "POST" {
		t.Fatalf("method 应为 POST，得到 %q", method)
	}
	if target != "/api/orders?user_id=1" {
		t.Fatalf("target 解析错误: %q", target)
	}
	if got := h.Get("Host"); got != "api.example.com" {
		t.Fatalf("Host 头解析错误: %q", got)
	}
	if got := h.Get("Cookie"); got != "sid=abc" {
		t.Fatalf("Cookie 头解析错误: %q", got)
	}
	if body != `{"amount":1}` {
		t.Fatalf("body 解析错误: %q", body)
	}
}

func TestParseRecordedRequestCRLF(t *testing.T) {
	raw := "GET / HTTP/1.1\r\nHost: a.test\r\nAccept: */*\r\n\r\n"
	method, target, h, body := parseRecordedRequest(raw)
	if method != "GET" || target != "/" {
		t.Fatalf("请求行解析错误: %q %q", method, target)
	}
	if h.Get("Accept") != "*/*" {
		t.Fatalf("头解析错误: %v", h)
	}
	if body != "" {
		t.Fatalf("无 body 时应返回空串，得到 %q", body)
	}
}

// TestParseRecordedRequestMultiValueAndFold 覆盖两种真实场景：
// 多值头（Set-Cookie 两行）与 RFC 7230 折行续接。
func TestParseRecordedRequestMultiValueAndFold(t *testing.T) {
	raw := "GET /x HTTP/1.1\n" +
		"Host: a.test\n" +
		"X-Long: first\n" +
		"  second\n" +
		"Set-Cookie: a=1\n" +
		"Set-Cookie: b=2\n" +
		"\n"
	_, _, h, _ := parseRecordedRequest(raw)
	if got := h.Get("X-Long"); got != "first second" {
		t.Fatalf("折行续接失败: %q", got)
	}
	if vals := h.Values("Set-Cookie"); len(vals) != 2 {
		t.Fatalf("多值头应保留 2 条，得到 %v", vals)
	}
}

// TestParseRecordedRequestNoHead 保证脏数据不 panic（例如只有一行请求行）。
func TestParseRecordedRequestNoHead(t *testing.T) {
	method, target, h, body := parseRecordedRequest("GET /only HTTP/1.1")
	if method != "GET" || target != "/only" {
		t.Fatalf("请求行解析错误: %q %q", method, target)
	}
	if h == nil {
		t.Fatal("头集合不应为 nil")
	}
	if body != "" {
		t.Fatalf("body 应为空，得到 %q", body)
	}
}

func TestRedactURL(t *testing.T) {
	cases := map[string]string{
		"http://user:pass@a.test/x": "http://***@a.test/x",
		"https://a.test/x":          "https://a.test/x",
		"not a url":                 "not a url",
	}
	for in, want := range cases {
		if got := redactURL(in); got != want {
			t.Fatalf("redactURL(%q) = %q，期望 %q", in, got, want)
		}
	}
}

// TestReplayToolSpecSeeds 守住"工具元数据能被 seed"这件事：
// 若 http_replay 没进 tools 表，worker 根本看不到它，功能等于没做。
func TestReplayToolSpecSeeds(t *testing.T) {
	tool := replayToolSpec(nil)
	if tool.Name() != "http_replay" {
		t.Fatalf("工具名错误: %q", tool.Name())
	}
	if tool.Description() == "" {
		t.Fatal("工具描述不能为空")
	}
	if schema := tool.InputSchema(); schema == nil {
		t.Fatal("工具 schema 不能为空")
	}
}

// 确保 http 头常量引用不失效（编译期兜底）。
var _ = http.MethodPost
