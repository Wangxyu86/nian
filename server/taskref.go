package server

import (
	"net/http"
	"net/url"
)

// taskRef 取请求里的任务标识，兼容两种写法：
//
//	?task=<id>      —— 前端一直在用（ResolveTask 里空串会回落到「当前活跃任务」，容易被误用）
//	?task_id=<id>   —— 脚本与 API 调用方更自然的写法，早期返回的是「当前活跃任务」，看起来像串了别人的数据
//
// 统一在这里收口：两个都给时以 task 为准。空串仍然交给 ResolveTask 的原有语义。
func taskRef(r *http.Request) string {
	return taskRefFromQuery(r.URL.Query())
}

func taskRefFromQuery(q url.Values) string {
	if v := q.Get("task"); v != "" {
		return v
	}
	return q.Get("task_id")
}
