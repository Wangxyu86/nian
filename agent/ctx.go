package agent

import "context"

// taskIDKey 让宿主工具（如 http_replay）在一次工具调用里知道"当前是哪个任务"。
//
// 为什么需要：工具是全局构造的（一个 HostTools() 列表给所有任务共用），
// 而越界判定、流量录制代理、审计都必须按任务来。Execute 把 taskID 塞进 ctx，
// 工具侧再用 TaskIDFrom 取出来 —— 比给每个任务各造一份工具实例简单得多。
type taskIDKey struct{}

// WithTaskID 把任务 id 绑进 ctx。
func WithTaskID(ctx context.Context, id int64) context.Context {
	if id <= 0 {
		return ctx
	}
	return context.WithValue(ctx, taskIDKey{}, id)
}

// TaskIDFrom 取当前调用所属的任务 id；不在任务上下文里时返回 0。
func TaskIDFrom(ctx context.Context) int64 {
	if ctx == nil {
		return 0
	}
	if v, ok := ctx.Value(taskIDKey{}).(int64); ok {
		return v
	}
	return 0
}
