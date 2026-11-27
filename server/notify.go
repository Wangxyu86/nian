package server

import "strconv"

// 人为操作 → 引擎的唤醒通道。
//
// 这个文件存在的原因是一个真实的死锁：plannerLoop 是事件驱动的，它 select 等的是
// Task.notify。凡是「人改了什么，然后指望 agent 下一轮能看见」的路径，都必须主动发
// 这个事件；否则两边会互相等 —— 人以为批准了它就会继续，agent 以为批准后会被唤醒，
// 结果任务永久静止（状态还停在 running/created，连 blocked 都不会进）。
//
// 实测过一次：任务 15 提交内网网段范围申请，人工批准后 planner 再没被唤醒，
// 任务静止了 40 分钟。同一类缺口后来又在「换评分标准」「发布知识包」上被发现。
//
// 注意：拦截规则审批（interceptDecide）不走这里 —— 那条路径是同步阻塞等待，
// Interceptor.Decide 通过 pending.resolve 直接放行被卡住的 goroutine，不需要唤醒事件。

// notifyRunningTasks 在全局资料发生变化时，唤醒所有仍在跑的任务。
//
// 用于知识库这类全局资料：它们被注入到每条任务的 system prompt 里，人改完之后
// 正在跑的任务如果不重新规划一轮，就会一直拿着旧清单干到超时。
func (s *Server) notifyRunningTasks() int {
	n := 0
	for _, t := range s.m.List() {
		if s.m.TaskStatus(t.ID) != "running" {
			continue
		}
		if s.engine != nil {
			s.engine.ClearIdle(t.ID)
		}
		t.Notify()
		n++
	}
	return n
}

// notifyTask 唤醒单个任务（任务级资料变化时用，比如换评分标准）。
func (s *Server) notifyTask(taskID int64) bool {
	t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok || t == nil {
		return false
	}
	if s.engine != nil {
		s.engine.ClearIdle(t.ID)
	}
	t.Notify()
	return true
}