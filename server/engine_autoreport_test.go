package server

import (
	"testing"
	"time"
)

// 自动出报告是「任务进入终态后无人值守也要产出交付物」的唯一入口：
// 注入的回调必须被带着任务 id 调用到，否则任务跑完就只有一屏 activity、没有报告。
func TestTriggerAutoReportCallsInjectedCallback(t *testing.T) {
	e := NewEngine(&Manager{})
	e.autoReportDelay = 5 * time.Millisecond
	got := make(chan string, 1)
	e.SetAutoReport(func(taskID string) { got <- taskID })
	e.triggerAutoReport("87")
	select {
	case id := <-got:
		if id != "87" {
			t.Fatalf("回调收到的任务 id = %q，想要 87", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("注入的自动报告回调没有被调用")
	}
}

// 没有注入回调（单测、精简构造）时不能 panic，也不能阻塞调用方。
func TestTriggerAutoReportNilIsNoop(t *testing.T) {
	e := NewEngine(&Manager{})
	e.triggerAutoReport("87")
}
