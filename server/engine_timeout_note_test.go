package server

import (
	"errors"
	"strings"
	"testing"
)

// settleNote 是任务超时收尾时写给操作者的停机说明。三种情形必须能区分开，
// 否则操作者只看到 timeout 而不知道是「目标其实都达成了」还是「终局判定自己挂了」。
func TestSettleNoteDistinguishesOutcomes(t *testing.T) {
	met := settleNote(1800, true, nil)
	if !strings.Contains(met, "timeout_seconds=1800") || !strings.Contains(met, "均已达成") {
		t.Fatalf("met 情形文案不对: %q", met)
	}

	failed := settleNote(600, false, errors.New("context deadline exceeded"))
	if !strings.Contains(failed, "终局判定未能完成") ||
		!strings.Contains(failed, "context deadline exceeded") ||
		!strings.Contains(failed, "timeout_seconds=600") {
		t.Fatalf("终局出错情形文案不对: %q", failed)
	}
	if strings.Contains(failed, "仍有目标未达成") {
		t.Fatalf("终局出错时不该同时声称目标未达成: %q", failed)
	}

	open := settleNote(0, false, nil)
	if !strings.Contains(open, "仍有目标未达成") || !strings.Contains(open, "继续运行") {
		t.Fatalf("未达成情形文案不对: %q", open)
	}
	if strings.Contains(open, "timeout_seconds=") {
		t.Fatalf("无超时上限时不该出现 timeout_seconds: %q", open)
	}
}