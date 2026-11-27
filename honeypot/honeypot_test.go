package honeypot

import "testing"

// TestSignatureLibraryLoaded 守住"签名库必须真的被加载"这件事。
// 上游出过这个 bug：签名解析逻辑写好了，但没有任何启动路径调用它，
// 于是 Classify 永远返回 clean —— 蜜罐识别静默失效，测试也全绿。
func TestSignatureLibraryLoaded(t *testing.T) {
	if !Healthy() {
		t.Fatalf("签名库未就绪: loadErr=%v metas=%d", loadErr, len(metas))
	}
	if n := Count(); n < 10 {
		t.Fatalf("签名数量异常偏少: %d", n)
	}
}

func TestClassifyCowrieTitleIsSuspected(t *testing.T) {
	r := Classify(Asset{PageTitle: "Cowrie SSH Honeypot"})
	if r.Verdict != VerdictSuspected {
		t.Fatalf("Cowrie 标题应判 suspected，得到 %s（score=%d）", r.Verdict, r.Score)
	}
	if !r.ShouldAvoid() {
		t.Fatal("suspected 时 ShouldAvoid 应为 true")
	}
	if r.Evidence == "" {
		t.Fatal("命中时应有可读依据")
	}
}

func TestClassifySingleWeakSignal(t *testing.T) {
	// 泛化签名权重 55，单条命中只应降级到 weak，不能直接判成蜜罐。
	r := Classify(Asset{PageTitle: "如何识别 honeypot"})
	if r.Verdict != VerdictWeak {
		t.Fatalf("单条低权重命中应判 weak，得到 %s（score=%d）", r.Verdict, r.Score)
	}
	if r.ShouldAvoid() {
		t.Fatal("weak 不应要求回避")
	}
}

func TestClassifyCleanOnRealSite(t *testing.T) {
	r := Classify(Asset{
		URL:          "https://www.example.com/",
		Host:         "www.example.com",
		PageTitle:    "Example Domain",
		Server:       "nginx",
		Technologies: []string{"nginx", "PHP"},
	})
	if r.Verdict != VerdictClean {
		t.Fatalf("正常站点应判 clean，得到 %s hits=%+v", r.Verdict, r.Hits)
	}
}

func TestClassifyEmptyAssetDoesNotPanic(t *testing.T) {
	r := Classify(Asset{})
	if r.Verdict != VerdictClean {
		t.Fatalf("空资产应判 clean，得到 %s", r.Verdict)
	}
}

// TestIndependentSignalAccounting 同一框架多条签名只算一个信号源：
// 否则一个框架写三条签名就会自动升级成 suspected，那是签名库写法问题。
func TestIndependentSignalAccounting(t *testing.T) {
	r := Classify(Asset{
		PageTitle: "HFish",
		URL:       "http://1.2.3.4/hfish/",
	})
	names := independentNames(r.Hits)
	if len(names) != 1 {
		t.Fatalf("HFish 的两条命中应只算一个信号源，得到 %v", names)
	}
	if r.Verdict != VerdictSuspected {
		t.Fatalf("单条高权重(≥80)仍应判 suspected，得到 %s", r.Verdict)
	}
}
