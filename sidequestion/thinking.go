// thinking.go：摘要类调用该带什么思考开关。
//
// 上游 norma 有 ThinkingAware 接口可以问 provider「你配的是什么」。二开版的
// provider 配置里只有 Config.ThinkingType 一个字段，没有暴露查询接口，所以
// 这里统一返回空串 —— 也就是「不发送该字段」。
//
// 这不是偷懒，是有意的安全默认：部分模型（MiniMax-M3.1-Flash 一类）强制
// adaptive thinking，收到 thinking.type="disabled" 会直接回 HTTP 400。不发送
// 这个字段对所有模型都能工作，代价只是摘要调用可能多花一些推理 token ——
// 摘要调用本身很少、且带 2048 的输出上限，可以接受。
package sidequestion

import "antifox/engine/llm"

func summarizeThinking(p llm.Provider) string { return "" }
