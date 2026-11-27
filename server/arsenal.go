package server

import (
	"os"
	"path/filepath"
)

// arsenalRoot 返回安全数据目录（字典 / payload / CVE 笔记）。
//
// 存在才返回，不存在返回空串 —— worker 侧据此决定要不要把 arsenal 工具
// 放进工具列表。宁可"没有这个工具"，也不要让模型看到一个一调就报错的工具：
// 后者会白烧两三轮 token 才发现这条路走不通。
//
// 目录约定：<data>/arsenal/{dict,payload,vuln}，与知识库（knowledge）分开，
// 因为这些内容不进向量检索、也不该被 embedding 计费 —— 它们是大文件，
// 按需读取就行。
func (s *Server) arsenalRoot() string {
	if s.dataDir == "" {
		return ""
	}
	root := filepath.Join(s.dataDir, "arsenal")
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		return ""
	}
	return root
}
