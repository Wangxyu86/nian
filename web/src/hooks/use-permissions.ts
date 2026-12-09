"use client";

import { useEffect, useState } from "react";

import { api } from "@/lib/api";

// 当前登录用户的权限集合（来自 /api/rbac/me）。用于按权限隐藏 nav / 按钮。
// 模块级缓存：整个会话只拉一次。
//
// error 的语义很重要：接口失败 ≠ 用户没有任何权限。早期实现把失败也当成空集合，
// 结果是「后端一时不可用 → 侧边栏所有带权限映射的菜单被过滤 → 用户看到一根空导航条，
// 连返回仪表盘都点不到」。现在把失败单独标出来，导航层据此回退到「不过滤」。
let cached: Set<string> | null = null;
let inflight: Promise<Set<string>> | null = null;
let loadFailed = false;

async function fetchPerms(): Promise<Set<string>> {
  if (cached) return cached;
  if (!inflight) {
    inflight = api
      .rbacMe()
      .then((me) => {
        cached = new Set(me.permissions ?? []);
        return cached;
      })
      .catch(() => {
        loadFailed = true;
        return new Set<string>();
      })
      .finally(() => {
        inflight = null;
      });
  }
  return inflight;
}

export function usePermissions() {
  const [perms, setPerms] = useState<Set<string>>(cached ?? new Set());
  const [ready, setReady] = useState(cached !== null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let alive = true;
    void fetchPerms().then((p) => {
      if (alive) {
        setPerms(p);
        setReady(true);
        setFailed(loadFailed);
      }
    });
    return () => {
      alive = false;
    };
  }, []);

  return {
    ready,
    failed,
    permissions: perms,
    has: (p: string) => perms.has(p),
  };
}
