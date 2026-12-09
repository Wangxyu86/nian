"use client";

// 通知中心：把「任务收尾 / 待审批 / 版本可更新」三类需要人看一眼的事件聚合到一个铃铛里。
//
// 数据源全部复用现有只读接口，不新增后端调用面：
//   GET /api/tasks              → 完成 / 阻塞 / 失败 的任务
//   GET /api/intercept/pending  → 等待人工批准的拦截项
//   GET /api/update/check       → GitHub 是否有新版本
//
// 已读状态存在 localStorage（按事件 id 去重），因此刷新页面不会把看过的事件再标红，
// 也不需要后端加一张通知表。事件 id 里带状态/版本，同一任务再次阻塞会重新提醒。

import * as React from "react";
import Link from "next/link";

import { Bell, Check, CircleAlert, ClipboardCheck, Megaphone, PackageCheck, Target } from "lucide-react";
import { useTranslation } from "react-i18next";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { ScrollArea } from "@/components/ui/scroll-area";
import { api } from "@/lib/api";
import type { Task } from "@/lib/types";
import { cn } from "@/lib/utils";

const SEEN_KEY = "nian-notif-seen";
const MAX_SEEN = 300;

type NotifKind = "task_done" | "task_blocked" | "task_failed" | "approval" | "update";

interface NotifItem {
  id: string;
  kind: NotifKind;
  title: string;
  detail: string;
  href: string;
  at: number; // unix 秒；无时间的排最后
}

function loadSeen(): Set<string> {
  if (typeof window === "undefined") return new Set();
  try {
    const raw = window.localStorage.getItem(SEEN_KEY);
    const arr = raw ? (JSON.parse(raw) as unknown) : [];
    return new Set(Array.isArray(arr) ? arr.filter((x): x is string => typeof x === "string") : []);
  } catch {
    return new Set();
  }
}

function saveSeen(seen: Set<string>): void {
  if (typeof window === "undefined") return;
  try {
    const arr = [...seen].slice(-MAX_SEEN);
    window.localStorage.setItem(SEEN_KEY, JSON.stringify(arr));
  } catch {
    /* 隐私模式下写不了 storage，忽略 */
  }
}

function taskStatusKind(status: Task["status"]): NotifKind | null {
  if (status === "done") return "task_done";
  if (status === "blocked") return "task_blocked";
  // timeout = 引擎超时收尾，和 failed 一样需要人看一眼：任务没跑完就停了。
  if (status === "failed" || status === "timeout") return "task_failed";
  return null;
}

function taskLabel(task: Task): string {
  return task.name?.trim() || `#${task.id} · ${task.description || task.goal || ""}`;
}

// 审批项的目标：从 tool_input 里挑第一个看起来像目标/命令的字段，只用于展示。
function firstString(input: Record<string, unknown> | undefined, keys: string[]): string {
  if (!input) return "";
  for (const key of keys) {
    const hit = input[key];
    if (typeof hit === "string" && hit.trim()) return hit.trim();
    if (Array.isArray(hit) && hit.length > 0) {
      const first = hit.find((v) => typeof v === "string" && v.trim());
      if (typeof first === "string") return first.trim();
    }
  }
  return "";
}

export function NotificationsBell() {
  const { t } = useTranslation();
  const [items, setItems] = React.useState<NotifItem[]>([]);
  const [seen, setSeen] = React.useState<Set<string>>(() => new Set());
  const [open, setOpen] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);

  React.useEffect(() => {
    setSeen(loadSeen());
  }, []);

  const refresh = React.useCallback(async () => {
    const [tasksRes, pending, update] = await Promise.all([
      api.tasks().catch(() => ({ tasks: [] as Task[], active: "" })),
      api.interceptPending().catch(() => []),
      api.updateCheck().catch(() => null),
    ]);

    const out: NotifItem[] = [];

    for (const task of tasksRes.tasks) {
      const kind = taskStatusKind(task.status);
      if (!kind) continue;
      const at = task.completed_unix ?? task.last_activity_unix ?? task.created_unix ?? 0;
      out.push({
        id: `task:${task.id}:${task.status}:${at}`,
        kind,
        title: taskLabel(task),
        detail: task.status_note?.trim() || "",
        href: `/function/tasks/detail?id=${encodeURIComponent(task.id)}`,
        at,
      });
    }

    for (const p of pending) {
      const target = firstString(p.tool_input, ["target", "targets", "url", "host", "hostname", "command", "cmd"]);
      out.push({
        id: `approval:${p.id}`,
        kind: "approval",
        title: p.tool_name || t("notification.approvalUnknown", { defaultValue: "待审批操作" }),
        detail: [p.agent_name, target].filter(Boolean).join(" · "),
        href: "/system/intercept/approvals",
        at: 0,
      });
    }

    if (update?.has_update && update.latest) {
      out.push({
        id: `update:${update.latest}`,
        kind: "update",
        title: t("notification.updateAvailable", { defaultValue: "新版本可用" }),
        detail: `${update.current} → ${update.latest}`,
        href: "/system/settings",
        at: 0,
      });
    }

    // 有时间的事件在前并按时间倒序；无时间的（审批 / 更新）置顶提醒。
    out.sort((a, b) => {
      if (a.at && b.at) return b.at - a.at;
      if (a.at && !b.at) return 1;
      if (!a.at && b.at) return -1;
      return 0;
    });

    setItems(out.slice(0, 60));
    setLoaded(true);
  }, [t]);

  React.useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => void refresh(), 30_000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  const unread = React.useMemo(() => items.filter((it) => !seen.has(it.id)), [items, seen]);

  const markAllRead = () => {
    const next = new Set(seen);
    for (const it of items) next.add(it.id);
    setSeen(next);
    saveSeen(next);
  };

  const markRead = (id: string) => {
    const next = new Set(seen);
    next.add(id);
    setSeen(next);
    saveSeen(next);
  };

  const iconFor = (kind: NotifKind) => {
    switch (kind) {
      case "task_done":
        return <Check className="size-3.5 text-emerald-500" />;
      case "task_blocked":
        return <CircleAlert className="size-3.5 text-amber-500" />;
      case "task_failed":
        return <CircleAlert className="size-3.5 text-red-500" />;
      case "approval":
        return <ClipboardCheck className="size-3.5 text-cyan-500" />;
      default:
        return <PackageCheck className="size-3.5 text-blue-500" />;
    }
  };

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <Button variant="ghost" size="icon" className="relative size-8" aria-label={t("notification.title", { defaultValue: "通知" })}>
          <Bell className="size-4" />
          {unread.length > 0 && (
            <span className="absolute -right-0.5 -top-0.5 flex h-4 min-w-4 items-center justify-center rounded-full bg-red-500 px-1 text-[10px] font-semibold leading-none text-white">
              {unread.length > 99 ? "99+" : unread.length}
            </span>
          )}
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-[340px] p-0">
        <div className="flex items-center justify-between border-b px-3 py-2">
          <div className="flex items-center gap-1.5 text-sm font-semibold">
            <Megaphone className="size-3.5 text-muted-foreground" />
            {t("notification.title", { defaultValue: "通知" })}
            {unread.length > 0 && (
              <Badge variant="secondary" className="px-1.5 py-0 text-[10px]">
                {unread.length}
              </Badge>
            )}
          </div>
          <Button
            variant="ghost"
            size="sm"
            className="h-6 px-2 text-[11px] text-muted-foreground"
            onClick={markAllRead}
            disabled={unread.length === 0}
          >
            {t("notification.markAllRead", { defaultValue: "全部已读" })}
          </Button>
        </div>

        <ScrollArea className="max-h-[360px]">
          {!loaded ? (
            <div className="px-3 py-8 text-center text-xs text-muted-foreground">
              {t("common.loading", { defaultValue: "加载中…" })}
            </div>
          ) : items.length === 0 ? (
            <div className="flex flex-col items-center gap-2 px-3 py-10 text-center text-xs text-muted-foreground">
              <Target className="size-5 opacity-40" />
              {t("notification.empty", { defaultValue: "暂无通知" })}
            </div>
          ) : (
            <ul className="divide-y">
              {items.map((it) => {
                const isUnread = !seen.has(it.id);
                return (
                  <li key={it.id}>
                    <Link
                      href={it.href}
                      prefetch={false}
                      onClick={() => {
                        markRead(it.id);
                        setOpen(false);
                      }}
                      className={cn(
                        "flex gap-2 px-3 py-2.5 transition-colors hover:bg-muted/50",
                        isUnread && "bg-blue-500/[0.04]",
                      )}
                    >
                      <span className="mt-0.5 shrink-0">{iconFor(it.kind)}</span>
                      <span className="min-w-0 flex-1">
                        <span className="flex items-center gap-1.5">
                          <span className={cn("truncate text-xs", isUnread && "font-medium")}>{it.title}</span>
                          {isUnread && <span className="size-1.5 shrink-0 rounded-full bg-blue-500" />}
                        </span>
                        {it.detail && (
                          <span className="mt-0.5 line-clamp-2 block text-[11px] leading-relaxed text-muted-foreground">
                            {it.detail}
                          </span>
                        )}
                      </span>
                    </Link>
                  </li>
                );
              })}
            </ul>
          )}
        </ScrollArea>
      </PopoverContent>
    </Popover>
  );
}