"use client";

// 统计卡：仪表盘 / 用量页共用。
//
// 之前的统计卡是就地写的五份 Card + 一堆 text-[10px]，问题是：
//   · 标签 10px、副行 10px，1080p 下已经接近不可读；
//   · 每张卡的图标、数字、副行对齐方式各写一遍，视觉层次不稳定。
// 统一到一处后，字号走 11/12/28 三档，图标带语义底色，主值与副行固定对齐。

import type { LucideIcon } from "lucide-react";
import type { ReactNode } from "react";

import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { cn } from "@/lib/utils";

export type StatTone = "blue" | "violet" | "emerald" | "amber" | "red" | "slate" | "cyan";

const TONE: Record<StatTone, { chip: string; icon: string }> = {
  blue: { chip: "bg-blue-500/10", icon: "text-blue-500" },
  violet: { chip: "bg-violet-500/10", icon: "text-violet-500" },
  emerald: { chip: "bg-emerald-500/10", icon: "text-emerald-500" },
  amber: { chip: "bg-amber-500/10", icon: "text-amber-500" },
  red: { chip: "bg-red-500/10", icon: "text-red-500" },
  slate: { chip: "bg-slate-500/10", icon: "text-slate-500" },
  cyan: { chip: "bg-cyan-500/10", icon: "text-cyan-500" },
};

export interface StatCardProps {
  icon: LucideIcon;
  label: string;
  value: ReactNode;
  suffix?: ReactNode;
  hint?: ReactNode;
  tone?: StatTone;
  className?: string;
}

export function StatCard({ icon: Icon, label, value, suffix, hint, tone = "blue", className }: StatCardProps) {
  const t = TONE[tone];
  return (
    <Card className={cn("gap-2 py-4", className)}>
      <CardHeader className="px-4 pb-0">
        <div className="flex items-center gap-2">
          <span className={cn("flex size-7 shrink-0 items-center justify-center rounded-md", t.chip)}>
            <Icon className={cn("size-3.5", t.icon)} />
          </span>
          <span className="truncate text-xs font-medium text-muted-foreground">{label}</span>
        </div>
        <div className="mt-1 flex items-baseline gap-1.5">
          <span className="text-[28px] leading-none font-semibold tabular-nums tracking-tight">{value}</span>
          {suffix && <span className="text-xs text-muted-foreground">{suffix}</span>}
        </div>
      </CardHeader>
      {hint && (
        <CardContent className="px-4 text-[11px] leading-relaxed text-muted-foreground">
          {hint}
        </CardContent>
      )}
    </Card>
  );
}