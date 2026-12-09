"use client";

// 用量与成本：把散在仪表盘角落的 token 数字集中成一张可以按时间窗、按 LLM 配置
// 查看的账页。
//
// 数据全部来自只读接口，不新增后端：
//   GET /api/tokens/daily?days=N        全平台按日（任务侧）
//   GET /api/tokens/conversations       会话侧逐条汇总
//   GET /api/tasks                       任务列表（取 tokens 快照做 Top 明细）
//   GET /api/llm/profiles                LLM 配置名（用于分组）
//
// 口径：input 已包含缓存命中，所以「未命中输入 = input - cacheRead」，
// 三段（未命中 + 缓存 + 输出）互不重叠，加起来就是总量的可解释拆分。

import * as React from "react";
import { ArrowUpRightIcon, CoinsIcon, DatabaseIcon, GaugeIcon, RefreshCwIcon, ZapIcon } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";

import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@/components/ui/chart";
import { StatCard } from "@/components/stat-card";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import type { DailyTokenBucket, LLMProfile, Task } from "@/lib/types";
import { cn } from "@/lib/utils";

const trendConfig = {
  inputMiss: { label: "Input (uncached)", color: "hsl(217 91% 60%)" },
  cacheRead: { label: "Cache hit", color: "hsl(160 60% 45%)" },
  output: { label: "Output", color: "hsl(263 70% 60%)" },
} satisfies ChartConfig;

const RANGES = [7, 30, 90, 180, 365] as const;

function fmtTokens(n: number): string {
  if (n >= 1_000_000_000) return (n / 1_000_000_000).toFixed(2) + "B";
  if (n >= 1_000_000) return (n / 1_000_000).toFixed(1) + "M";
  if (n >= 1000) return (n / 1000).toFixed(1) + "k";
  return String(n);
}

interface ProfileBucket {
  key: string;
  label: string;
  input: number;
  output: number;
  cacheRead: number;
}

export default function UsagePage() {
  const { t } = useTranslation();
  const [days, setDays] = React.useState<(typeof RANGES)[number]>(30);
  const [loading, setLoading] = React.useState(true);
  const [daily, setDaily] = React.useState<DailyTokenBucket[]>([]);
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [conv, setConv] = React.useState<{ llm_profile_id: number | null; created_at: string; input_tokens: number; output_tokens: number; cache_read_tokens: number }[]>([]);

  const load = React.useCallback(async (range: number) => {
    setLoading(true);
    try {
      const [d, ts, ps, cs] = await Promise.all([
        api.tokenDaily(range).catch(() => [] as DailyTokenBucket[]),
        api.tasks().catch(() => ({ tasks: [] as Task[], active: "" })),
        api.llmProfiles().catch(() => [] as LLMProfile[]),
        api.conversationTokens().catch(() => []),
      ]);
      setDaily(d);
      setTasks(ts.tasks);
      setProfiles(ps);
      setConv(cs);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load(days);
  }, [days, load]);

  const profileName = React.useCallback(
    (id: number | null | undefined): string => {
      if (id == null) return t("usage.defaultProfile", { defaultValue: "默认配置" });
      const hit = profiles.find((p) => String(p.id) === String(id));
      return hit?.name || `#${id}`;
    },
    [profiles, t],
  );

  const totals = React.useMemo(() => {
    let input = 0;
    let output = 0;
    let cacheRead = 0;
    for (const b of daily) {
      input += b.input_tokens;
      output += b.output_tokens;
      cacheRead += b.cache_read_tokens;
    }
    let convInput = 0;
    let convOutput = 0;
    for (const c of conv) {
      convInput += c.input_tokens;
      convOutput += c.output_tokens;
    }
    return { input, output, cacheRead, convInput, convOutput };
  }, [daily, conv]);

  const chartData = React.useMemo(
    () =>
      daily.map((b) => ({
        date: b.date.slice(5),
        inputMiss: Math.max(0, b.input_tokens - b.cache_read_tokens),
        cacheRead: b.cache_read_tokens,
        output: b.output_tokens,
      })),
    [daily],
  );

  const perProfile = React.useMemo(() => {
    const map = new Map<number | null, ProfileBucket>();
    const get = (key: number | null): ProfileBucket => {
      const found = map.get(key);
      if (found) return found;
      const fresh: ProfileBucket = { key: String(key ?? "default"), label: profileName(key), input: 0, output: 0, cacheRead: 0 };
      map.set(key, fresh);
      return fresh;
    };
    for (const task of tasks) {
      const b = get(task.llm_profile_id ?? null);
      b.input += task.tokens?.input_tokens ?? 0;
      b.output += task.tokens?.output_tokens ?? 0;
      b.cacheRead += task.tokens?.cache_read_tokens ?? 0;
    }
    for (const c of conv) {
      const b = get(c.llm_profile_id ?? null);
      b.input += c.input_tokens;
      b.output += c.output_tokens;
      b.cacheRead += c.cache_read_tokens;
    }
    return [...map.values()].sort((a, b) => b.input + b.output - (a.input + a.output));
  }, [tasks, conv, profileName]);

  const topTasks = React.useMemo(
    () =>
      [...tasks]
        .filter((task) => (task.tokens?.input_tokens ?? 0) + (task.tokens?.output_tokens ?? 0) > 0)
        .sort(
          (a, b) =>
            (b.tokens?.input_tokens ?? 0) + (b.tokens?.output_tokens ?? 0) - ((a.tokens?.input_tokens ?? 0) + (a.tokens?.output_tokens ?? 0)),
        )
        .slice(0, 8),
    [tasks],
  );

  const totalAll = totals.input + totals.output + totals.convInput + totals.convOutput;
  const hitRate = totals.input > 0 ? Math.round((totals.cacheRead / totals.input) * 100) : 0;

  return (
    <div className="flex flex-1 flex-col gap-4 pb-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight">{t("usage.title", { defaultValue: "用量与成本" })}</h1>
          <p className="text-xs text-muted-foreground">
            {t("usage.subtitle", { defaultValue: "按时间窗查看任务与会话的 token 消耗；缓存命中率越高，同样预算能跑更多轮。" })}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <div className="flex gap-0.5 rounded-md border bg-muted/30 p-0.5">
            {RANGES.map((r) => (
              <button
                key={r}
                type="button"
                onClick={() => setDays(r)}
                className={cn(
                  "rounded px-2.5 py-1 text-[11px] font-medium transition-colors",
                  days === r ? "bg-background text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground",
                )}
              >
                {t(`usage.range.d${r}`, { defaultValue: `${r} 天` })}
              </button>
            ))}
          </div>
          <Button variant="outline" size="sm" onClick={() => void load(days)} disabled={loading}>
            <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} />
            {t("common.refresh", { defaultValue: "刷新" })}
          </Button>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatCard
          icon={CoinsIcon}
          label={t("usage.stat.total", { defaultValue: "总消耗" })}
          value={fmtTokens(totalAll)}
          tone="amber"
          hint={t("usage.stat.totalHint", { defaultValue: "任务 {{task}} · 会话 {{conv}}", task: fmtTokens(totals.input + totals.output), conv: fmtTokens(totals.convInput + totals.convOutput) })}
        />
        <StatCard
          icon={ArrowUpRightIcon}
          label={t("usage.stat.input", { defaultValue: "输入 token" })}
          value={fmtTokens(totals.input + totals.convInput)}
          tone="blue"
          hint={t("usage.stat.inputHint", { defaultValue: "含缓存命中 {{cache}}", cache: fmtTokens(totals.cacheRead) })}
        />
        <StatCard
          icon={ZapIcon}
          label={t("usage.stat.output", { defaultValue: "输出 token" })}
          value={fmtTokens(totals.output + totals.convOutput)}
          tone="violet"
          hint={t("usage.stat.outputHint", { defaultValue: "模型生成部分" })}
        />
        <StatCard
          icon={GaugeIcon}
          label={t("usage.stat.hitRate", { defaultValue: "缓存命中率" })}
          value={`${hitRate}%`}
          tone={hitRate >= 50 ? "emerald" : "red"}
          hint={t("usage.stat.hitRateHint", { defaultValue: "命中越高，成本越低" })}
        />
      </div>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center gap-1.5 text-sm">
            <DatabaseIcon className="size-3.5 text-muted-foreground" />
            {t("usage.trend", { defaultValue: "每日用量" })}
            <span className="ml-1 text-[11px] font-normal text-muted-foreground">
              {t("usage.trendHint", { defaultValue: "任务侧按日聚合；会话用量计入上方总量" })}
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="flex h-[220px] items-center justify-center text-xs text-muted-foreground">
              {t("common.loading")}
            </div>
          ) : chartData.length === 0 ? (
            <div className="flex h-[220px] items-center justify-center rounded-lg border bg-muted/10 text-xs text-muted-foreground">
              {t("usage.empty", { defaultValue: "所选时间窗内没有用量记录" })}
            </div>
          ) : (
            <ChartContainer config={trendConfig} className="h-[220px] w-full">
              <BarChart data={chartData} margin={{ top: 4, right: 4, bottom: 0, left: 0 }} maxBarSize={40}>
                <CartesianGrid vertical={false} />
                <XAxis dataKey="date" tickLine={false} axisLine={false} tick={{ fontSize: 10 }} tickMargin={6} interval="preserveStartEnd" />
                <YAxis tickFormatter={(v) => fmtTokens(Number(v))} tickLine={false} axisLine={false} tick={{ fontSize: 10 }} width={44} />
                <ChartTooltip
                  cursor={false}
                  content={
                    <ChartTooltipContent
                      indicator="line"
                      formatter={(value, name) => (
                        <div className="flex w-full items-center justify-between gap-4">
                          <span>{trendConfig[name as keyof typeof trendConfig]?.label ?? name}</span>
                          <span className="font-mono font-semibold tabular-nums">{fmtTokens(Number(value))}</span>
                        </div>
                      )}
                    />
                  }
                />
                <Bar dataKey="inputMiss" stackId="t" fill="var(--color-inputMiss)" radius={[0, 0, 0, 0]} />
                <Bar dataKey="cacheRead" stackId="t" fill="var(--color-cacheRead)" radius={[0, 0, 0, 0]} />
                <Bar dataKey="output" stackId="t" fill="var(--color-output)" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ChartContainer>
          )}
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">{t("usage.byProfile", { defaultValue: "按 LLM 配置" })}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs">
            {perProfile.length === 0 ? (
              <div className="py-6 text-center text-muted-foreground">{t("usage.empty")}</div>
            ) : (
              <div className="divide-y">
                {perProfile.map((p) => {
                  const sum = p.input + p.output;
                  const pct = totalAll > 0 ? Math.round((sum / totalAll) * 100) : 0;
                  return (
                    <div key={p.key} className="flex items-center gap-2 py-2 first:pt-0 last:pb-0">
                      <span className="min-w-0 flex-1 truncate font-medium">{p.label}</span>
                      <span className="w-24 shrink-0 text-right tabular-nums text-muted-foreground">{fmtTokens(sum)}</span>
                      <div className="h-1.5 w-16 shrink-0 overflow-hidden rounded-full bg-muted">
                        <div className="h-full rounded-full bg-blue-500" style={{ width: `${pct}%` }} />
                      </div>
                      <span className="w-9 shrink-0 text-right tabular-nums text-muted-foreground">{pct}%</span>
                    </div>
                  );
                })}
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">{t("usage.topTasks", { defaultValue: "消耗最多的任务" })}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs">
            {topTasks.length === 0 ? (
              <div className="py-6 text-center text-muted-foreground">{t("usage.empty")}</div>
            ) : (
              <div className="divide-y">
                {topTasks.map((task) => {
                  const sum = (task.tokens?.input_tokens ?? 0) + (task.tokens?.output_tokens ?? 0);
                  return (
                    <a
                      key={task.id}
                      href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`}
                      className="flex items-center gap-2 py-2 first:pt-0 last:pb-0 hover:text-foreground"
                    >
                      <span className="min-w-0 flex-1 truncate">{task.name?.trim() || task.description || `#${task.id}`}</span>
                      <span className="shrink-0 tabular-nums text-muted-foreground">{fmtTokens(sum)}</span>
                    </a>
                  );
                })}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}