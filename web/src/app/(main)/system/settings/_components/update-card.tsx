"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  CheckCircle2Icon,
  DownloadIcon,
  KeyRoundIcon,
  Loader2Icon,
  RefreshCwIcon,
  RotateCcwIcon,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import type { UpdateCheck, UpdateProgress } from "@/lib/types";

function humanSize(n?: number): string {
  if (!n || n <= 0) return "";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export function UpdateCard() {
  const { t } = useTranslation();
  const [info, setInfo] = React.useState<UpdateCheck | null>(null);
  const [checking, setChecking] = React.useState(true);
  const [progress, setProgress] = React.useState<UpdateProgress | null>(null);
  const [busy, setBusy] = React.useState(false); // apply/rollback in flight
  const [restarting, setRestarting] = React.useState(false);
  const esRef = React.useRef<EventSource | null>(null);

  // 更新地址与自动检查（服务端存 settings 表，管理员可改）
  const [sourceInput, setSourceInput] = React.useState("");
  const [autoCheck, setAutoCheck] = React.useState(true);
  const [intervalH, setIntervalH] = React.useState(6);
  const [savingCfg, setSavingCfg] = React.useState(false);
  // GitHub 只读令牌：私有仓库的 API 匿名访问一律 404，必须带令牌才能检查/下载。
  const [tokenInput, setTokenInput] = React.useState("");
  const [savingToken, setSavingToken] = React.useState(false);

  const check = React.useCallback(
    async (force: boolean) => {
      setChecking(true);
      try {
        const r = await api.updateCheck(force);
        setInfo(r);
        if (force) {
          if (r.error) toast.error(t("update.checkFailed", { msg: r.error }));
          else if (r.has_update) toast.success(t("update.foundNew", { version: r.latest }));
          else if (r.comparable) toast.success(t("update.upToDate"));
        }
      } catch (e) {
        if (force) toast.error(t("update.checkFailed", { msg: (e as Error).message }));
      } finally {
        setChecking(false);
      }
    },
    [t],
  );

  React.useEffect(() => {
    check(false);
    return () => esRef.current?.close();
  }, [check]);

  // 服务端返回时把配置同步进控件；自定义地址为空表示「用内置默认」
  const infoRepo = info?.repo_custom ? info?.repo ?? "" : "";
  React.useEffect(() => {
    setSourceInput(infoRepo);
  }, [infoRepo]);
  React.useEffect(() => {
    if (info?.auto_check !== undefined) setAutoCheck(!!info.auto_check);
    if (info?.check_interval_h) setIntervalH(info.check_interval_h);
  }, [info?.auto_check, info?.check_interval_h]);

  async function saveSource() {
    setSavingCfg(true);
    try {
      const r = await api.updateConfig({ source: sourceInput.trim() });
      setInfo((prev) => (prev ? { ...prev, ...r } : prev));
      toast.success(t("update.sourceSaved", { repo: r.repo }));
      check(true); // 立刻按新地址查一次
    } catch (e) {
      toast.error(t("update.sourceSaveFailed", { msg: (e as Error).message }));
    } finally {
      setSavingCfg(false);
    }
  }

  async function saveAutoCheck(on: boolean) {
    setAutoCheck(on);
    try {
      const r = await api.updateConfig({ auto_check: on });
      setInfo((prev) => (prev ? { ...prev, ...r } : prev));
      toast.success(on ? t("update.autoCheckOn") : t("update.autoCheckOff"));
    } catch (e) {
      setAutoCheck(!on);
      toast.error(t("update.saveFailed", { msg: (e as Error).message }));
    }
  }

  async function saveInterval(next: number) {
    const h = Math.min(168, Math.max(1, Math.round(next) || 6));
    setIntervalH(h);
    try {
      const r = await api.updateConfig({ interval_hours: h });
      setInfo((prev) => (prev ? { ...prev, ...r } : prev));
      toast.success(t("update.intervalSaved", { h }));
    } catch (e) {
      toast.error(t("update.saveFailed", { msg: (e as Error).message }));
    }
  }

  // 保存令牌；传空串表示清除。
  async function saveToken(next: string) {
    setSavingToken(true);
    try {
      const r = await api.updateConfig({ token: next });
      setInfo((prev) => (prev ? { ...prev, ...r } : prev));
      setTokenInput("");
      toast.success(next ? t("update.tokenSaved") : t("update.tokenCleared"));
      check(true); // 令牌变了立刻重查一次，让人马上看到结果
    } catch (e) {
      toast.error(t("update.saveFailed", { msg: (e as Error).message }));
    } finally {
      setSavingToken(false);
    }
  }

  // Poll /api/health until the reported version changes (the swap completed), then reload.
  const waitForRestart = React.useCallback(
    async (prevVersion: string) => {
      setRestarting(true);
      const deadline = Date.now() + 120000;
      while (Date.now() < deadline) {
        await sleep(2000);
        try {
          const r = await fetch("/api/health", { cache: "no-store" });
          if (r.ok) {
            const j = (await r.json()) as { version?: string };
            if (j.version && j.version !== prevVersion) {
              toast.success(t("update.updated", { version: j.version }));
              await sleep(1200);
              window.location.reload();
              return;
            }
          }
        } catch {
          /* server down mid-restart — keep polling */
        }
      }
      setRestarting(false);
      toast.error(t("update.restartTimeout"));
    },
    [t],
  );

  function openStream(prevVersion: string) {
    esRef.current?.close();
    const es = new EventSource(api.updateStreamUrl());
    esRef.current = es;
    es.onmessage = (ev) => {
      let p: UpdateProgress;
      try {
        p = JSON.parse(ev.data);
      } catch {
        return;
      }
      setProgress(p);
      if (p.phase === "staged") {
        es.close();
        waitForRestart(prevVersion); // server exits ~1.5s after staging
      } else if (p.phase === "failed") {
        es.close();
        setBusy(false);
        toast.error(t("update.failed", { msg: p.error || p.message }));
      }
    };
    es.onerror = () => {
      // Benign once staged (the server is restarting). Otherwise EventSource auto-retries.
    };
  }

  async function doApply() {
    if (!info?.latest) return;
    setBusy(true);
    setProgress({ phase: "downloading", percent: 0, message: t("update.starting") });
    try {
      await api.updateApply();
      openStream(info.current);
    } catch (e) {
      setBusy(false);
      setProgress(null);
      toast.error(t("update.startFailed", { msg: (e as Error).message }));
    }
  }

  async function doRollback() {
    if (!window.confirm(t("update.rollbackConfirm"))) return;
    setBusy(true);
    try {
      const prev = info?.current ?? "";
      await api.updateRollback();
      toast.success(t("update.rollingBack"));
      waitForRestart(prev);
    } catch (e) {
      setBusy(false);
      toast.error(t("update.rollbackFailed", { msg: (e as Error).message }));
    }
  }

  const isDocker = info?.mode === "docker";
  const devBuild = info && !info.comparable;
  const pct = progress && progress.percent >= 0 ? progress.percent : null;

  return (
    <Card className="max-w-2xl lg:max-w-none">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <DownloadIcon className="size-4" />
          {t("update.title")}
        </CardTitle>
        <CardDescription>{t("update.subtitle")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {/* 版本行 */}
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-sm">
          <span className="text-muted-foreground">{t("update.current")}</span>
          <Badge variant="secondary" className="font-mono">{info?.current ?? "…"}</Badge>
          {info?.has_update && info.latest && (
            <>
              <span className="text-muted-foreground">→</span>
              <Badge className="bg-emerald-600 font-mono hover:bg-emerald-600">{info.latest}</Badge>
            </>
          )}
          <Badge variant="outline" className="text-xs">
            {isDocker ? t("update.modeDocker") : t("update.modeBinary")}
          </Badge>
          {info && !info.has_update && info.comparable && !info.error && (
            <span className="inline-flex items-center gap-1 text-xs text-emerald-600">
              <CheckCircle2Icon className="size-3.5" /> {t("update.upToDate")}
            </span>
          )}
        </div>

        {/* 更新地址 + 自动检查 */}
        <div className="rounded-md border px-3 py-3">
          <div className="flex flex-col gap-3">
            <div className="flex flex-col gap-1.5">
              <span className="text-xs font-medium">{t("update.sourceLabel")}</span>
              <div className="flex flex-wrap items-center gap-2">
                <Input
                  className="h-8 min-w-[15rem] flex-1 font-mono text-xs"
                  value={sourceInput}
                  onChange={(e) => setSourceInput(e.target.value)}
                  placeholder={info?.repo_default || "Wangxyu86/nian"}
                  disabled={busy || restarting || savingCfg}
                />
                <Button variant="outline" size="sm" onClick={saveSource} disabled={busy || restarting || savingCfg}>
                  {savingCfg && <Loader2Icon className="animate-spin" />}
                  {t("update.sourceSave")}
                </Button>
              </div>
              <p className="text-[11px] text-muted-foreground">
                {t("update.sourceHint", { def: info?.repo_default || "Wangxyu86/nian" })}
              </p>
            </div>

            {/* 私有仓库令牌：GitHub 对私有仓库的匿名 API 返回 404，界面上会误显示「没有发布版」 */}
            <div className="flex flex-col gap-1.5 border-t pt-3">
              <span className="flex items-center gap-1.5 text-xs font-medium">
                <KeyRoundIcon className="size-3.5 text-muted-foreground" />
                {t("update.tokenLabel")}
                {info?.token_set && (
                  <Badge variant="secondary" className="px-1.5 py-0 font-mono text-[10px]">
                    {info.token_hint || t("update.tokenSet")}
                  </Badge>
                )}
                {info?.token_source && (
                  <Badge variant="outline" className="px-1.5 py-0 text-[10px] font-normal">
                    {t(`update.tokenSource.${info.token_source}`, { defaultValue: info.token_source })}
                  </Badge>
                )}
              </span>
              <div className="flex flex-wrap items-center gap-2">
                <Input
                  type="password"
                  autoComplete="off"
                  className="h-8 min-w-[15rem] flex-1 font-mono text-xs"
                  value={tokenInput}
                  onChange={(e) => setTokenInput(e.target.value)}
                  placeholder={t("update.tokenPlaceholder")}
                  disabled={busy || restarting || savingToken || info?.token_env}
                />
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => saveToken(tokenInput.trim())}
                  disabled={busy || restarting || savingToken || info?.token_env || tokenInput.trim() === ""}
                >
                  {savingToken && <Loader2Icon className="animate-spin" />}
                  {t("update.tokenSave")}
                </Button>
                {info?.token_set && !info?.token_env && (
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => saveToken("")}
                    disabled={busy || restarting || savingToken}
                  >
                    {t("update.tokenClear")}
                  </Button>
                )}
              </div>
              <p className="text-[11px] text-muted-foreground">
                {info?.token_env ? t("update.tokenEnvHint") : t("update.tokenHint")}
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-x-3 gap-y-2 border-t pt-3 text-xs">
              <label className="flex cursor-pointer items-center gap-2">
                <input
                  type="checkbox"
                  className="size-3.5 accent-primary"
                  checked={autoCheck}
                  onChange={(e) => saveAutoCheck(e.target.checked)}
                  disabled={busy || restarting}
                />
                {t("update.autoCheckLabel")}
              </label>
              <span className="text-muted-foreground">{t("update.everyPrefix")}</span>
              <Input
                type="number"
                min={1}
                max={168}
                className="h-7 w-16 text-center text-xs"
                value={intervalH}
                onChange={(e) => setIntervalH(Number(e.target.value) || 1)}
                onBlur={(e) => saveInterval(Number(e.target.value) || 6)}
                disabled={busy || restarting || !autoCheck}
              />
              <span className="text-muted-foreground">{t("update.hoursUnit")}</span>
              <span className="ml-auto text-[11px] text-muted-foreground">
                {info?.last_check_at
                  ? t("update.lastCheck", { t: new Date(info.last_check_at).toLocaleString() })
                  : t("update.neverChecked")}
              </span>
            </div>
          </div>
        </div>

        {/* 上次升级结果 / 回滚提示 */}
        {info?.boot_notice && (
          <div className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-400">
            <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0" />
            <span>{info.boot_notice}</span>
          </div>
        )}

        {/* 检查错误（GitHub 不可达/限流） */}
        {info?.error && (
          <p className="text-xs text-destructive">{t("update.checkFailed", { msg: info.error })}</p>
        )}

        {/* 开发构建：禁用一键更新 */}
        {devBuild && <p className="text-xs text-muted-foreground">{info?.reason || t("update.devBuild")}</p>}

        {/* Docker：提示拉镜像 */}
        {isDocker && info?.has_update && (
          <div className="rounded-md border bg-muted/40 px-3 py-2 text-xs">
            {t("update.dockerHint")}
            <code className="mt-1 block font-mono text-[11px]">docker compose pull &amp;&amp; docker compose up -d</code>
          </div>
        )}

        {/* 有新版本：changelog + 大小 */}
        {info?.has_update && info.notes && (
          <details className="rounded-md border px-3 py-2 text-xs">
            <summary className="cursor-pointer font-medium">
              {t("update.releaseNotes", { version: info.latest })}
              {info.size ? ` · ${humanSize(info.size)}` : ""}
            </summary>
            <pre className="mt-2 max-h-48 overflow-auto whitespace-pre-wrap break-words font-sans text-muted-foreground">
              {info.notes}
            </pre>
          </details>
        )}

        {/* 进度条 */}
        {(busy || restarting) && (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs text-muted-foreground">
              <span className="inline-flex items-center gap-1.5">
                <Loader2Icon className="size-3.5 animate-spin" />
                {restarting ? t("update.restarting") : progress?.message || t("update.working")}
              </span>
              {pct !== null && <span className="tabular-nums">{pct}%</span>}
            </div>
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
              <div
                className="h-full rounded-full bg-primary transition-all"
                style={{ width: pct !== null ? `${pct}%` : restarting ? "100%" : "40%" }}
              />
            </div>
          </div>
        )}

        {/* 操作按钮 */}
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => check(true)} disabled={checking || busy || restarting}>
            {checking ? <Loader2Icon className="animate-spin" /> : <RefreshCwIcon />}
            {t("update.checkNow")}
          </Button>
          <Button
            size="sm"
            onClick={doApply}
            disabled={busy || restarting || checking || !info?.has_update || !info?.asset_available || isDocker || !!devBuild}
          >
            {busy && !restarting ? <Loader2Icon className="animate-spin" /> : <DownloadIcon />}
            {t("update.applyNow")}
          </Button>
          {info?.has_backup && (
            <Button variant="ghost" size="sm" onClick={doRollback} disabled={busy || restarting}>
              <RotateCcwIcon /> {t("update.rollback")}
            </Button>
          )}
        </div>

        <p className="text-xs text-muted-foreground">{t("update.supervisorHint")}</p>
      </CardContent>
    </Card>
  );
}
