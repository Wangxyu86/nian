"use client";

// 授权范围（RoE）审批页。
//
// 为什么要人工确认：agent 只会"申请"新的授权范围，它自己不能激活。这张页面是
// 唯一的批准入口 —— 批准后该单位/网段才会进入 company_scope(status=active)，
// 文本层 Guard 和代理层闸门会同时开始放行。这样"靶标之外不打"就不依赖模型自律，
// 而是依赖人点了一次"批准"。
//
// 文案先用中文常量：平台的默认界面语言是中文，等这一版稳定后再统一接入 i18n。

import * as React from "react";
import {
  CheckIcon,
  HistoryIcon,
  RefreshCwIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import type { ScopeAuditRow, ScopeRequestRow } from "@/lib/types";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip";

const L = {
  title: "授权范围审批",
  subtitle: "Agent 只能提交范围申请，批准后才会对文本层与代理层同时生效。",
  refresh: "刷新",
  pendingSection: (n: number) => `待审批 ${n} 条`,
  historySection: (n: number) => `全部申请（${n}）`,
  auditSection: (n: number) => `最近判定（${n}）`,
  empty: "暂无记录",
  allow: "批准",
  deny: "驳回",
  confirmDeny: "驳回并写明理由",
  cancel: "取消",
  notePlaceholder: "驳回理由 / 批准依据（会写入审计）",
  colTarget: "目标",
  colKind: "类型",
  colReason: "申请理由",
  colTask: "任务",
  colBy: "申请人",
  colTime: "时间",
  colStatus: "状态",
  colDecidedBy: "审批人",
  colDecision: "判定",
  colTool: "工具",
  colTargets: "目标",
  colRule: "命中规则",
  toastApproved: "已批准，范围立即生效",
  toastRejected: "已驳回",
  kind: { domain: "域名", ip: "IP", cidr: "网段" } as Record<string, string>,
  status: { pending: "待审批", approved: "已批准", rejected: "已驳回" } as Record<string, string>,
  decision: { allow: "放行", deny: "拦截" } as Record<string, string>,
};

function fmtTime(s?: string) {
  if (!s) return "—";
  const d = new Date(s);
  if (Number.isNaN(d.getTime())) return s;
  return d.toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function KindBadge({ kind }: { kind: string }) {
  return (
    <Badge variant="outline" className="font-mono text-[11px]">
      {L.kind[kind] ?? kind}
    </Badge>
  );
}

function StatusBadge({ status }: { status: string }) {
  if (status === "pending")
    return <Badge variant="outline" className="border-amber-400 text-amber-600">{L.status.pending}</Badge>;
  if (status === "approved")
    return <Badge variant="outline" className="border-emerald-500 text-emerald-600">{L.status.approved}</Badge>;
  if (status === "rejected")
    return <Badge variant="outline" className="border-red-500 text-red-600">{L.status.rejected}</Badge>;
  return <Badge variant="outline">{status}</Badge>;
}

function DecisionBadge({ decision }: { decision: string }) {
  if (decision === "deny")
    return <Badge variant="outline" className="border-red-500 text-red-600">{L.decision.deny}</Badge>;
  return <Badge variant="outline" className="border-emerald-500 text-emerald-600">{L.decision.allow}</Badge>;
}

export default function ScopePage() {
  const [reqs, setReqs] = React.useState<ScopeRequestRow[]>([]);
  const [audit, setAudit] = React.useState<ScopeAuditRow[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [busy, setBusy] = React.useState<number | null>(null);
  const [denyFor, setDenyFor] = React.useState<number | null>(null);
  const [note, setNote] = React.useState("");

  const load = React.useCallback(async () => {
    try {
      const [r, a] = await Promise.all([api.scopeRequests(), api.scopeAudit(undefined, 100)]);
      setReqs(r);
      setAudit(a);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    load();
    // 审批页是"等人来处理"的界面，轮询比手动刷新更符合使用场景。
    const id = setInterval(load, 5000);
    return () => clearInterval(id);
  }, [load]);

  async function decide(id: number, approve: boolean, noteText?: string) {
    if (busy !== null) return;
    setBusy(id);
    try {
      await api.scopeDecide(id, approve, noteText);
      toast.success(approve ? L.toastApproved : L.toastRejected);
      setDenyFor(null);
      setNote("");
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  const pending = reqs.filter((r) => r.status === "pending");
  const decided = reqs.filter((r) => r.status !== "pending");

  return (
    <TooltipProvider delayDuration={300}>
      <div className="flex flex-1 flex-col gap-6 p-6">
        {/* header */}
        <div className="flex items-start justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <ShieldCheckIcon className="h-5 w-5 text-muted-foreground" />
              <h1 className="text-xl font-semibold">{L.title}</h1>
              {pending.length > 0 && (
                <Badge className="rounded-full bg-destructive text-destructive-foreground">{pending.length}</Badge>
              )}
            </div>
            <p className="text-xs text-muted-foreground">{L.subtitle}</p>
          </div>
          <Button variant="outline" size="sm" onClick={load} disabled={loading}>
            <RefreshCwIcon className="mr-1.5 h-3.5 w-3.5" />
            {L.refresh}
          </Button>
        </div>

        {/* pending */}
        {pending.length > 0 && (
          <section className="rounded-lg border border-amber-400/40 bg-amber-50/30 dark:bg-amber-950/10">
            <div className="flex items-center gap-2 border-b border-amber-400/30 px-4 py-3 text-sm font-medium text-amber-700 dark:text-amber-400">
              <ShieldAlertIcon className="h-4 w-4" />
              {L.pendingSection(pending.length)}
            </div>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-12">#</TableHead>
                  <TableHead>{L.colTarget}</TableHead>
                  <TableHead className="w-20">{L.colKind}</TableHead>
                  <TableHead>{L.colReason}</TableHead>
                  <TableHead className="w-24">{L.colTask}</TableHead>
                  <TableHead className="w-28">{L.colBy}</TableHead>
                  <TableHead className="w-28">{L.colTime}</TableHead>
                  <TableHead className="w-32 text-right">{L.colDecision}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {pending.map((row) => (
                  <React.Fragment key={row.id}>
                    <TableRow>
                      <TableCell className="text-muted-foreground">{row.id}</TableCell>
                      <TableCell>
                        <Tooltip>
                          <TooltipTrigger asChild>
                            <code className="cursor-default rounded bg-muted px-1.5 py-0.5 text-xs">
                              {row.value || row.raw}
                            </code>
                          </TooltipTrigger>
                          <TooltipContent side="top" align="start" className="max-w-sm">
                            <pre className="whitespace-pre-wrap break-all text-xs">{row.raw || row.value}</pre>
                          </TooltipContent>
                        </Tooltip>
                      </TableCell>
                      <TableCell><KindBadge kind={row.kind} /></TableCell>
                      <TableCell className="max-w-[26rem] text-xs text-muted-foreground">
                        <span className="line-clamp-3">{row.reason || "—"}</span>
                      </TableCell>
                      <TableCell className="font-mono text-xs">{row.task_id ?? "—"}</TableCell>
                      <TableCell className="text-xs">{row.requested_by || "—"}</TableCell>
                      <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                        {fmtTime(row.created_at)}
                      </TableCell>
                      <TableCell className="text-right">
                        {denyFor === row.id ? null : (
                          <div className="flex justify-end gap-1.5">
                            <Button
                              size="sm"
                              className="h-7 px-2 text-xs"
                              disabled={busy === row.id}
                              onClick={() => decide(row.id, true)}
                            >
                              <CheckIcon className="mr-1 h-3 w-3" />
                              {L.allow}
                            </Button>
                            <Button
                              size="sm"
                              variant="destructive"
                              className="h-7 px-2 text-xs"
                              disabled={busy === row.id}
                              onClick={() => {
                                setDenyFor(row.id);
                                setNote("");
                              }}
                            >
                              <XIcon className="mr-1 h-3 w-3" />
                              {L.deny}
                            </Button>
                          </div>
                        )}
                      </TableCell>
                    </TableRow>
                    {denyFor === row.id && (
                      <TableRow>
                        <TableCell colSpan={8} className="bg-muted/40">
                          <div className="flex items-center gap-2">
                            <Input
                              autoFocus
                              value={note}
                              onChange={(e) => setNote(e.target.value)}
                              placeholder={L.notePlaceholder}
                              className="h-8 text-xs"
                              onKeyDown={(e) => {
                                if (e.key === "Enter") decide(row.id, false, note);
                                if (e.key === "Escape") setDenyFor(null);
                              }}
                            />
                            <Button
                              size="sm"
                              variant="destructive"
                              className="h-8 shrink-0 text-xs"
                              disabled={busy === row.id}
                              onClick={() => decide(row.id, false, note)}
                            >
                              {L.confirmDeny}
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              className="h-8 shrink-0 text-xs"
                              onClick={() => setDenyFor(null)}
                            >
                              {L.cancel}
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    )}
                  </React.Fragment>
                ))}
              </TableBody>
            </Table>
          </section>
        )}

        {/* history */}
        <section className="rounded-lg border">
          <div className="flex items-center gap-2 border-b px-4 py-3 text-sm font-medium text-muted-foreground">
            <HistoryIcon className="h-4 w-4" />
            {L.historySection(reqs.length)}
          </div>
          {reqs.length === 0 && !loading ? (
            <div className="py-16 text-center text-sm text-muted-foreground">{L.empty}</div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-12">#</TableHead>
                  <TableHead>{L.colTarget}</TableHead>
                  <TableHead className="w-20">{L.colKind}</TableHead>
                  <TableHead>{L.colReason}</TableHead>
                  <TableHead className="w-24">{L.colTask}</TableHead>
                  <TableHead className="w-24">{L.colStatus}</TableHead>
                  <TableHead className="w-28">{L.colBy}</TableHead>
                  <TableHead className="w-28">{L.colDecidedBy}</TableHead>
                  <TableHead className="w-28">{L.colTime}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {decided.map((row) => (
                  <TableRow key={row.id}>
                    <TableCell className="text-muted-foreground">{row.id}</TableCell>
                    <TableCell><code className="text-xs">{row.value || row.raw}</code></TableCell>
                    <TableCell><KindBadge kind={row.kind} /></TableCell>
                    <TableCell className="max-w-[24rem] text-xs text-muted-foreground">
                      <span className="line-clamp-2">{row.reason || "—"}</span>
                    </TableCell>
                    <TableCell className="font-mono text-xs">{row.task_id ?? "—"}</TableCell>
                    <TableCell><StatusBadge status={row.status} /></TableCell>
                    <TableCell className="text-xs">{row.requested_by || "—"}</TableCell>
                    <TableCell className="text-xs">
                      {row.decided_by || "—"}
                      {row.note ? (
                        <div className="text-[11px] text-muted-foreground">{row.note}</div>
                      ) : null}
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                      {fmtTime(row.decided_at || row.created_at)}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </section>

        {/* audit */}
        <section className="rounded-lg border">
          <div className="flex items-center gap-2 border-b px-4 py-3 text-sm font-medium text-muted-foreground">
            <ShieldCheckIcon className="h-4 w-4" />
            {L.auditSection(audit.length)}
          </div>
          {audit.length === 0 ? (
            <div className="py-12 text-center text-sm text-muted-foreground">{L.empty}</div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-24">{L.colTool}</TableHead>
                  <TableHead className="w-20">{L.colTask}</TableHead>
                  <TableHead>{L.colTargets}</TableHead>
                  <TableHead className="w-20">{L.colDecision}</TableHead>
                  <TableHead>{L.colRule}</TableHead>
                  <TableHead className="w-28">{L.colTime}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {audit.map((row) => (
                  <TableRow key={row.id}>
                    <TableCell>
                      <code className="rounded bg-muted px-1.5 py-0.5 text-xs">{row.tool_name}</code>
                    </TableCell>
                    <TableCell className="font-mono text-xs">{row.task_id ?? "—"}</TableCell>
                    <TableCell className="max-w-[28rem]">
                      <div className="flex flex-wrap gap-1">
                        {(row.targets ?? []).slice(0, 4).map((t) => (
                          <code key={t} className="rounded bg-muted px-1 text-[11px]">{t}</code>
                        ))}
                        {(row.targets ?? []).length > 4 && (
                          <span className="text-[11px] text-muted-foreground">
                            +{(row.targets ?? []).length - 4}
                          </span>
                        )}
                      </div>
                    </TableCell>
                    <TableCell><DecisionBadge decision={row.decision} /></TableCell>
                    <TableCell className="text-xs text-muted-foreground">
                      {row.rule || row.reason || "—"}
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                      {fmtTime(row.created_at)}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </section>
      </div>
    </TooltipProvider>
  );
}
