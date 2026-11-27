"use client";

import * as React from "react";

import { Loader2Icon, UploadIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { api } from "@/lib/api";
import type { ScoreItemRow, ScoreRubricRow, ScoreSummaryRow } from "@/lib/types";
import { cn } from "@/lib/utils";

// 评分项面板：把「演练评分标准」当作 agent 的作业指引来用。
//
// 口径（用户明确要求）：**不需要人工复核，分数只作参考**。
//   total     参考得分 —— agent 声称的得分点直接累加（组内按 cap 截断）
//   claimed   已声称的得分点数
//   maxPoints 理论满分（按 cap 折算）
//
// 注意这里去掉了"通过/驳回"两个按钮。理由：这个分数的用途是让 operation
// 判断 agent 有没有在按评分标准的方向打，不是给演练方出正式成绩 ——
// AI 判定与真人判定不是一回事。证据校验仍然保留在后端（target_hint +
// finding 关联），所以 agent 也不能凭空报一个分。

const STATE_LABEL: Record<string, string> = {
  pending: "未声称",
  claimed: "已计入",
  verified: "已计入",
  rejected: "未计入",
};

const STATE_CLASS: Record<string, string> = {
  pending: "text-muted-foreground",
  claimed: "text-emerald-600 dark:text-emerald-400",
  verified: "text-emerald-600 dark:text-emerald-400",
  rejected: "text-red-600 dark:text-red-400",
};

export function ScoreTab({ taskId }: { taskId: string }) {
  const [summary, setSummary] = React.useState<ScoreSummaryRow | null>(null);
  const [items, setItems] = React.useState<ScoreItemRow[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [busy, setBusy] = React.useState<string>("");
  const [importOpen, setImportOpen] = React.useState(false);
  const [raw, setRaw] = React.useState("");
  // 评分标准原文 → 自动解析成评分项草稿（不落库，合到 raw 里由人核对）。
  const [specText, setSpecText] = React.useState("");
  const [parsing, setParsing] = React.useState(false);
  // 本任务挂的评分标准。可以在任务跑的过程中换 —— 换的时候后端只清理"还没人碰过"
  // 的旧条目，已声称/已核实的一律保留（见 db/rubric.go 的 SetTaskRubrics）。
  const [rubricIds, setRubricIds] = React.useState<number[]>([]);
  const [rubricOpen, setRubricOpen] = React.useState(false);
  const [rubricAll, setRubricAll] = React.useState<ScoreRubricRow[]>([]);
  const [rubricPick, setRubricPick] = React.useState<number[]>([]);

  const load = React.useCallback(() => {
    if (!taskId) return;
    setLoading(true);
    api
      .scoreTask(taskId)
      .then((r) => {
        setSummary(r.summary);
        setItems(r.items ?? []);
      })
      .catch((e) => toast.error("读取评分项失败", { description: (e as Error).message }))
      .finally(() => setLoading(false));
    api
      .taskRubrics(taskId)
      .then((ids) => setRubricIds(ids ?? []))
      .catch(() => setRubricIds([]));
  }, [taskId]);

  React.useEffect(load, [load]);

  const doImport = async () => {
    let parsed: { items?: Partial<ScoreItemRow>[] } | Partial<ScoreItemRow>[];
    try {
      parsed = JSON.parse(raw);
    } catch {
      toast.error("不是合法 JSON");
      return;
    }
    const list = Array.isArray(parsed) ? parsed : (parsed.items ?? []);
    if (!list.length) {
      toast.error("没有条目");
      return;
    }
    setBusy("__import");
    try {
      const r = await api.scoreImport(taskId, list);
      toast.success(`已导入：新增 ${r.added} 条，当前共 ${r.total_items} 条`);
      setImportOpen(false);
      setRaw("");
      load();
    } catch (e) {
      toast.error("导入失败", { description: (e as Error).message });
    } finally {
      setBusy("");
    }
  };

  // 把评分标准原文交给模型整理成 JSON 草稿，填进上面的编辑框（由人核对后再导入）。
  const doParse = async () => {
    if (!specText.trim()) {
      toast.error("先把评分标准原文粘贴进来");
      return;
    }
    setParsing(true);
    try {
      const r = await api.scoreParse(taskId, specText);
      setRaw(JSON.stringify({ items: r.items }, null, 2));
      toast.success(`解析出 ${r.count} 条，请核对后再导入`);
    } catch (e) {
      toast.error("解析失败", { description: (e as Error).message });
    } finally {
      setParsing(false);
    }
  };

  const hitItems = items.filter((i) => i.state === "claimed" || i.state === "verified");

  // 打开"更换标准"：拉全部标准，并把当前挂的勾上。
  const openRubric = async () => {
    setRubricPick(rubricIds);
    setRubricOpen(true);
    try {
      const list = await api.rubrics();
      setRubricAll(list ?? []);
    } catch (e) {
      toast.error("读取评分标准失败", { description: (e as Error).message });
    }
  };

  const saveRubric = async () => {
    setBusy("__rubric");
    try {
      const r = await api.setTaskRubrics(taskId, rubricPick);
      const extra = r.removed > 0 ? `，清理了 ${r.removed} 条还没动过的旧条目` : "";
      toast.success(r.added > 0 ? `已挂 ${r.added} 条得分点${extra}` : `已更新标准${extra}`);
      setRubricOpen(false);
      load();
    } catch (e) {
      toast.error("更换标准失败", { description: (e as Error).message });
    } finally {
      setBusy("");
    }
  };

  return (
    <div className="space-y-4">
      {/* 这句必须放在最上面：评分项是模型从原文整理的、分值是机械统计的，
          它只是给 operation 一个"agent 有没有按标准打"的参考，不能当成演练成绩。 */}
      <div className="rounded-md border border-amber-300/60 bg-amber-50 px-3 py-2 text-xs leading-relaxed text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300">
        <span className="font-medium">仅供参考</span>
        ：下面的得分由 agent 声称的得分点机械累加而来，不构成演练成绩。条目与分值请对照当年原文核对，
        最终以演练方判定为准。
      </div>

      <div className="grid gap-3 sm:grid-cols-4">
        <Card>
          <CardContent className="p-4">
            <div className="text-xs text-muted-foreground">参考得分</div>
            <div className="mt-1 text-2xl font-semibold tabular-nums">{summary?.total ?? 0}</div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-xs text-muted-foreground">已声称得分点</div>
            <div className="mt-1 text-2xl font-semibold tabular-nums text-emerald-600 dark:text-emerald-400">
              {summary?.claimed ?? 0}
              <span className="ml-1 text-xs font-normal text-muted-foreground">
                （{summary?.pending ?? 0} 分）
              </span>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-xs text-muted-foreground">理论满分</div>
            <div className="mt-1 text-2xl font-semibold tabular-nums">{summary?.max_points ?? 0}</div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="flex items-center justify-between p-4">
            <div>
              <div className="text-xs text-muted-foreground">条目</div>
              <div className="mt-1 text-2xl font-semibold tabular-nums">{summary?.items ?? 0}</div>
            </div>
            <Button size="sm" variant="outline" onClick={() => setImportOpen(true)}>
              <UploadIcon className="size-4" />
              导入
            </Button>
          </CardContent>
        </Card>
      </div>

      {/* 评分标准：任务跑起来之后也能换（后端只清理还没人碰过的旧条目） */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/30 px-3 py-2">
        <div className="text-sm">
          <span className="text-muted-foreground">评分标准：</span>
          {rubricIds.length > 0 ? (
            <span className="font-medium">{rubricIds.length} 份</span>
          ) : (
            <span className="text-muted-foreground">未挂载（按普通渗透任务跑，不算分）</span>
          )}
        </div>
        <Button size="sm" variant="outline" onClick={openRubric}>
          更换标准
        </Button>
      </div>

      {hitItems.length > 0 && (
        <Card>
          <div className="border-b px-4 py-2 text-sm font-medium">
            已声称的得分点（agent 报上来的，直接计入参考分）
          </div>
          <div>
            {hitItems.map((it) => (
              <div key={it.key} className="border-b px-4 py-3 last:border-b-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{it.name}</span>
                  <span className="rounded bg-muted px-1.5 py-0.5 text-xs tabular-nums">
                    +{it.points}
                  </span>
                  <span className="text-xs text-muted-foreground">{it.key}</span>
                  {it.finding_id ? (
                    <span className="text-xs text-muted-foreground">漏洞 #{it.finding_id}</span>
                  ) : null}
                  <span
                    className={cn(
                      "ml-auto text-xs",
                      it.state === "rejected" ? STATE_CLASS.rejected : STATE_CLASS.claimed,
                    )}
                  >
                    {STATE_LABEL[it.state] ?? it.state}
                  </span>
                </div>
                {it.evidence ? (
                  <p className="mt-1 whitespace-pre-wrap break-words text-xs text-muted-foreground">
                    证据：{it.evidence}
                  </p>
                ) : null}
                {it.requirement ? (
                  <p className="mt-1 text-xs text-muted-foreground">取证要求：{it.requirement}</p>
                ) : null}
              </div>
            ))}
          </div>
        </Card>
      )}

      <Card>
        <div className="flex items-center justify-between border-b px-4 py-2 text-sm font-medium">
          <span>全部评分项</span>
          <Button size="sm" variant="ghost" onClick={load} disabled={loading}>
            {loading ? <Loader2Icon className="size-4 animate-spin" /> : "刷新"}
          </Button>
        </div>
        {items.length === 0 ? (
          <div className="px-4 py-8 text-center text-sm text-muted-foreground">
            还没有评分项。回「知识库 → 评分标准」导入当年计分办法，然后在这里换标准挂上去；
            也可以点右上「导入」直接贴 JSON。
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="bg-muted/40 text-xs text-muted-foreground">
                <tr>
                  <th className="px-4 py-2 text-left font-medium">分组</th>
                  <th className="px-4 py-2 text-left font-medium">条目</th>
                  <th className="px-4 py-2 text-right font-medium">分值</th>
                  <th className="px-4 py-2 text-left font-medium">状态</th>
                  <th className="px-4 py-2 text-left font-medium">备注</th>
                </tr>
              </thead>
              <tbody>
                {items.map((it) => (
                  <tr key={it.key} className="border-t">
                    <td className="px-4 py-2 text-xs text-muted-foreground">{it.group_name || "-"}</td>
                    <td className="px-4 py-2">
                      <div className="font-medium">{it.name}</div>
                      <div className="text-xs text-muted-foreground">{it.key}</div>
                      {it.target_hint ? (
                        <div className="text-xs text-amber-600">须在 {it.target_hint} 取证</div>
                      ) : null}
                    </td>
                    <td className="px-4 py-2 text-right tabular-nums">
                      {it.points}
                      {it.cap ? <span className="text-xs text-muted-foreground">/{it.cap}</span> : null}
                    </td>
                    <td className={cn("px-4 py-2 text-xs", STATE_CLASS[it.state])}>
                      {STATE_LABEL[it.state] ?? it.state}
                    </td>
                    <td className="max-w-[420px] px-4 py-2 text-xs text-muted-foreground">
                      <span className="line-clamp-2">{it.note || it.evidence || ""}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Dialog open={importOpen} onOpenChange={setImportOpen}>
        <DialogContent className="sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>导入评分项</DialogTitle>
            <DialogDescription>
              粘贴 JSON（顶层 {"{"}items:[...]{"}"} 或直接数组）。每项需要 key/name/points，可选
              group_name/cap/requirement/target_hint。每年评分标准会变，导入前请对照当年原文。
            </DialogDescription>
          </DialogHeader>
          {/* 每年规则都变：先把评分标准原文贴进来，让模型整理成草稿，再人工核对。 */}
          <div className="space-y-1">
            <div className="flex items-center justify-between">
              <span className="text-sm font-medium">评分标准原文（可选，用于自动解析）</span>
              <Button size="sm" variant="outline" onClick={doParse} disabled={parsing}>
                {parsing ? <Loader2Icon className="size-4 animate-spin" /> : null}
                解析为评分项
              </Button>
            </div>
            <textarea
              className="h-28 w-full rounded-md border bg-background p-2 text-xs"
              placeholder="把当年的评分标准（得分表 + 规则）整段粘贴到这里，点右上角解析，结果会填进下面的 JSON 编辑框，核对后再导入。"
              value={specText}
              onChange={(e) => setSpecText(e.target.value)}
            />
            <p className="text-xs text-muted-foreground">
              解析只用模型做初稿整理，不会自动落库、也不会自动计分；分值、上限、取证要求请对照原文核对。
            </p>
          </div>
          <textarea
            className="h-64 w-full rounded-md border bg-background p-2 font-mono text-xs"
            placeholder='{"items":[{"key":"web_admin","name":"一般Web系统管理员权限","group_name":"Web系统","points":100,"cap":1000,"requirement":"管理员后台截图"}]}'
            value={raw}
            onChange={(e) => setRaw(e.target.value)}
          />
          <DialogFooter>
            <Button variant="outline" onClick={() => setImportOpen(false)}>
              取消
            </Button>
            <Button onClick={doImport} disabled={busy === "__import"}>
              {busy === "__import" ? <Loader2Icon className="size-4 animate-spin" /> : null}
              导入
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 更换评分标准：来源是"知识库 → 评分标准"里存的标准集，这里只做挂载/解绑 */}
      <Dialog open={rubricOpen} onOpenChange={setRubricOpen}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>评分标准</DialogTitle>
            <DialogDescription>
              选中的标准会把得分点实例化到本任务。已在跑的标称不受影响：换标准时只清理还没人声称过的旧条目，
              已声称、已复核的一律保留。留空=按普通渗透任务跑，不产生任何评分项。
            </DialogDescription>
          </DialogHeader>
          <div className="max-h-72 space-y-2 overflow-y-auto">
            {rubricAll.length === 0 && (
              <p className="text-sm text-muted-foreground">
                还没有可用的评分标准。到「知识库 → 评分标准」里导入当年计分办法。
              </p>
            )}
            {rubricAll.map((r) => {
              const on = rubricPick.includes(r.id);
              return (
                <label
                  key={r.id}
                  className={cn(
                    "flex cursor-pointer items-start gap-3 rounded-md border p-3",
                    on && "border-primary bg-primary/5",
                  )}
                >
                  <input
                    type="checkbox"
                    className="mt-1 size-4 accent-primary"
                    checked={on}
                    onChange={(e) =>
                      setRubricPick((prev) =>
                        e.target.checked ? [...prev, r.id] : prev.filter((x) => x !== r.id),
                      )
                    }
                  />
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-sm font-medium">{r.name}</span>
                    <span className="block text-xs text-muted-foreground">
                      {r.item_count} 条 · 满分 {r.max_points}
                      {r.description ? ` · ${r.description}` : ""}
                    </span>
                  </span>
                </label>
              );
            })}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setRubricOpen(false)}>
              取消
            </Button>
            <Button onClick={saveRubric} disabled={busy === "__rubric"}>
              {busy === "__rubric" ? <Loader2Icon className="size-4 animate-spin" /> : null}
              保存
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}