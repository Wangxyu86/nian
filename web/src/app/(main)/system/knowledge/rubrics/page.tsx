"use client";

import * as React from "react";

import {
  ClipboardListIcon,
  Loader2Icon,
  PlusIcon,
  SparklesIcon,
  TrashIcon,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { ScoreItemRow, ScoreRubricRow } from "@/lib/types";

function fmtTime(s?: string): string {
  if (!s) return "—";
  const d = new Date(s);
  if (Number.isNaN(d.getTime())) return s;
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

/**
 * 评分标准（知识库的一个分区）。
 *
 * 为什么放在知识库而不是做成内置规则：每年的演练计分办法都不一样，平台不可能
 * 内置一份永远正确的标准。这里让用户自己把当年的原文粘进来，解析成结构化条目，
 * 人工核对后存成一份"标准"；建任务时选择挂哪一份（可多选），不挂就是普通渗透
 * 任务、不算分。
 *
 * 解析只用模型做初稿整理，绝不自动落库：分值、上限、取证要求必须人核过——
 * 这些数字直接决定最后报多少分，错了比没有更糟。
 */
export default function RubricsPage() {
  const { t } = useTranslation();
  const [items, setItems] = React.useState<ScoreRubricRow[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [open, setOpen] = React.useState(false);
  const [name, setName] = React.useState("");
  const [desc, setDesc] = React.useState("");
  const [raw, setRaw] = React.useState("");
  const [parsing, setParsing] = React.useState(false);
  const [draft, setDraft] = React.useState<ScoreItemRow[] | null>(null);
  const [saving, setSaving] = React.useState(false);

  const load = React.useCallback(() => {
    setLoading(true);
    api
      .rubrics()
      .then(setItems)
      .catch((e) => toast.error((e as Error).message))
      .finally(() => setLoading(false));
  }, []);
  React.useEffect(() => { load(); }, [load]);

  function reset() {
    setName(""); setDesc(""); setRaw(""); setDraft(null); setParsing(false); setSaving(false);
  }

  function doParse() {
    if (!raw.trim()) { toast.error(t("rubrics.needText")); return; }
    setParsing(true);
    api
      .parseRubric(raw)
      .then((r) => {
        if (!r.items || r.items.length === 0) { toast.error(t("rubrics.parseEmpty")); return; }
        setDraft(r.items);
        toast.success(t("rubrics.parsedN", { n: r.count }));
      })
      .catch((e) => toast.error((e as Error).message))
      .finally(() => setParsing(false));
  }

  function patchItem(idx: number, patch: Partial<ScoreItemRow>) {
    setDraft((d) => (d ? d.map((it, i) => (i === idx ? { ...it, ...patch } : it)) : d));
  }
  function dropItem(idx: number) {
    setDraft((d) => (d ? d.filter((_, i) => i !== idx) : d));
  }

  function save() {
    if (!name.trim()) { toast.error(t("rubrics.needName")); return; }
    if (!draft || draft.length === 0) { toast.error(t("rubrics.needItems")); return; }
    setSaving(true);
    api
      .createRubric({ name: name.trim(), description: desc.trim(), source: "upload", items: draft })
      .then(() => {
        toast.success(t("rubrics.saved"));
        setOpen(false);
        reset();
        load();
      })
      .catch((e) => toast.error((e as Error).message))
      .finally(() => setSaving(false));
  }

  function remove(r: ScoreRubricRow) {
    if (!window.confirm(t("rubrics.deleteConfirm", { name: r.name }))) return;
    api
      .deleteRubric(r.id)
      .then(() => { toast.success(t("rubrics.deleted")); load(); })
      .catch((e) => toast.error((e as Error).message));
  }

  const totalItems = items.reduce((a, b) => a + (b.item_count || 0), 0);

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold tracking-tight">
            <ClipboardListIcon className="size-5" /> {t("rubrics.title")}
          </h1>
          <p className="text-muted-foreground text-sm">{t("rubrics.subtitle")}</p>
        </div>
        <div className="flex items-center gap-2">
          <Button size="sm" onClick={() => { reset(); setOpen(true); }}>
            <PlusIcon /> {t("rubrics.new")}
          </Button>
        </div>
      </div>

      {/* 导入不等于官方标准：解析是模型整理的，只是让 agent 知道往哪儿使劲，
          分值统计也仅供参考。 */}
      <div className="rounded-md border border-amber-300/60 bg-amber-50 px-3 py-2 text-xs leading-relaxed text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300">
        <span className="font-medium">仅供参考</span>
        ：这里导入的标准只是本平台的内部参考（用来引导 agent 的打点方向、并在任务里做机械计分），
        不代表演练方口径。解析结果由模型从原文整理，分值、上限、取证要求请对着当年原文逐条核对。
      </div>

      <div className="flex flex-wrap gap-3">
        <Card className="min-w-40 flex-1 py-0">
          <CardContent className="flex flex-col gap-1 px-4 py-3">
            <span className="text-muted-foreground text-xs">{t("rubrics.statCount")}</span>
            <span className="text-2xl font-semibold tabular-nums">{items.length}</span>
          </CardContent>
        </Card>
        <Card className="min-w-40 flex-1 py-0">
          <CardContent className="flex flex-col gap-1 px-4 py-3">
            <span className="text-muted-foreground text-xs">{t("rubrics.statItems")}</span>
            <span className="text-2xl font-semibold tabular-nums">{totalItems}</span>
          </CardContent>
        </Card>
      </div>

      <Card className="py-0">
        <CardHeader className="px-4 py-3">
          <CardTitle className="text-sm">{t("rubrics.listTitle")}</CardTitle>
        </CardHeader>
        <CardContent className="px-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("rubrics.colName")}</TableHead>
                <TableHead className="w-24 text-right">{t("rubrics.colItems")}</TableHead>
                <TableHead className="w-28 text-right">{t("rubrics.colMax")}</TableHead>
                <TableHead className="w-40">{t("rubrics.colCreated")}</TableHead>
                <TableHead className="w-16" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.map((r) => (
                <TableRow key={r.id}>
                  <TableCell>
                    <div className="flex flex-col gap-0.5">
                      <span className="font-medium">{r.name}</span>
                      {r.description ? (
                        <span className="text-muted-foreground text-xs">{r.description}</span>
                      ) : null}
                    </div>
                  </TableCell>
                  <TableCell className="text-right tabular-nums">{r.item_count}</TableCell>
                  <TableCell className="text-right tabular-nums">{r.max_points}</TableCell>
                  <TableCell className="text-muted-foreground text-xs">{fmtTime(r.created_at)}</TableCell>
                  <TableCell className="text-right">
                    <Button size="icon" variant="ghost" onClick={() => remove(r)}>
                      <TrashIcon className="text-muted-foreground size-4" />
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
              {!loading && items.length === 0 && (
                <TableRow>
                  <TableCell colSpan={5} className="text-muted-foreground py-10 text-center text-sm">
                    <ClipboardListIcon className="mx-auto mb-2 size-8 opacity-40" />
                    {t("rubrics.empty")}
                  </TableCell>
                </TableRow>
              )}
              {loading && (
                <TableRow>
                  <TableCell colSpan={5} className="text-muted-foreground py-10 text-center text-sm">
                    <Loader2Icon className="mx-auto mb-2 size-5 animate-spin" />
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      {/* 新建：粘贴原文 → 解析 → 人工核对 → 保存 */}
      <Dialog open={open} onOpenChange={(v) => { setOpen(v); if (!v) reset(); }}>
        <DialogContent className="max-h-[88vh] overflow-y-auto sm:max-w-3xl">
          <DialogHeader>
            <DialogTitle>{t("rubrics.new")}</DialogTitle>
            <DialogDescription>{t("rubrics.newDesc")}</DialogDescription>
          </DialogHeader>

          <div className="flex flex-col gap-3 py-2">
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor="rb-name">{t("rubrics.colName")}</Label>
                <Input id="rb-name" value={name} onChange={(e) => setName(e.target.value)} placeholder={t("rubrics.namePlaceholder")} />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="rb-desc">{t("rubrics.descLabel")}</Label>
                <Input id="rb-desc" value={desc} onChange={(e) => setDesc(e.target.value)} placeholder={t("rubrics.descPlaceholder")} />
              </div>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="rb-raw">{t("rubrics.rawLabel")}</Label>
              <Textarea
                id="rb-raw"
                value={raw}
                onChange={(e) => setRaw(e.target.value)}
                rows={8}
                placeholder={t("rubrics.rawPlaceholder")}
                className="font-mono text-xs"
              />
              <div className="flex items-center gap-2">
                <Button size="sm" variant="outline" onClick={doParse} disabled={parsing || !raw.trim()}>
                  {parsing ? <Loader2Icon className="animate-spin" /> : <SparklesIcon />} {t("rubrics.parse")}
                </Button>
                <span className="text-muted-foreground text-xs">{t("rubrics.parseHint")}</span>
              </div>
            </div>

            {draft && (
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <Label>{t("rubrics.previewTitle", { n: draft.length })}</Label>
                  <Badge variant="outline" className="text-amber-600">{t("rubrics.mustCheck")}</Badge>
                </div>
                <div className="max-h-72 overflow-y-auto rounded-md border">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead className="w-40">{t("rubrics.colKey")}</TableHead>
                        <TableHead>{t("rubrics.colItemName")}</TableHead>
                        <TableHead className="w-28">{t("rubrics.colGroup")}</TableHead>
                        <TableHead className="w-20">{t("rubrics.colPoints")}</TableHead>
                        <TableHead className="w-20">{t("rubrics.colCap")}</TableHead>
                        <TableHead className="w-12" />
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {draft.map((it, i) => (
                        <TableRow key={`${it.key}-${i}`}>
                          <TableCell className="font-mono text-xs">{it.key}</TableCell>
                          <TableCell>
                            <div className="flex flex-col">
                              <Input
                                className="h-7 text-xs"
                                value={it.name}
                                onChange={(e) => patchItem(i, { name: e.target.value })}
                              />
                              {it.requirement ? (
                                <span className="text-muted-foreground mt-1 text-[11px]">{it.requirement}</span>
                              ) : null}
                            </div>
                          </TableCell>
                          <TableCell>
                            <Input
                              className="h-7 text-xs"
                              value={it.group_name ?? ""}
                              onChange={(e) => patchItem(i, { group_name: e.target.value })}
                            />
                          </TableCell>
                          <TableCell>
                            <Input
                              className="h-7 w-16 text-xs tabular-nums"
                              type="number"
                              value={it.points}
                              onChange={(e) => patchItem(i, { points: Number(e.target.value) || 0 })}
                            />
                          </TableCell>
                          <TableCell>
                            <Input
                              className="h-7 w-16 text-xs tabular-nums"
                              type="number"
                              value={it.cap ?? 0}
                              onChange={(e) => patchItem(i, { cap: Number(e.target.value) || 0 })}
                            />
                          </TableCell>
                          <TableCell>
                            <Button size="icon" variant="ghost" onClick={() => dropItem(i)}>
                              <TrashIcon className="text-muted-foreground size-3.5" />
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              </div>
            )}
          </div>

          <DialogFooter>
            <Button variant="outline" onClick={() => setOpen(false)}>{t("common.cancel")}</Button>
            <Button onClick={save} disabled={saving || !draft || draft.length === 0}>
              {saving ? <Loader2Icon className="animate-spin" /> : null} {t("common.save")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}