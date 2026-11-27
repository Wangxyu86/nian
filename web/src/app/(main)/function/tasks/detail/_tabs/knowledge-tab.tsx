"use client";

import * as React from "react";

import { BrainIcon, FileUpIcon, Loader2Icon, PlusIcon, ShieldCheckIcon, TrashIcon, ZapIcon } from "lucide-react";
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
import type { KnowledgeDoc, KnowledgeUsageResp, ProjectDocCard } from "@/lib/types";

function fmtSize(n: number): string {
  if (n <= 0) return "—";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

/**
 * 任务「知识」页：把这个任务到底用到了哪些知识摆出来。
 *
 * 分三块、三种性质，不能混在一起：
 *   1. 项目知识   —— 上传后确定性注入 system prompt，模型一定读过全文；（必读）
 *   2. 全局知识   —— 只注入「标题 + 摘要」清单，正文靠 search_knowledge 按需取；
 *                    所以"出现在清单里"≠"真的读过"，用命中次数区分；
 *   3. 任务级知识库 —— scope=task 的 RAG 文档，走语义检索。
 *
 * 之所以要区分：用户排查"它怎么知道这个口令/这条路径"时，必须能一眼看出这条信息
 * 是被硬塞进提示词的（项目知识），还是模型自己检索到的（命中过 N 次），还是只给了
 * 它一个标题、它可能压根没看过（仅清单）。三种情况的责任完全不同。
 */
export function KnowledgeTab({ taskId }: { taskId: string }) {
  const { t } = useTranslation();
  const tid = Number(taskId);
  const [docs, setDocs] = React.useState<KnowledgeDoc[]>([]);
  const [usage, setUsage] = React.useState<KnowledgeUsageResp | null>(null);
  const [upOpen, setUpOpen] = React.useState(false);
  const [newOpen, setNewOpen] = React.useState(false);
  const [category, setCategory] = React.useState("");
  const [uploading, setUploading] = React.useState(false);
  const [form, setForm] = React.useState({ category: "", title: "", content: "" });
  const fileRef = React.useRef<HTMLInputElement>(null);

  const load = React.useCallback(() => {
    api.knowledgeDocs("task", tid).then(setDocs).catch(() => {});
    api.taskKnowledgeUsage(String(tid)).then(setUsage).catch(() => {});
  }, [tid]);
  React.useEffect(() => { load(); }, [load]);

  const projectDocs = (usage?.project_docs ?? []) as ProjectDocCard[];
  const globalInjected = usage?.global_injected ?? [];
  const globalRetrieved = usage?.global_retrieved ?? [];
  const retrievedMap = React.useMemo(() => {
    const m = new Map<number, number>();
    for (const r of globalRetrieved) m.set(r.doc_id, r.hits);
    return m;
  }, [globalRetrieved]);

  function doUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0];
    if (!f) return;
    setUploading(true);
    api
      .uploadKnowledgeDoc(f, "task", tid, category)
      .then(() => { toast.success(t("knowledge.uploadDone")); setUpOpen(false); load(); })
      .catch((err) => toast.error((err as Error).message))
      .finally(() => { setUploading(false); if (fileRef.current) fileRef.current.value = ""; });
  }
  function saveNew() {
    if (!form.title.trim()) { toast.error(t("knowledge.titleRequired")); return; }
    api
      .createKnowledgeDoc({ scope: "task", task_id: tid, category: form.category, title: form.title, content: form.content })
      .then(() => { toast.success(t("knowledge.saved")); setNewOpen(false); setForm({ category: "", title: "", content: "" }); load(); })
      .catch((e) => toast.error((e as Error).message));
  }
  function del(id: number) {
    if (!window.confirm(t("knowledge.deleteConfirm"))) return;
    api.deleteKnowledgeDoc(id).then(() => { toast.success(t("knowledge.deleted")); load(); }).catch((e) => toast.error((e as Error).message));
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-muted-foreground text-sm">{t("taskDetail.knowledge.hint")}</p>
        <div className="flex gap-2">
          <Button size="sm" variant="outline" onClick={() => setUpOpen(true)}><FileUpIcon /> {t("knowledge.upload")}</Button>
          <Button size="sm" onClick={() => setNewOpen(true)}><PlusIcon /> {t("knowledge.newDoc")}</Button>
        </div>
      </div>

      {/* 来源优先级提示：一眼看出这次以谁为准 */}
      <div className={`flex items-center gap-2 rounded-md border px-3 py-2 text-xs ${
        usage?.project_preferred
          ? "border-emerald-200 bg-emerald-50 text-emerald-700"
          : "border-amber-200 bg-amber-50 text-amber-700"
      }`}>
        {usage?.project_preferred ? <ShieldCheckIcon className="size-4 shrink-0" /> : <ZapIcon className="size-4 shrink-0" />}
        <span>
          {usage?.project_preferred
            ? t("taskDetail.knowledge.priorityProject")
            : t("taskDetail.knowledge.priorityGlobal")}
        </span>
      </div>

      {/* 一、项目知识：确定性注入 */}
      <Card className="py-0">
        <CardHeader className="flex-row items-center justify-between gap-2 px-4 py-3">
          <CardTitle className="text-sm">{t("taskDetail.knowledge.projectTitle")}</CardTitle>
          <Badge variant="secondary" className="shrink-0">{t("taskDetail.knowledge.badgeInjected")}</Badge>
        </CardHeader>
        <CardContent className="px-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("knowledge.colTitle")}</TableHead>
                <TableHead className="w-24">{t("knowledge.colSize")}</TableHead>
                <TableHead>{t("taskDetail.knowledge.colPreview")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {projectDocs.map((d) => (
                <TableRow key={`p-${d.id}`}>
                  <TableCell className="max-w-[12rem] truncate font-medium">{d.name}</TableCell>
                  <TableCell className="text-muted-foreground text-xs tabular-nums">{fmtSize(d.chars)}</TableCell>
                  <TableCell className="text-muted-foreground max-w-md truncate text-xs" title={d.preview}>
                    {d.preview || "—"}
                  </TableCell>
                </TableRow>
              ))}
              {projectDocs.length === 0 && (
                <TableRow>
                  <TableCell colSpan={3} className="text-muted-foreground py-6 text-center text-xs">
                    {t("taskDetail.knowledge.projectEmpty")}
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      {/* 二、全局知识：清单注入 + 按需检索 */}
      <Card className="py-0">
        <CardHeader className="flex-row items-center justify-between gap-2 px-4 py-3">
          <CardTitle className="text-sm">{t("taskDetail.knowledge.globalTitle")}</CardTitle>
          <span className="text-muted-foreground text-xs">
            {t("taskDetail.knowledge.globalCount", { n: usage?.global_total ?? 0 })}
          </span>
        </CardHeader>
        <CardContent className="px-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("knowledge.colTitle")}</TableHead>
                <TableHead className="w-32">{t("knowledge.colCategory")}</TableHead>
                <TableHead className="w-32">{t("taskDetail.knowledge.colUsage")}</TableHead>
                <TableHead>{t("taskDetail.knowledge.colPreview")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {globalInjected.map((d) => {
                const hits = retrievedMap.get(d.id) ?? 0;
                return (
                  <TableRow key={`g-${d.id}`}>
                    <TableCell className="max-w-[12rem] truncate font-medium">{d.title}</TableCell>
                    <TableCell className="text-muted-foreground text-xs">{d.category || "—"}</TableCell>
                    <TableCell>
                      {hits > 0 ? (
                        <Badge variant="outline" className="border-emerald-300 text-emerald-700">
                          {t("taskDetail.knowledge.retrievedN", { n: hits })}
                        </Badge>
                      ) : (
                        <Badge variant="outline" className="text-muted-foreground">
                          {t("taskDetail.knowledge.injectedOnly")}
                        </Badge>
                      )}
                    </TableCell>
                    <TableCell className="text-muted-foreground max-w-md truncate text-xs" title={d.preview}>
                      {d.preview || "—"}
                    </TableCell>
                  </TableRow>
                );
              })}
              {globalInjected.length === 0 && (
                <TableRow>
                  <TableCell colSpan={4} className="text-muted-foreground py-6 text-center text-xs">
                    {t("taskDetail.knowledge.globalEmpty")}
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
          {globalRetrieved.length > 0 && (
            <p className="text-muted-foreground border-t px-4 py-2 text-xs">
              {t("taskDetail.knowledge.retrievedSummary", { n: globalRetrieved.length })}
            </p>
          )}
        </CardContent>
      </Card>

      {/* 三、任务级知识库：语义检索 */}
      <Card className="py-0">
        <CardHeader className="px-4 py-3">
          <CardTitle className="text-sm">{t("taskDetail.knowledge.taskScopeTitle")}</CardTitle>
        </CardHeader>
        <CardContent className="px-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("knowledge.colTitle")}</TableHead>
                <TableHead className="w-40">{t("knowledge.colCategory")}</TableHead>
                <TableHead className="w-24">{t("knowledge.colChunks")}</TableHead>
                <TableHead className="w-24">{t("knowledge.colSize")}</TableHead>
                <TableHead className="w-16" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {docs.map((d) => (
                <TableRow key={d.id}>
                  <TableCell className="max-w-xs truncate font-medium">{d.title}</TableCell>
                  <TableCell className="text-muted-foreground">{d.category || "—"}</TableCell>
                  <TableCell className="text-muted-foreground text-xs tabular-nums">
                    {d.indexed ? d.chunks : <span className="text-amber-600">{t("knowledge.indexedNo")}</span>}
                  </TableCell>
                  <TableCell className="text-muted-foreground text-xs tabular-nums">{fmtSize(d.bytes)}</TableCell>
                  <TableCell className="text-right">
                    <Button size="icon" variant="ghost" onClick={() => del(d.id)}>
                      <TrashIcon className="text-muted-foreground size-4" />
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
              {docs.length === 0 && (
                <TableRow>
                  <TableCell colSpan={5} className="text-muted-foreground py-8 text-center text-sm">
                    <BrainIcon className="mx-auto mb-2 size-8 opacity-40" />
                    {t("taskDetail.knowledge.empty")}
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      {/* upload */}
      <Dialog open={upOpen} onOpenChange={setUpOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t("knowledge.uploadTitle")}</DialogTitle>
            <DialogDescription>{t("knowledge.uploadFormats")}</DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-3 py-2">
            <div className="space-y-1.5">
              <Label>{t("knowledge.docCategory")}</Label>
              <Input value={category} onChange={(e) => setCategory(e.target.value)} placeholder={t("knowledge.docCategoryPlaceholder")} />
            </div>
            <input ref={fileRef} type="file" accept=".md,.markdown,.txt,.csv,.json,.docx,.pdf" hidden onChange={doUpload} />
            <Button onClick={() => fileRef.current?.click()} disabled={uploading}>
              {uploading ? <Loader2Icon className="animate-spin" /> : <FileUpIcon />} {t("knowledge.uploadFile")}
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      {/* new (paste text) */}
      <Dialog open={newOpen} onOpenChange={setNewOpen}>
        <DialogContent className="max-h-[85vh] overflow-y-auto sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>{t("knowledge.newDoc")}</DialogTitle>
          </DialogHeader>
          <div className="flex flex-col gap-3 py-2">
            <div className="space-y-1.5">
              <Label>{t("knowledge.docCategory")}</Label>
              <Input value={form.category} onChange={(e) => setForm({ ...form, category: e.target.value })} placeholder={t("knowledge.docCategoryPlaceholder")} />
            </div>
            <div className="space-y-1.5">
              <Label>{t("knowledge.docTitle")}</Label>
              <Input value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} />
            </div>
            <div className="space-y-1.5">
              <Label>{t("knowledge.docContent")}</Label>
              <Textarea value={form.content} onChange={(e) => setForm({ ...form, content: e.target.value })} rows={12} className="font-mono text-xs" />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setNewOpen(false)}>{t("knowledge.cancel")}</Button>
            <Button onClick={saveNew} disabled={!form.title.trim()}>{t("knowledge.save")}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}