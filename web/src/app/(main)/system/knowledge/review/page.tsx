"use client";

// 知识审核与知识包。
//
// 这个页面的存在理由：知识库里的一段话最终会进模型上下文，等于"能改变 agent 决策
// 的输入"。所以"谁能进检索"必须有人负责——新导入的文档落 draft，人工放行才 active；
// 发布与撤回都以整包为单位，撤回不会漏掉任何一篇。

import * as React from "react";
import { toast } from "sonner";
import { CheckIcon, PackageIcon, PlusIcon, RefreshCwIcon, UndoIcon, XIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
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
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { KnowledgeDoc, KnowledgePackRow } from "@/lib/types";

export default function KnowledgeReviewPage() {
  const [packs, setPacks] = React.useState<KnowledgePackRow[]>([]);
  const [docs, setDocs] = React.useState<KnowledgeDoc[]>([]);
  const [counts, setCounts] = React.useState({ pending: 0, active: 0, archived: 0 });
  const [requireReview, setRequireReview] = React.useState(true);
  const [loading, setLoading] = React.useState(true);
  const [busy, setBusy] = React.useState(false);
  const [createOpen, setCreateOpen] = React.useState(false);
  const [form, setForm] = React.useState({ name: "", version: "", description: "" });

  const load = React.useCallback(async () => {
    try {
      const [p, all] = await Promise.all([api.knowledgePacks(), api.knowledgeDocs()]);
      setPacks(p.packs ?? []);
      setCounts({ pending: p.pending ?? 0, active: p.active ?? 0, archived: p.archived ?? 0 });
      setRequireReview(p.require_review !== false);
      setDocs(all ?? []);
    } catch (e) {
      toast.error("读取失败: " + (e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
    const t = setInterval(() => void load(), 15000);
    return () => clearInterval(t);
  }, [load]);

  const pending = docs.filter((d) => d.status === "draft");
  const packName = React.useCallback(
    (id?: number) => packs.find((p) => p.id === id)?.name ?? "—",
    [packs],
  );

  async function setStatus(id: number, status: string) {
    setBusy(true);
    try {
      await api.setKnowledgeDocStatus(id, status);
      toast.success(status === "active" ? "已放行，agent 检索可见" : "已下线");
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function packAction(kind: "publish" | "archive" | "restore", id: number) {
    setBusy(true);
    try {
      const r =
        kind === "publish"
          ? await api.publishKnowledgePack(id)
          : kind === "archive"
            ? await api.archiveKnowledgePack(id)
            : await api.restoreKnowledgePack(id);
      toast.success(
        kind === "publish"
          ? `已发布，${(r as { published_docs: number }).published_docs} 篇生效`
          : kind === "archive"
            ? `已撤回，${(r as { archived_docs: number }).archived_docs} 篇下线`
            : `已恢复，${(r as { restored_docs: number }).restored_docs} 篇重新生效`,
      );
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function createPack() {
    if (!form.name.trim()) {
      toast.error("名称不能为空");
      return;
    }
    setBusy(true);
    try {
      await api.createKnowledgePack(form);
      toast.success("已创建草稿包");
      setCreateOpen(false);
      setForm({ name: "", version: "", description: "" });
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-6 p-6">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold">知识审核</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            只有「生效中」的知识会被 agent 检索到。新导入的文档默认待审，人工放行后才生效；
            发布与撤回都以整包为单位。
          </p>
        </div>
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2 text-sm">
            <Switch
              checked={requireReview}
              onCheckedChange={async (v) => {
                setBusy(true);
                try {
                  const cfg = await api.setKnowledgeReview(v);
                  setRequireReview(cfg.require_review !== false);
                  toast.success(v ? "已开启审核：新导入需放行" : "已关闭审核：新导入直接生效");
                } catch (e) {
                  toast.error((e as Error).message);
                } finally {
                  setBusy(false);
                }
              }}
            />
            <span className="text-muted-foreground">导入需审核</span>
          </div>
          <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading || busy}>
            <RefreshCwIcon className="mr-1 size-4" /> 刷新
          </Button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>待审核</CardDescription>
            <CardTitle className="text-2xl">{counts.pending}</CardTitle>
          </CardHeader>
          <CardContent className="pt-0 text-xs text-muted-foreground">未放行，agent 检索不到</CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>生效中</CardDescription>
            <CardTitle className="text-2xl">{counts.active}</CardTitle>
          </CardHeader>
          <CardContent className="pt-0 text-xs text-muted-foreground">可被 planner/worker 检索</CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>已下线</CardDescription>
            <CardTitle className="text-2xl">{counts.archived}</CardTitle>
          </CardHeader>
          <CardContent className="pt-0 text-xs text-muted-foreground">保留内容，不进检索</CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="flex flex-row items-center justify-between">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <PackageIcon className="size-4" /> 知识包
            </CardTitle>
            <CardDescription>一批知识整体发布 / 撤回；撤回后可用「恢复」还原</CardDescription>
          </div>
          <Button size="sm" onClick={() => setCreateOpen(true)}>
            <PlusIcon className="mr-1 size-4" /> 新建包
          </Button>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>名称</TableHead>
                <TableHead>版本</TableHead>
                <TableHead>状态</TableHead>
                <TableHead>文档</TableHead>
                <TableHead>发布人</TableHead>
                <TableHead className="text-right">操作</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {packs.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="text-center text-sm text-muted-foreground">
                    还没有知识包
                  </TableCell>
                </TableRow>
              ) : (
                packs.map((p) => (
                  <TableRow key={p.id}>
                    <TableCell className="font-medium">{p.name}</TableCell>
                    <TableCell className="text-muted-foreground">{p.version || "—"}</TableCell>
                    <TableCell>
                      <Badge variant={p.status === "published" ? "default" : p.status === "archived" ? "secondary" : "outline"}>
                        {p.status === "published" ? "已发布" : p.status === "archived" ? "已撤回" : "草稿"}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-muted-foreground">
                      {p.docs} 篇{p.drafts > 0 ? `（待审 ${p.drafts}）` : ""}
                    </TableCell>
                    <TableCell className="text-muted-foreground">{p.published_by || "—"}</TableCell>
                    <TableCell className="text-right">
                      {p.status !== "published" ? (
                        <Button size="sm" variant="outline" disabled={busy} onClick={() => void packAction("publish", p.id)}>
                          <CheckIcon className="mr-1 size-3.5" /> 发布
                        </Button>
                      ) : (
                        <Button size="sm" variant="outline" disabled={busy} onClick={() => void packAction("archive", p.id)}>
                          <XIcon className="mr-1 size-3.5" /> 撤回
                        </Button>
                      )}
                      {p.status === "archived" ? (
                        <Button
                          size="sm"
                          variant="ghost"
                          className="ml-2"
                          disabled={busy}
                          onClick={() => void packAction("restore", p.id)}
                        >
                          <UndoIcon className="mr-1 size-3.5" /> 恢复
                        </Button>
                      ) : null}
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">待审核文档（{pending.length}）</CardTitle>
          <CardDescription>放行后才会被检索；下线可随时撤回一篇已生效的文档</CardDescription>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>标题</TableHead>
                <TableHead>分类</TableHead>
                <TableHead>知识包</TableHead>
                <TableHead>来源</TableHead>
                <TableHead className="text-right">操作</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pending.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={5} className="text-center text-sm text-muted-foreground">
                    没有待审核的文档
                  </TableCell>
                </TableRow>
              ) : (
                pending.map((d) => (
                  <TableRow key={d.id}>
                    <TableCell className="max-w-[380px] truncate font-medium" title={d.title}>
                      {d.title || `#${d.id}`}
                    </TableCell>
                    <TableCell className="text-muted-foreground">{d.category || "—"}</TableCell>
                    <TableCell className="text-muted-foreground">{packName(d.pack_id)}</TableCell>
                    <TableCell className="text-muted-foreground">{d.source}</TableCell>
                    <TableCell className="text-right">
                      <Button size="sm" disabled={busy} onClick={() => void setStatus(d.id, "active")}>
                        <CheckIcon className="mr-1 size-3.5" /> 放行
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        className="ml-2"
                        disabled={busy}
                        onClick={() => void setStatus(d.id, "archived")}
                      >
                        <XIcon className="mr-1 size-3.5" /> 下线
                      </Button>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>新建知识包</DialogTitle>
            <DialogDescription>先把这一批文档归入包里，再整包发布</DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="space-y-1">
              <Label>名称</Label>
              <Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="HW2026 军火库" />
            </div>
            <div className="space-y-1">
              <Label>版本</Label>
              <Input value={form.version} onChange={(e) => setForm({ ...form, version: e.target.value })} placeholder="v3" />
            </div>
            <div className="space-y-1">
              <Label>说明</Label>
              <Textarea
                value={form.description}
                onChange={(e) => setForm({ ...form, description: e.target.value })}
                placeholder="来源、审核人、适用范围"
                rows={3}
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setCreateOpen(false)}>
              取消
            </Button>
            <Button onClick={() => void createPack()} disabled={busy}>
              创建
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
