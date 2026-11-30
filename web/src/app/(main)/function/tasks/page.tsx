"use client";

import * as React from "react";
import Link from "next/link";
import { toast } from "sonner";
import {
  PlusIcon,
  Trash2Icon,
  ArrowRightIcon,
  StarIcon,
  SearchIcon,
  XIcon,
  MoreHorizontalIcon,
  PauseIcon,
  PlayIcon,
  PencilIcon,
  RotateCwIcon,
} from "lucide-react";
import { useTranslation } from "react-i18next";

import { StatusBadge } from "@/components/status-badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  Sheet,
  SheetClose,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
  SheetTrigger,
} from "@/components/ui/sheet";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { TablePagination } from "@/components/table-pagination";
import {
  TaskFormFields,
  BLANK_TASK_FORM,
  taskFormFromTask,
  taskFormToApi,
  type TaskFormValues,
} from "@/components/task-form-fields";
import { ProjectKnowledgeUpload } from "@/components/project-knowledge-upload";
import { api } from "@/lib/api";
import type { Task, TaskStatus, LLMProfile } from "@/lib/types";

// fmtTokens renders a compact token count (1234 → 1.2k, 2_000_000 → 2M).
function fmtTokens(n: number): string {
  if (n >= 1_000_000) return (n / 1_000_000).toFixed(n >= 10_000_000 ? 0 : 1) + "M";
  if (n >= 1000) return (n / 1000).toFixed(n >= 10000 ? 0 : 1) + "k";
  return String(n);
}

// fmtDuration renders a run duration in seconds as a compact human string.
function fmtDuration(sec: number): string {
  if (sec <= 0) return "—";
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

// taskDuration is the task's run duration in seconds: created → now while running,
// created → completion for a finished task, else created → last activity. 0 when it
// never ran (no activity yet).
function taskDuration(task: Task, nowSec: number): number {
  const start = task.created_unix ?? 0;
  if (!start) return 0;
  const end =
    task.status === "running"
      ? nowSec
      : task.completed_unix && task.completed_unix > 0
        ? task.completed_unix
        : task.last_activity_unix ?? 0;
  return end > start ? end - start : 0;
}

// fmtDateTime renders a unix-seconds timestamp as a compact local date-time
// (MM-DD HH:mm), or "—" when unset.
function fmtDateTime(unix?: number): string {
  if (!unix || unix <= 0) return "—";
  const d = new Date(unix * 1000);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

const STATUS_VALUES: TaskStatus[] = [
  "created",
  "running",
  "paused",
  "done",
  "failed",
  "timeout",
];

export default function TasksPage() {
  const { t } = useTranslation();
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  // form is shared by the create dialog and the edit dialog (only one open at a time).
  const [form, setForm] = React.useState<TaskFormValues>(BLANK_TASK_FORM);
  const patchForm = React.useCallback(
    (p: Partial<TaskFormValues>) => setForm((f) => ({ ...f, ...p })),
    [],
  );
  const [open, setOpen] = React.useState(false); // create dialog
  const [draftId, setDraftId] = React.useState(""); // 项目知识暂存 key（新建任务上传后得到）
  const [editing, setEditing] = React.useState<Task | null>(null); // edit dialog target
  const [query, setQuery] = React.useState("");
  const [statusFilter, setStatusFilter] = React.useState<TaskStatus | "all">("all");
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(20);
  const [nowSec, setNowSec] = React.useState(() => Math.floor(Date.now() / 1000));

  const filtered = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    return tasks.filter((t) => {
      if (statusFilter !== "all" && t.status !== statusFilter) return false;
      if (!q) return true;
      return (
        t.description.toLowerCase().includes(q) ||
        t.goal.toLowerCase().includes(q) ||
        t.id.toLowerCase().includes(q)
      );
    });
  }, [tasks, query, statusFilter]);

  // reset to page 1 whenever filters change
  React.useEffect(() => { setPage(1); }, [query, statusFilter]);

  const paginated = React.useMemo(
    () => filtered.slice((page - 1) * pageSize, page * pageSize),
    [filtered, page, pageSize],
  );

  const load = React.useCallback(() => {
    api.tasks()
      .then((r) => {
        setTasks(r.tasks.map((t) => (t.id === r.active ? { ...t, active: true } : t)));
      })
      .catch(() => {});
  }, []);

  React.useEffect(() => {
    load();
    const i = setInterval(load, 3000);
    return () => clearInterval(i);
  }, [load]);

  // load LLM profiles once for the create-task profile picker.
  React.useEffect(() => {
    api.llmProfiles().then(setProfiles).catch(() => setProfiles([]));
  }, []);

  // tick every second so running tasks' 运行时长 counts up live.
  React.useEffect(() => {
    const i = setInterval(() => setNowSec(Math.floor(Date.now() / 1000)), 1000);
    return () => clearInterval(i);
  }, []);

  async function createTask() {
    const v = taskFormToApi(form);
    if (!v.description || !v.goal) {
      toast.error(t("tasks.toast.fillDescGoal"));
      return;
    }
    try {
      await api.createTask(v.name, v.description, v.goal, v.llmProfileId, v.timeoutSeconds, v.egress, draftId, v.scope, v.scopeCompany, v.rubricIds);
      toast.success(t("tasks.toast.created"));
      setForm(BLANK_TASK_FORM);
      setDraftId("");
      setOpen(false);
      load();
    } catch (e) {
      toast.error(t("tasks.toast.createFailed", { msg: (e as Error).message }));
    }
  }

  function openEdit(task: Task) {
    setForm(taskFormFromTask(task));
    setEditing(task);
  }

  async function saveEdit() {
    if (!editing) return;
    const v = taskFormToApi(form);
    if (!v.description || !v.goal) {
      toast.error(t("tasks.toast.fillDescGoal"));
      return;
    }
    try {
      await api.updateTask(editing.id, {
        name: v.name,
        description: v.description,
        goal: v.goal,
        timeout_seconds: v.timeoutSeconds,
        llm_profile_id: v.llmProfileId ?? null,
        egress: v.egress,
      });
      toast.success(t("tasks.saved"));
      setEditing(null);
      load();
    } catch (e) {
      toast.error(t("tasks.saveFailed", { msg: (e as Error).message }));
    }
  }

  async function control(id: string, action: "pause" | "resume" | "rerun") {
    try {
      await api.controlTask(id, action);
      toast.success(
        action === "rerun"
          ? t("tasks.rerunToast")
          : action === "pause"
            ? t("tasks.pauseToast")
            : t("tasks.resumeToast"),
      );
      load();
    } catch (e) {
      toast.error(t("tasks.opFailed", { msg: (e as Error).message }));
    }
  }

  async function deleteTask(id: string) {
    try {
      await api.deleteTask(id);
      toast.success(t("tasks.toast.deleted"));
      load();
    } catch (e) {
      toast.error(t("tasks.toast.deleteFailed", { msg: (e as Error).message }));
    }
  }

  return (
    <Card>
      <CardContent className="flex flex-col gap-4 px-0 pt-6">
        <div className="flex flex-wrap items-center gap-2 px-4 lg:px-6">
          <div className="relative w-full sm:max-w-xs">
            <SearchIcon className="text-muted-foreground pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2" />
            <Input
              placeholder={t("tasks.searchPlaceholder")}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              className="pl-8"
            />
            {query && (
              <button
                type="button"
                onClick={() => setQuery("")}
                aria-label={t("tasks.clearSearch")}
                className="text-muted-foreground hover:text-foreground absolute top-1/2 right-2 -translate-y-1/2"
              >
                <XIcon className="size-4" />
              </button>
            )}
          </div>
          <Select value={statusFilter} onValueChange={(v) => setStatusFilter(v as TaskStatus | "all")}>
            <SelectTrigger className="w-36">
              <SelectValue placeholder={t("common.status")} />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{t("tasks.allStatus")}</SelectItem>
              {STATUS_VALUES.map((s) => (
                <SelectItem key={s} value={s}>
                  {t(`status.task.${s}`)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <span className="text-muted-foreground text-xs tabular-nums">
            {t("tasks.filterCount", { filtered: filtered.length, total: tasks.length })}
          </span>
          <Sheet
            open={open}
            onOpenChange={(o) => {
              if (o) {
                setForm(BLANK_TASK_FORM); // fresh form each time create opens
                setDraftId(""); // 新一次新建：清掉上次的项目知识暂存
              }
              setOpen(o);
            }}
          >
            <SheetTrigger asChild>
              <Button size="sm" className="ml-auto">
                <PlusIcon /> {t("tasks.newTask")}
              </Button>
            </SheetTrigger>
            <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-3xl">
              <SheetHeader className="border-b">
                <SheetTitle>{t("tasks.newTask")}</SheetTitle>
                <SheetDescription>
                  {t("tasks.dialogDesc")}
                </SheetDescription>
              </SheetHeader>
              <div className="flex-1 overflow-y-auto px-6 py-4">
                <TaskFormFields
                  idPrefix="create"
                  values={form}
                  onChange={patchForm}
                  profiles={profiles}
                  showScope
                  showRubrics
                />
                <div className="mt-6 border-t pt-6">
                  <ProjectKnowledgeUpload draftId={draftId} onDraftChange={setDraftId} />
                </div>
              </div>
              <SheetFooter className="flex-row justify-end border-t">
                <SheetClose asChild>
                  <Button variant="outline">{t("common.cancel")}</Button>
                </SheetClose>
                <Button onClick={createTask}>{t("common.create")}</Button>
              </SheetFooter>
            </SheetContent>
          </Sheet>
        </div>

        {tasks.length === 0 ? (
          <div className="text-muted-foreground mx-4 flex items-center justify-center rounded-lg border border-dashed py-20 text-sm lg:mx-6">
            {t("tasks.emptyNoTasks")}
          </div>
        ) : filtered.length === 0 ? (
          <div className="text-muted-foreground mx-4 flex items-center justify-center rounded-lg border border-dashed py-20 text-sm lg:mx-6">
            {t("tasks.emptyNoMatch")}
          </div>
        ) : (
          <Table className="**:data-[slot='table-cell']:px-4 **:data-[slot='table-head']:px-4">
            <TableHeader className="[&_tr]:border-t">
              <TableRow>
                <TableHead>{t("tasks.name")}</TableHead>
                <TableHead>{t("tasks.description")}</TableHead>
                <TableHead>{t("tasks.goal")}</TableHead>
                <TableHead>{t("common.status")}</TableHead>
                <TableHead className="text-center">{t("tasks.goalProgress")}</TableHead>
                    <TableHead className="text-center">{t("tasks.score")}</TableHead>
                <TableHead className="text-right">{t("common.createdAt")}</TableHead>
                <TableHead className="text-right">{t("tasks.duration")}</TableHead>
                <TableHead className="text-right">Token</TableHead>
                <TableHead className="sticky right-0 z-10 bg-card text-right shadow-[-1px_0_0_0_hsl(var(--border))]">{t("common.actions")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {paginated.map((task) => (
                <TableRow key={task.id} className="group border-border/60">
                  <TableCell className="font-medium">
                    {/* 名称放最左：一排任务扫过去，人先认出"这是哪个单位的"，再看细节。 */}
                    <div className="flex max-w-xs items-center gap-2">
                      <span className="truncate" title={task.name || task.description}>
                        {task.name || task.description || "—"}
                      </span>
                      {task.active && (
                        <StarIcon className="size-4 shrink-0 fill-amber-400 text-amber-400" />
                      )}
                    </div>
                    <code className="text-muted-foreground font-mono text-[11px]">#{task.id}</code>
                  </TableCell>
                  <TableCell className="text-muted-foreground max-w-xs truncate" title={task.description}>
                    {task.description || "—"}
                  </TableCell>
                  <TableCell className="text-muted-foreground max-w-xs truncate">{task.goal}</TableCell>
                  <TableCell>
                    <div className="flex flex-col items-start gap-1">
                      {/* 暂停中的任务后端 status 仍是 running（pause 只设 paused 标记，
                          任务本身并未结束）；直接渲染 status 会让用户以为它还在干活，
                          所以这里优先显示 paused。 */}
                      <StatusBadge
                        domain="task"
                        value={task.paused && task.status === "running" ? "paused" : task.status}
                        dot
                      />
                      {/* blocked = 引擎自己停的，超时收尾也会写 note。理由必须就在列表上，
                          不能藏在详情页里，否则用户只会看到"停在那儿了"却不知道为什么。
                          只判 blocked 会漏掉 timeout，所以这里只看 note 有没有值
                          （重新运行时后端会清空它，不会有过期理由）。 */}
                      {task.status_note ? (
                        <span
                          className="text-muted-foreground line-clamp-2 max-w-[15rem] text-xs leading-snug"
                          title={task.status_note}
                        >
                          {task.status_note}
                        </span>
                      ) : null}
                    </div>
                  </TableCell>
                  <TableCell className="text-muted-foreground text-center text-xs tabular-nums">
                    {typeof task.goals_total === "number" && task.goals_total > 0
                      ? `${task.goals_met}/${task.goals_total}`
                      : <span className="text-muted-foreground">—</span>}
                  </TableCell>
                  {/* 得分列：挂了评分标准的任务、或手动导入过评分项的任务才有值；
                      两者都没有就是普通渗透任务，显示 —（不是 0，别让人误以为一分没拿到）。
                      口径是参考值：agent 声称得分点即累加，不做人工复核。 */}
                  <TableCell className="text-center text-xs tabular-nums">
                    {(task.rubrics ?? 0) > 0 || (task.score_items ?? 0) > 0 ? (
                      <span className="inline-flex flex-col items-center leading-tight">
                        <span className="font-medium">{task.score_points ?? 0}</span>
                        {(task.score_items ?? 0) > 0 && (
                          <span className="text-[11px] text-muted-foreground">
                            {task.score_items} 条
                          </span>
                        )}
                      </span>
                    ) : (
                      <span className="text-muted-foreground">—</span>
                    )}
                  </TableCell>
                  <TableCell className="text-muted-foreground text-right text-xs whitespace-nowrap tabular-nums">
                    {fmtDateTime(task.created_unix)}
                  </TableCell>
                  <TableCell className="text-right text-xs whitespace-nowrap tabular-nums">
                    {(() => {
                      const secs = taskDuration(task, nowSec);
                      if (secs <= 0) return <span className="text-muted-foreground">—</span>;
                      return (
                        <span className={task.status === "running" ? "text-foreground" : "text-muted-foreground"}>
                          {fmtDuration(secs)}
                        </span>
                      );
                    })()}
                  </TableCell>
                  <TableCell
                    className="text-right text-xs whitespace-nowrap tabular-nums"
                    title={
                      task.tokens
                        ? t("tasks.tokenTooltip", {
                            input: task.tokens.input_tokens,
                            cache: task.tokens.cache_read_tokens,
                            output: task.tokens.output_tokens,
                          })
                        : undefined
                    }
                  >
                    {task.tokens ? (
                      <span className="text-muted-foreground">
                        {t("tasks.tokenIn")} <span className="text-foreground">{fmtTokens(task.tokens.input_tokens)}</span>
                        {` · ${t("tasks.tokenCache")} `}
                        <span className="text-foreground">{fmtTokens(task.tokens.cache_read_tokens)}</span>
                        {` · ${t("tasks.tokenOut")} `}
                        <span className="text-foreground">{fmtTokens(task.tokens.output_tokens)}</span>
                      </span>
                    ) : (
                      "—"
                    )}
                  </TableCell>
                  <TableCell className="sticky right-0 z-10 bg-card text-right shadow-[-1px_0_0_0_hsl(var(--border))] group-hover:bg-muted/50">
                    {(() => {
                      const terminal = ["done", "failed", "timeout"].includes(task.status);
                      const blocked = task.status === "blocked";
                      const paused = !!task.paused;
                      const stalled = !!task.stalled || task.engine_mode === "stalled";
                      const stopped = terminal || stalled || blocked;
                      return (
                        <div className="flex items-center justify-end gap-2">
                          <Button asChild size="sm">
                            <Link href={`/function/tasks/detail?id=${task.id}`}>
                              {t("tasks.enter")} <ArrowRightIcon />
                            </Link>
                          </Button>
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button size="icon" variant="outline" aria-label={t("common.actions")}>
                                <MoreHorizontalIcon />
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end">
                              {!terminal && !blocked && (
                                <DropdownMenuItem
                                  onSelect={() => control(task.id, paused ? "resume" : "pause")}
                                >
                                  {paused ? <PlayIcon /> : <PauseIcon />}
                                  {paused ? t("tasks.resume") : t("tasks.pause")}
                                </DropdownMenuItem>
                              )}
                              {/* blocked 用「继续运行」而不是「重跑」：它只是停在那儿，
                                  探索图是完整的，重跑会重置时钟、白白丢掉已跑过的时间片。 */}
                              {blocked && (
                                <DropdownMenuItem onSelect={() => control(task.id, "resume")}>
                                  <PlayIcon /> {t("tasks.resume")}
                                </DropdownMenuItem>
                              )}
                              {stopped && (
                                <DropdownMenuItem onSelect={() => control(task.id, "rerun")}>
                                  <RotateCwIcon /> {t("tasks.rerun")}
                                </DropdownMenuItem>
                              )}
                              <DropdownMenuItem onSelect={() => openEdit(task)}>
                                <PencilIcon /> {t("tasks.edit")}
                              </DropdownMenuItem>
                              <DropdownMenuSeparator />
                              <DropdownMenuItem
                                variant="destructive"
                                onSelect={() => deleteTask(task.id)}
                              >
                                <Trash2Icon /> {t("common.delete")}
                              </DropdownMenuItem>
                            </DropdownMenuContent>
                          </DropdownMenu>
                        </div>
                      );
                    })()}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
        <TablePagination
          page={page}
          pageSize={pageSize}
          total={filtered.length}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
        />
      </CardContent>

      {/* Edit task dialog — shares the create form fields + state. */}
      <Sheet open={editing !== null} onOpenChange={(o) => { if (!o) setEditing(null); }}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-3xl">
          <SheetHeader className="border-b">
            <SheetTitle>{t("tasks.editTitle")}</SheetTitle>
            <SheetDescription>{t("tasks.editDialogDesc")}</SheetDescription>
          </SheetHeader>
          <div className="flex-1 overflow-y-auto px-6 py-4">
            <TaskFormFields
              idPrefix="edit"
              values={form}
              onChange={patchForm}
              profiles={profiles}
              showGoalHint
            />
          </div>
          <SheetFooter className="flex-row justify-end border-t">
            <Button variant="outline" onClick={() => setEditing(null)}>
              {t("common.cancel")}
            </Button>
            <Button onClick={saveEdit}>{t("common.save")}</Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>
    </Card>
  );
}
