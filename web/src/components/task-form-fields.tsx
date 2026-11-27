"use client";

import * as React from "react";
import { useTranslation } from "react-i18next";

import { api } from "@/lib/api";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import type { LLMProfile, ScoreRubricRow } from "@/lib/types";

// ACTIVE_PROFILE is the sentinel Select value for "use the global active profile".
export const ACTIVE_PROFILE = "__active__";

// TaskFormValues is the shared shape edited by both the create-task and edit-task
// dialogs (task list + task detail). timeoutMin is the task-level timeout in
// minutes as a raw string (""/"0" = 不限时).
export interface TaskFormValues {
  name: string;
  description: string;
  goal: string;
  llmProfile: string; // ACTIVE_PROFILE sentinel or a profile id string
  timeoutMin: string;
  egress: string; // ""=跟随全局 | "proxy"=走全局代理 | "direct"=直连
  scope: string; // 测试范围（仅新建任务时生效）：域名/IP/网段，逗号或换行分隔
  scopeCompany: string; // 单位名称（可选），用于把范围挂到某个归因主体上
  rubricIds: string[]; // 评分标准集 id（可多选）；空 = 不按评分标准打、不算分
}

export const BLANK_TASK_FORM: TaskFormValues = {
  name: "",
  description: "",
  goal: "",
  llmProfile: ACTIVE_PROFILE,
  timeoutMin: "",
  egress: "",
  scope: "",
  scopeCompany: "",
  rubricIds: [],
};

// taskFormFromTask seeds the form from an existing task (edit flow). timeout is not
// serialized by the task-list endpoint, so timeoutMin falls back to "" when absent.
export function taskFormFromTask(task: {
  name?: string;
  description?: string;
  goal?: string;
  llm_profile_id?: number;
  timeout_seconds?: number;
  egress?: string;
}): TaskFormValues {
  return {
    name: task.name ?? "",
    description: task.description ?? "",
    goal: task.goal ?? "",
    llmProfile: task.llm_profile_id ? String(task.llm_profile_id) : ACTIVE_PROFILE,
    timeoutMin: task.timeout_seconds ? String(Math.floor(task.timeout_seconds / 60)) : "",
    egress: task.egress ?? "",
    // 测试范围只在新建时声明（改范围要有确认痕迹，走「测试范围」页或再次申请），
    // 编辑既有任务时这两项留空、界面上也不展示。
    scope: "",
    scopeCompany: "",
    // 评分标准在任务详情里换（换的时候会记录一条审计），这里不参与编辑。
    rubricIds: [],
  };
}

// taskFormToApi maps form values to the create/update API payload pieces.
export function taskFormToApi(v: TaskFormValues): {
  name: string;
  description: string;
  goal: string;
  timeoutSeconds: number;
  llmProfileId: number | undefined;
  egress: string;
  scope: string;
  scopeCompany: string;
  rubricIds: number[];
} {
  return {
    name: v.name.trim(),
    description: v.description.trim(),
    goal: v.goal.trim(),
    timeoutSeconds: Math.max(0, Math.floor(Number(v.timeoutMin) || 0)) * 60,
    llmProfileId: v.llmProfile === ACTIVE_PROFILE ? undefined : Number(v.llmProfile),
    egress: v.egress,
    scope: v.scope.trim(),
    scopeCompany: v.scopeCompany.trim(),
    rubricIds: v.rubricIds.map((s) => Number(s)).filter((n) => n > 0),
  };
}

interface Props {
  values: TaskFormValues;
  onChange: (patch: Partial<TaskFormValues>) => void;
  profiles: LLMProfile[];
  // idPrefix keeps DOM ids unique when more than one form is mounted.
  idPrefix?: string;
  // showGoalHint surfaces the "changing the goal steers subsequent planning" note
  // (edit flows only — pointless on create).
  showGoalHint?: boolean;
  // showScope surfaces the 测试范围/单位 fields. Only the create dialog passes it:
  // a task's scope is confirmed once at creation, changing it later must leave an
  // audit trail (测试范围 page / agent 申请 + 人工审批), not a silent form edit.
  showScope?: boolean;
  // showRubrics surfaces the 评分标准 multi-select (create only).
  showRubrics?: boolean;
}

// TaskFormFields renders the shared task field set used by the create-task and
// edit-task dialogs.
//
// 字段顺序是有讲究的：名称在最上面（人先说要打哪个任务，再填细节），
// 然后描述 → 目标 → 测试范围 → 评分标准 → 执行参数。用户按真实的思考顺序填，
// 不用来回找。
export function TaskFormFields({ values, onChange, profiles, idPrefix = "task", showGoalHint, showScope, showRubrics }: Props) {
  const { t } = useTranslation();
  const [rubrics, setRubrics] = React.useState<ScoreRubricRow[]>([]);
  const [rubricErr, setRubricErr] = React.useState("");

  React.useEffect(() => {
    if (!showRubrics) return;
    api
      .rubrics()
      .then(setRubrics)
      .catch((e) => setRubricErr((e as Error).message));
  }, [showRubrics]);

  function toggleRubric(id: number, on: boolean) {
    const key = String(id);
    const next = on ? [...values.rubricIds.filter((x) => x !== key), key] : values.rubricIds.filter((x) => x !== key);
    onChange({ rubricIds: next });
  }

  return (
    <div className="grid gap-4 py-2 sm:grid-cols-2">
      <div className="grid gap-2 sm:col-span-2">
        <Label htmlFor={`${idPrefix}-name`}>{t("tasks.name")}</Label>
        <Input
          id={`${idPrefix}-name`}
          placeholder={t("tasks.namePlaceholder")}
          value={values.name}
          onChange={(e) => onChange({ name: e.target.value })}
          data-1p-ignore
          data-lpignore="true"
        />
      </div>
      <div className="grid gap-2 sm:col-span-2">
        <Label htmlFor={`${idPrefix}-description`}>{t("tasks.description")}</Label>
        <Textarea
          id={`${idPrefix}-description`}
          className="max-h-40 overflow-y-auto"
          placeholder={t("tasks.descPlaceholder")}
          value={values.description}
          onChange={(e) => onChange({ description: e.target.value })}
          data-1p-ignore
          data-lpignore="true"
        />
      </div>
      <div className="grid gap-2 sm:col-span-2">
        <Label htmlFor={`${idPrefix}-goal`}>{t("tasks.goal")}</Label>
        <Textarea
          id={`${idPrefix}-goal`}
          className="max-h-40 overflow-y-auto"
          placeholder={t("tasks.goalPlaceholder")}
          value={values.goal}
          onChange={(e) => onChange({ goal: e.target.value })}
          data-1p-ignore
          data-lpignore="true"
        />
        {showGoalHint && (
          <p className="text-muted-foreground text-xs">{t("tasks.goalEditHint")}</p>
        )}
      </div>
      {showScope && (
        <>
          <div className="grid gap-2 sm:col-span-2">
            <Label htmlFor={`${idPrefix}-scope`}>{t("tasks.scope")}</Label>
            <Textarea
              id={`${idPrefix}-scope`}
              className="max-h-32 overflow-y-auto font-mono text-sm"
              placeholder={t("tasks.scopePlaceholder")}
              value={values.scope}
              onChange={(e) => onChange({ scope: e.target.value })}
              data-1p-ignore
              data-lpignore="true"
            />
          </div>
          <div className="grid gap-2 sm:col-span-2">
            <Label htmlFor={`${idPrefix}-scope-company`}>{t("tasks.scopeCompany")}</Label>
            <Input
              id={`${idPrefix}-scope-company`}
              placeholder={t("tasks.scopeCompany")}
              value={values.scopeCompany}
              onChange={(e) => onChange({ scopeCompany: e.target.value })}
              data-1p-ignore
              data-lpignore="true"
            />
            <p className="text-muted-foreground text-xs">{t("tasks.scopeHint")}</p>
          </div>
        </>
      )}
      {showRubrics && (
        <div className="grid gap-2 sm:col-span-2">
          <Label>{t("tasks.rubric")}</Label>
          <div className="max-h-40 overflow-y-auto rounded-md border px-3 py-2">
            {rubrics.length === 0 ? (
              <p className="text-muted-foreground py-2 text-xs">
                {rubricErr ? `${t("tasks.rubricLoadFail")}：${rubricErr}` : t("tasks.rubricEmpty")}
              </p>
            ) : (
              rubrics.map((rb) => (
                <label key={rb.id} className="flex cursor-pointer items-start gap-2 py-1.5">
                  <Checkbox
                    className="mt-0.5"
                    checked={values.rubricIds.includes(String(rb.id))}
                    onCheckedChange={(v) => toggleRubric(rb.id, v === true)}
                  />
                  <span className="text-sm leading-tight">
                    {rb.name}
                    <span className="text-muted-foreground ml-2 text-xs tabular-nums">
                      {t("tasks.rubricMeta", { n: rb.item_count, max: rb.max_points })}
                    </span>
                  </span>
                </label>
              ))
            )}
          </div>
          <p className="text-muted-foreground text-xs">{t("tasks.rubricHint")}</p>
        </div>
      )}
      <div className="grid gap-2 sm:col-span-2">
        <Label htmlFor={`${idPrefix}-llm-profile`}>{t("tasks.llmProfile")}</Label>
        <Select value={values.llmProfile} onValueChange={(v) => onChange({ llmProfile: v })}>
          <SelectTrigger id={`${idPrefix}-llm-profile`}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ACTIVE_PROFILE}>{t("tasks.useActiveProfile")}</SelectItem>
            {profiles.map((p) => (
              <SelectItem key={p.id} value={String(p.id)}>
                {p.name}
                {p.is_default ? t("tasks.activeSuffix") : ""} · {p.model}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <p className="text-muted-foreground text-xs">{t("tasks.llmProfileHint")}</p>
      </div>
      <div className="grid gap-2">
        <Label htmlFor={`${idPrefix}-timeout-min`}>{t("tasks.timeoutLabel")}</Label>
        <Input
          id={`${idPrefix}-timeout-min`}
          type="number"
          min={0}
          className="w-40"
          placeholder={t("tasks.timeoutPlaceholder")}
          value={values.timeoutMin}
          onChange={(e) => onChange({ timeoutMin: e.target.value })}
        />
        <p className="text-muted-foreground text-xs">{t("tasks.timeoutHint")}</p>
      </div>
      <div className="grid gap-2">
        <Label htmlFor={`${idPrefix}-egress`}>{t("tasks.egressLabel")}</Label>
        <Select value={values.egress || "follow"} onValueChange={(v) => onChange({ egress: v === "follow" ? "" : v })}>
          <SelectTrigger id={`${idPrefix}-egress`} className="w-56">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="follow">{t("tasks.egressFollow")}</SelectItem>
            <SelectItem value="proxy">{t("tasks.egressProxy")}</SelectItem>
            <SelectItem value="direct">{t("tasks.egressDirect")}</SelectItem>
          </SelectContent>
        </Select>
      </div>
    </div>
  );
}