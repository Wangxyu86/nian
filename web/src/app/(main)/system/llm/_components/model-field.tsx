"use client";

import * as React from "react";
import { Loader2Icon, SparklesIcon } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";

interface Props {
  /** 输入框 id，配合外部 <Label htmlFor> 使用 */
  id: string;
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
  /** 端点格式：openai / anthropic，决定探哪个路径 */
  provider: string;
  baseUrl: string;
  /** 新建时是用户刚填的 Key；编辑时留空则后端按 profileId 取库里的 */
  apiKey?: string;
  proxy?: string;
  profileId?: number;
  className?: string;
}

/**
 * 模型名输入 + 「获取模型」。
 *
 * 需求原话是「根据 API 和 URL 自动搜索选择模型，而不是手动填写」——但完全做成下拉会
 * 把「模型还没上线 / 代理不回列表 / 名字要手写变体」这些情况堵死。所以这里保留输入框，
 * 旁边给一个按钮：点一下按当前 base_url + key 问接口要列表，拿到后点候选就填进去。
 * 想手敲也可以，两条路都通。
 */
export function ModelField({ id, value, onChange, placeholder, provider, baseUrl, apiKey, proxy, profileId, className }: Props) {
  const { t } = useTranslation();
  const [loading, setLoading] = React.useState(false);
  const [models, setModels] = React.useState<string[]>([]);
  const [err, setErr] = React.useState("");
  const [endpoint, setEndpoint] = React.useState("");

  const load = React.useCallback(async () => {
    setLoading(true);
    setErr("");
    try {
      const r = await api.listLLMModels({
        provider,
        base_url: baseUrl,
        api_key: apiKey ?? "",
        proxy: proxy ?? "",
        profile_id: profileId,
      });
      if (!r.ok) {
        setModels([]);
        setErr(r.error || t("llm.models.failed"));
        return;
      }
      setModels(r.models ?? []);
      setEndpoint(r.endpoint ?? "");
      if ((r.models ?? []).length === 0) setErr(r.error || t("llm.models.empty"));
    } catch (e) {
      setModels([]);
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, [apiKey, baseUrl, profileId, provider, proxy, t]);

  const shown = React.useMemo(() => models.slice(0, 80), [models]);

  return (
    <div className="grid gap-1.5">
      <div className="flex gap-2">
        <Input
          id={id}
          className={`font-mono ${className ?? ""}`}
          placeholder={placeholder}
          value={value}
          onChange={(e) => onChange(e.target.value)}
        />
        <Button type="button" variant="outline" size="sm" className="shrink-0" disabled={loading} onClick={load}>
          {loading ? <Loader2Icon className="animate-spin" /> : <SparklesIcon />}
          {t("llm.models.fetch")}
        </Button>
      </div>
      {err ? <p className="text-destructive text-xs">{err}</p> : null}
      {shown.length > 0 ? (
        <div className="flex flex-wrap gap-1.5">
          {shown.map((m) => (
            <button
              key={m}
              type="button"
              onClick={() => onChange(m)}
              title={endpoint ? `${m}（来自 ${endpoint}）` : m}
              className={`rounded border px-1.5 py-0.5 font-mono text-xs transition-colors hover:bg-accent ${
                value === m ? "border-primary bg-primary/10" : "border-border"
              }`}
            >
              {m}
            </button>
          ))}
          {models.length > shown.length ? (
            <span className="self-center text-muted-foreground text-xs">
              {t("llm.models.more", { n: String(models.length - shown.length) })}
            </span>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
