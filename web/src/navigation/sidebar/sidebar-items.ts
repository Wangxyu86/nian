import {
  Activity,
  Bot,
  Brain,
  Bug,
  ClipboardCheck,
  ClipboardList,
  FileText,
  FolderSync,
  Gauge,
  LayoutDashboard,
  type LucideIcon,
  MessageSquare,
  Network,
  Plug,
  ScrollText,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Target,
  UsersRound,
  Wrench,
} from "lucide-react";

export type NavBadge = "new" | "soon";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainItem[];
}

// 导航按「用户心智路径」分组，而不是按功能/系统二分：
//   概览 → 作业（一次测试的推进） → 资产与知识（长期沉淀） → 治理（边界与交付） → 系统（平台自身）。
// 每组 2-7 项，扫读时不需要在 20 项里找目标。分组标题走 i18n（navGroup.<id>）。
export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: "概览",
    items: [
      { id: "dashboard", title: "仪表盘", url: "/dashboard", icon: LayoutDashboard },
      { id: "chat", title: "对话", url: "/chat", icon: MessageSquare },
    ],
  },
  {
    id: 2,
    label: "作业",
    items: [
      { id: "tasks", title: "任务", url: "/function/tasks", icon: Target },
      { id: "findings", title: "发现", url: "/function/findings", icon: Bug },
      { id: "traffic", title: "流量", url: "/function/traffic", icon: Activity },
    ],
  },
  {
    id: 3,
    label: "资产与知识",
    items: [
      { id: "assets", title: "资产", url: "/function/assets", icon: Network },
      { id: "sync", title: "资产同步", url: "/function/sync", icon: FolderSync },
      { id: "knowledge", title: "知识库", url: "/system/knowledge", icon: Brain },
      { id: "knowledge-review", title: "知识审核", url: "/system/knowledge/review", icon: ClipboardCheck },
    ],
  },
  {
    id: 4,
    label: "治理与交付",
    items: [
      { id: "scope", title: "授权范围", url: "/system/scope", icon: ShieldCheck },
      { id: "intercept", title: "拦截规则", url: "/system/intercept", icon: ShieldAlert },
      { id: "approvals", title: "审批记录", url: "/system/intercept/approvals", icon: ClipboardList },
      { id: "reports", title: "报告管理", url: "/system/reports", icon: FileText },
      { id: "logs", title: "日志", url: "/system/logs", icon: ScrollText },
    ],
  },
  {
    id: 5,
    label: "系统",
    items: [
      { id: "usage", title: "用量与成本", url: "/system/usage", icon: Gauge },
      { id: "llm", title: "LLM", url: "/system/llm", icon: Brain },
      { id: "agents", title: "Agent", url: "/system/agents", icon: Bot },
      { id: "mcp", title: "MCP", url: "/system/mcp", icon: Plug },
      { id: "skills", title: "Skill", url: "/system/skills", icon: Sparkles },
      { id: "tools", title: "工具", url: "/system/tools", icon: Wrench },
      { id: "rbac", title: "用户管理", url: "/system/rbac", icon: UsersRound },
      { id: "settings", title: "系统配置", url: "/system/settings", icon: Settings2 },
    ],
  },
];