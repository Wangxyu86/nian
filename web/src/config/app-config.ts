import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "念",
  version: packageJson.version,
  copyright: `© ${currentYear}, 念 Nian.`,
  meta: {
    title: "念 — 自主渗透测试控制台",
    description: "AI 驱动的自主渗透测试平台：授权范围硬约束、独立证据复核、随时可问一句。",
  },
};
