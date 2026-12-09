<div align="center">

# 🦊 念 · Nian 二开版

**面向企业内网的授权渗透测试平台**

从侦察到报告交付，多智能体自主推进 · 全程留痕 · 随时可介入 · 结果可复盘

中文 | [English](README.en.md) | [日本語](README.ja.md)

[![License](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/Wangxyu86/nian?color=success)](https://github.com/Wangxyu86/nian/releases/latest)
[![Go](https://img.shields.io/badge/Go-1.24+-00ADD8?logo=go&logoColor=white)](go.mod)

<img src="screenshots/login.png" alt="念 · Nian" width="860" />

</div>

---

## 这是什么

「念」是我们在 Nian 基础上做的**内部二开版**，用于授权范围内的内网安全验证与演练。

给定一个授权目标，平台由**规划器 / 工作者 / 主控**三个角色协同推进：规划器负责把目标拆成意图，工作者领取意图去执行并把结果写回，写回触发下一轮，直到目标被证据证明为止。全程每一步请求、响应与结论都落库，事后可逐条复盘。

我们在这套底座上补的重点不是"挖得更多"，而是**边界可控、结论可信、交付完整**：

- **边界可控**——任务没声明授权范围就一律拦下，范围只接受内网网段；
- **结论可信**——"完成"不是模型说了算，要过独立复核，证据不够就不算完成；
- **交付完整**——任务结束自动出 Word 报告，漏洞带请求响应原文与复现步骤。

## 下载与安装

### 方式一：从 Releases 下载（推荐）

到 **[Releases](https://github.com/Wangxyu86/nian/releases/latest)** 下载对应平台与架构的包，例如 `nian-v2.1.3-linux-amd64.zip`（另提供 linux/arm64、darwin/amd64、darwin/arm64、windows/amd64）。

包里是**单文件二进制**（已内嵌前端与全部技能，不需要另外部署网页服务）：

```bash
unzip nian-v2.1.3-linux-amd64.zip
cd nian-v2.1.3-linux-amd64
sudo ./install.sh        # 建库、装 systemd 单元、准备数据目录
sudo systemctl start nian
```

浏览器打开 `http://<主机>:8787`，首次进入会跳到 `/setup`，**由你自己设置管理员密码——平台不预置任何默认口令**。

依赖只有两项：**PostgreSQL 16（含 pgvector 扩展）**；生成 `.docx` 报告需要 `python3` + `python-docx`（缺库时报告会退化，不影响扫描与取证）。

> **关于「一键更新」**：仓库是私有的，GitHub 对私有仓库的匿名请求一律返回 404。因此首次使用需在「系统配置 → 版本与更新 → 仓库访问令牌」里填一枚**只读** GitHub 令牌（细粒度 PAT，仅需该仓库的 `Contents: Read`）。配置一次即长期有效，之后可在此页直接检查并升级到最新版本。也可用环境变量 `NIAN_UPDATE_TOKEN` 注入，优先级高于界面配置。

> 仓库是 Private，同事要下载需先在 `Settings → Collaborators` 里被邀请，或由你把 zip 拷给他。

### 方式二：Docker

仓库内 `docker-compose.yml` 与 `.env.example` 沿用上游部署方式：

```bash
cp .env.example .env            # 设置 POSTGRES_PASSWORD
docker compose up -d
```

### 方式三：从源码构建

前置：Go 1.26+ / Node 22+ / PostgreSQL 16（含 pgvector）/ Python 3（报告渲染）。

```bash
cd web && NEXT_EXPORT=1 npx next build && cd ..
mkdir -p server/webui/dist && cp -r web/out/. server/webui/dist/     # 内嵌前端
cp -r skills/. server/skillsdist/                                     # 内嵌技能
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags embedui -trimpath -o nian ./cmd/nian
```

> **必须带 `-tags embedui`。** 少了这个标签编出来的是空壳：前端 404「未内嵌」、技能一个都不进二进制。
> 另外在 Windows 上构建时，`server/skillsdist` 建议加进 Defender 排除列表——个别知识文档含 payload 示例，会被当成病毒拦截（误报），导致内嵌缺文件。

## 二开版做了什么

| 方向 | 说明 |
| --- | --- |
| **授权闸门（RoE）** | 三层校验 + 审批：任务未声明 `scope` 默认全拦，范围只接受内网网段，越界操作当场拒绝并留痕 |
| **完成判定独立复核** | 规划器声称达成后由复核器校验证据；目标里「不做登录尝试」这类**否定分句**不会被误读成「要求拿到权限」 |
| **评分项状态机 / blocked** | 连续规划失败不再无限空转，明确停在 `blocked` 并写明原因 |
| **停机说明** | 超时收尾、被拦、中断都会写下「为什么停」，任务列表与详情页直接可见；点「继续运行」可按原进度续跑 |
| **自动出报告** | 任务结束（正常完成或超时收尾）自动生成 `.docx`；已有报告或零发现则跳过，不刷垃圾文件 |
| **断流重试** | 流式响应还没吐出内容就断时按配置重放；已经吐过字则不重放，避免下游重复文本 |
| **中间产物加固** | 降权执行的 Bash 带 `umask 077`；历史散落产物收归 `root 600`，沙箱用户读不到别人的工作目录 |
| **系统更新** | 从 GitHub 检查并一键升级（含私有仓库令牌接入）；更新地址可配置（只接受 GitHub 仓库），后台按小时自动检查新版本，失败回滚、不动数据 |
| **技能与知识库** | 内置技能库（含 Kali 工具链速查、内网靶场手册），全局 + 任务双层 pgvector 检索 |
| **界面三语** | 简体 / 繁体 / 英文 |

详细的版本更新记录见 [`CHANGELOG.md`](CHANGELOG.md)，配置与使用说明见 [`Nian-二开说明.md`](Nian-二开说明.md)。

## 界面

| 仪表盘（五组导航 · 通知中心 · 语义化统计卡） | 任务 |
| :---: | :---: |
| ![仪表盘](screenshots/dashboard.png) | ![任务](screenshots/tasks.png) |

| 发现（按利用链分步） | 流量（真实报文） |
| :---: | :---: |
| ![发现](screenshots/findings.png) | ![流量](screenshots/traffic.png) |

| 用量与成本（按时间窗 / 按 LLM 配置） | 登录 |
| :---: | :---: |
| ![用量与成本](screenshots/usage.png) | ![登录](screenshots/login.png) |

## 技术架构

Go 单体后端（`go:embed` 内嵌前端）+ PostgreSQL，核心是**双图**：全局共享的**资产图**（跨任务的资产真值）与每个任务独立的**探索图**（目标 / 意图 / 事实 / 漏洞的推进血缘）。两图靠锚点互连，引擎事件驱动——图一变就唤醒规划器派意图，工作者执行后写回，写回再触发下一轮。

```mermaid
flowchart TB
  subgraph FE[前端 · Next.js 静态导出 · go:embed 内嵌]
    UI[仪表盘 / 任务 / 发现 / 资产 / 流量 / 报告 / 知识库]
  end
  subgraph SRV[server · Go net/http]
    API[REST /api · JWT · SSE]
    ENG[engine 事件驱动调度]
  end
  subgraph AG[多智能体]
    PL[planner · 只产意图]
    WK[worker ×N · 执行]
    MA[mainagent · 人机接口]
  end
  subgraph DB[PostgreSQL]
    AGRAPH[资产图 · 全局]
    EGRAPH[探索图 · 每任务]
  end
  SUB[MITM 流量录制 · 授权闸门 · 报告渲染 · 知识库 RAG]
  UI --> API --> ENG --> PL & WK
  API --> MA
  PL & WK & MA --> DB
  WK --> SUB
```

## 配套测试环境

我们另外做了一个「导入即用」的 Kali 测试虚拟机（内置三个漏洞靶场：园区门户 8100、CRM API 8200、门户命令注入 8090 + 内网办公系统 8091），用于内部演练与功能回归。**该镜像体积 33 GB，不随 GitHub Release 发布**，需要时单独索取。

## 上游与许可

本项目基于 [AntiFox-AI/antifox](https://github.com/AntiFox-AI/antifox) 二次开发；Nian 又源自开源项目 [ARTEX](https://github.com/Autumn-27/ARTEX)（作者 [@Autumn-27](https://github.com/Autumn-27)）。上游的探索图引擎、MITM 流量录制、多智能体编排与报告底座是本项目的基础，我们在其之上做了面向内部授权演练的工程化改造。谨向原作者与上游贡献者致谢。

按上游协议，本项目以 **AGPL-3.0** 发布，详见 [LICENSE](LICENSE)。使用、修改与再分发（含以网络服务形式提供）须遵守该协议条款，并保留上游版权声明。

## 使用范围与免责

**这是一个渗透测试工具，只能用于你拥有、受你控制、或已获得明确书面授权的目标。**

- 允许：自有 / 受控系统与已授权目标的评估；组织内部演练；开发测试环境的验证；学习与研究。
- 禁止：对任何未获授权的系统、网站或联网服务发起扫描、探测、利用或攻击；任何非法入侵、数据窃取或破坏性活动。
- 平台侧默认行为：任务未声明授权范围一律拒绝执行；范围只接受内网网段；命中平台自身控制面（数据库、管理端口、记录代理）的操作被拦截。
- 合规责任：测试前须自行取得合法授权并遵守所在地法律法规，因使用本项目产生的一切后果由使用者承担。
- 免责：本项目按「现状（AS IS）」提供，不附带任何明示或默示担保；作者与贡献者不对使用导致的任何直接或间接损失负责。
