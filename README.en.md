<div align="center">

# 🦊 Nian · Nian (custom build)

**An AI-driven pentest platform for authorized internal networks**

Recon to report delivery, driven by multiple agents · every step recorded · interruptible · reviewable

[中文](README.md) | English | [日本語](README.ja.md)

[![License](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/Wangxyu86/nian?color=success)](https://github.com/Wangxyu86/nian/releases/latest)

<img src="screenshots/login-en.png" alt="Nian · Nian" width="860" />

</div>

---

## What this is

This is our **in-house custom build** on top of Nian, used for authorized internal-network security testing and exercises.

Given an authorized target, three roles work together: the **planner** turns the goal into intents, **workers** execute those intents and write results back, and each write-back triggers the next round until the goal is proven by evidence. Every request, response and conclusion is persisted, so the whole run can be reviewed afterwards.

What we focused on is not "find more" but **controlled scope, trustworthy verdicts, complete deliverables**:

- **Controlled scope** — a task without a declared scope is refused outright; scopes only accept private ranges.
- **Trustworthy verdicts** — "done" is not decided by the model alone; an independent verifier checks the evidence.
- **Complete deliverables** — a Word report is generated at the end of a task, with raw requests/responses and reproduction steps per finding.

## Install

### 1. Download from Releases (recommended)

Get the archive for your platform and architecture, e.g. `nian-v2.1.3-linux-amd64.zip` from **[Releases](https://github.com/Wangxyu86/nian/releases/latest)** (linux/arm64, darwin/amd64, darwin/arm64 and windows/amd64 are also published).

It is a **single binary** (frontend and all skills are embedded):

```bash
unzip nian-v2.1.3-linux-amd64.zip
cd nian-v2.1.3-linux-amd64
sudo ./install.sh        # create DB, install systemd unit, prepare data dir
sudo systemctl start nian
```

Open `http://<host>:8787`. On first visit you are sent to `/setup` to **set your own admin password — no default credentials ship with the platform**.

Requirements: **PostgreSQL 16 with pgvector**. Generating `.docx` reports needs `python3` + `python-docx` (missing library only degrades reports, not scanning).

> **About one-click updates**: the repository is private, and GitHub answers anonymous requests for private repositories with 404. Add a **read-only** GitHub token under *System Settings → Version & updates → Repository token* (fine-grained PAT with `Contents: Read` on this repository). Configure it once and the same page can check for and install new versions. The `NIAN_UPDATE_TOKEN` environment variable also works and takes precedence over the UI setting.

> The repository is private: colleagues need an invite under `Settings → Collaborators`, or you can hand them the zip directly.

### 2. Docker

`docker-compose.yml` and `.env.example` follow the upstream deployment:

```bash
cp .env.example .env            # set POSTGRES_PASSWORD
docker compose up -d
```

### 3. Build from source

Prerequisites: Go 1.26+ / Node 22+ / PostgreSQL 16 (with pgvector) / Python 3 (report rendering).

```bash
cd web && NEXT_EXPORT=1 npx next build && cd ..
mkdir -p server/webui/dist && cp -r web/out/. server/webui/dist/     # embed frontend
cp -r skills/. server/skillsdist/                                     # embed skills
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags embedui -trimpath -o nian ./cmd/nian
```

> The `-tags embedui` flag is mandatory. Without it you get a stub: the frontend returns 404 and no skills are embedded.
> On Windows, add `server/skillsdist` to the Defender exclusion list — a few knowledge documents contain payload samples and get quarantined as false positives.

## What we changed

| Area | Description |
| --- | --- |
| **Rules-of-engagement gate** | Three-layer validation plus approval; tasks without `scope` are refused, only private ranges accepted, out-of-scope actions denied and logged |
| **Independent completion check** | A verifier validates the evidence behind a planner's claim; negated clauses such as "without attempting login" are no longer misread as "must obtain access" |
| **Scoring-item state machine / blocked** | Repeated planning failures stop in `blocked` with a stated reason instead of spinning |
| **Stop reasons** | Timeout, block and interruption all record "why it stopped", shown in the task list and detail page; "resume" continues from existing progress |
| **Automatic reports** | A `.docx` is generated on completion or timeout settle; skipped when a report already exists or there are zero findings |
| **Stream-drop retry** | A streaming response that drops before emitting any content is replayed per config; already-emitted content is never duplicated |
| **Artefact hardening** | Sandboxed Bash runs with `umask 077`; historical artefacts are owned `root:root 600`, unreadable by other sandbox users |
| **System update** | Check and install new versions from GitHub (private-repository token supported); configurable update source (GitHub only), hourly background check, SHA256 verification and rollback |
| **Skills & knowledge base** | Built-in skill library (Kali toolkit cheatsheet, lab handbook) with two-tier pgvector retrieval |
| **Trilingual UI** | Simplified Chinese / Traditional Chinese / English |

See [`CHANGELOG.md`](CHANGELOG.md) for the release history and [`Nian-二开说明.md`](Nian-二开说明.md) for configuration details (the latter in Chinese).

## Screenshots

| Dashboard (5-section nav · notification center · semantic stat cards) | Tasks |
| :---: | :---: |
| ![dashboard](screenshots/dashboard-en.png) | ![tasks](screenshots/tasks-en.png) |

| Findings (step by step) | Traffic (real packets) |
| :---: | :---: |
| ![findings](screenshots/findings-en.png) | ![traffic](screenshots/traffic.png) |

| Usage & cost (by window / by LLM profile) | Login |
| :---: | :---: |
| ![usage](screenshots/usage.png) | ![login](screenshots/login-en.png) |

## Architecture

A Go monolith (`go:embed`-ed frontend) plus PostgreSQL, built around **two graphs**: a global, shared **asset graph** and a per-task **exploration graph** (goal / intent / fact / finding lineage). The engine is event-driven — a graph change wakes the planner, workers execute intents and write back, and write-back triggers the next round.

## Companion test environment

We also maintain an import-ready Kali VM with three vulnerable labs (portal 8100, CRM API 8200, command-injection portal 8090 + internal OA 8091) for exercises and regression. The image is ~33 GB and **is not published in GitHub Releases**; ask us for it separately.

## Upstream and license

This project is a derivative of [AntiFox-AI/antifox](https://github.com/AntiFox-AI/antifox), which in turn derives from [ARTEX](https://github.com/Autumn-27/ARTEX) by [@Autumn-27](https://github.com/Autumn-27). The exploration-graph engine, MITM traffic recording, multi-agent orchestration and reporting backbone come from upstream; our work is the engineering hardening on top. Thanks to the original authors and upstream contributors.

Released under **AGPL-3.0**, see [LICENSE](LICENSE). Use, modification and redistribution (including as a network service) must comply with its terms and retain the upstream copyright notices.

## Scope of use and disclaimer

**This is a penetration-testing tool. Use it only against systems you own, control, or have explicit written authorization to test.**

- **Allowed**: assessing your own or authorized targets; internal exercises; validating development/test environments; study and research.
- **Forbidden**: scanning, probing, exploiting or attacking any system, website or online service without authorization; any illegal intrusion, data theft or destructive activity.
- **Platform defaults**: tasks without a declared scope are refused; scopes only accept private ranges; actions touching the platform's own control plane (database, admin ports, recording proxy) are blocked.
- **Compliance**: obtain lawful authorization before testing and follow local laws; you bear all consequences of use.
- **Disclaimer**: provided "AS IS" without any warranty; authors and contributors are not liable for any direct or indirect damage.
