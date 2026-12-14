<div align="center">

<img src="assets/logo.svg" alt="Code Security Audit" width="140" height="140"/>

# Code Security Audit

**专业级 AI 自动化安全研究体系** —— 面向 AI Agent 的代码安全审计 Skill，从漏洞发现到负责任披露的完整闭环。

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-2.0.0-0aa2a5.svg)](#)
[![Skill](https://img.shields.io/badge/type-agent--skill-0e5a7d.svg)](#)

**简体中文** | [English](README.en.md)

</div>

## 核心能力

- **架构理解与威胁建模**：先建架构模型与攻击者模型，枚举攻击面入口并按可达性分级
- **历史补丁分析**：识别不完整修复与 backport 缺口，确认发现严格查重（GHSA/NVD/OSV）
- **多策略挖掘**：危险操作反向追踪、入口正向追踪、权限矩阵、变体分析并行
- **调用链追踪与攻击路径推理**：缺陷链逐跳取证，单点发现建模为能力图求最小权限路径
- **多 Agent 协同**：六角色分工、YAML 交接契约、证据账本分离事实/推断/未知
- **独立证伪与隔离复现**：基线/证明/负对照三段对照，可运行 PoC 证明真实危害
- **定级与修复回归**：CVSS 双向量定级、四轴变体搜索、补丁附回归测试
- **任意语言与规模**：主流语言全覆盖，大代码库分片审计+覆盖账本

## 覆盖范围

- **目标**：GitHub / GitLab / Gitee 开源项目、压缩包、本地目录、单个 PR / diff、客户委托代码
- **漏洞类**：OWASP Top 10 / API / LLM / Agentic、内存安全、CI/CD 供应链、业务逻辑
- **模式**：全面审计、定向审计、差异审查、报告复核、快速体检

## 审计流程

一次完整审计按以下顺序推进，前一阶段的产出是后一阶段的输入：

**准备** —— 选定目标与版本，确认项目仍在维护、查阅 SECURITY.md 的披露政策，划定审计范围与排除项。

**理解** —— 建立架构模型与威胁模型，枚举攻击面入口并按可达性分级；同时分析历史漏洞与补丁，标记不完整修复区域。

**挖掘** —— 多策略并行寻找候选缺陷：危险操作反向追踪、入口正向追踪、权限矩阵核查、补丁变体分析。每条候选逐跳追踪跨模块调用链，推理可组合的攻击路径。

**验证** —— 独立证伪构造反例，在隔离环境动态复现，基线 / 证明 / 负对照三段对照确认危害；无法复现的降级为候选。

**定级与扩展** —— 通过八项质量门的发现做 CVSS 定级与严格查重，并做变体搜索排查同类问题。

**交付** —— 中英文报告、修复补丁与回归测试、按目标平台格式整理的提交单；是否提交、何时提交由人决策。

## 八项质量门

确认发现必须全部通过：

1. 攻击者身份与权限明确
2. 输入可控，调用链完整
3. 现有防护无法阻止
4. 跨越安全边界，有实际 CIA 影响
5. 受支持版本、合理配置可触发
6. 本地隔离环境验证成功
7. **可运行 PoC 证明真实危害**
8. **严格查重落盘，非公开已知**

## 安装

### Muse

```bash
git clone https://github.com/hy0jer/code-security-audit.git ~/workspace/custom-skills/code-security-audit
```

### 其他 Agent（Claude Code / Codex 等）

将 `SKILL.md`、`references/`、`scripts/`、`assets/` 复制到对应 Agent 的 skills 目录即可。`SKILL.md` 为入口，references 按需加载。

### .skill 打包版

下载 Release 中的 `code-security-audit-v2.skill`，按所用平台的 skill 导入方式安装。

## 使用

对 Agent 说：

- “审计这个项目” —— 全面审计
- “审计这个模块的 SQL 注入” —— 定向审计
- “审查这个 PR 是否引入安全问题” —— 差异审查
- “复核这份漏洞报告” —— 逐条证伪 / 确认

报告默认中英文双份，每条发现含：标题、CWE、CVSS 4.0 / 3.1、影响版本、根因、调用链（file:line）、前提、复现步骤、实际输出、危害证明、修复补丁、回归测试、置信度、查重记录。

## 目录结构

```
SKILL.md            入口：审计流程、质量门、安全边界
references/         22 个专题参考（威胁建模、多 Agent、证据账本、变体分析等）
scripts/            侦察与危险点扫描工具（只读静态分析）
assets/             报告模板与 logo
```

## License

MIT
