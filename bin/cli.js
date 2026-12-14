#!/usr/bin/env node
'use strict';
/*
 * code-security-audit installer (zero dependencies, Node >= 18)
 * Copies the skill files (SKILL.md, references/, scripts/, assets/)
 * into the target Agent's skills directory.
 */
const fs = require('fs');
const path = require('path');
const os = require('os');

const PKG = require(path.join(__dirname, '..', 'package.json'));
const SKILL_NAME = 'code-security-audit';
const SOURCE_ROOT = path.join(__dirname, '..');
const PAYLOAD = ['SKILL.md', 'references', 'scripts', 'assets'];

const HELP = `code-security-audit v${PKG.version} — 代码安全审计 skill 安装器

用法:
  npx code-security-audit [选项]

选项:
  (无参数)            安装到 ./.agents/skills/${SKILL_NAME}
  --claude            安装到 ~/.claude/skills/${SKILL_NAME}   (Claude Code)
  --codex             安装到 ~/.codex/skills/${SKILL_NAME}    (Codex)
  --muse              安装到 ~/workspace/custom-skills/${SKILL_NAME} (Muse)
  --target <dir>      安装到指定目录（skill 文件直接放入该目录）
  --force             目标已存在时覆盖
  -h, --help          显示帮助
  -v, --version       显示版本

示例:
  npx code-security-audit --claude
  npx code-security-audit --target ./my-skills/${SKILL_NAME}
`;

function fail(msg) {
  console.error(`错误: ${msg}`);
  process.exit(1);
}

function parseArgs(argv) {
  const opts = { target: null, force: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    switch (a) {
      case '-h':
      case '--help':
        console.log(HELP);
        process.exit(0);
        break;
      case '-v':
      case '--version':
        console.log(PKG.version);
        process.exit(0);
        break;
      case '--force':
        opts.force = true;
        break;
      case '--claude':
        opts.target = path.join(os.homedir(), '.claude', 'skills', SKILL_NAME);
        break;
      case '--codex':
        opts.target = path.join(os.homedir(), '.codex', 'skills', SKILL_NAME);
        break;
      case '--muse':
        opts.target = path.join(os.homedir(), 'workspace', 'custom-skills', SKILL_NAME);
        break;
      case '--target': {
        const dir = argv[++i];
        if (!dir) fail('--target 需要一个目录参数');
        opts.target = path.resolve(dir);
        break;
      }
      default:
        fail(`未知参数: ${a}\n\n${HELP}`);
    }
  }
  if (!opts.target) {
    opts.target = path.join(process.cwd(), '.agents', 'skills', SKILL_NAME);
    opts.defaulted = true;
  }
  return opts;
}

function copyRecursive(src, dest) {
  const stat = fs.statSync(src);
  if (stat.isDirectory()) {
    fs.mkdirSync(dest, { recursive: true });
    for (const entry of fs.readdirSync(src)) {
      copyRecursive(path.join(src, entry), path.join(dest, entry));
    }
  } else {
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.copyFileSync(src, dest);
  }
}

function countFiles(dir) {
  let n = 0;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    n += entry.isDirectory() ? countFiles(path.join(dir, entry.name)) : 1;
  }
  return n;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));

  for (const item of PAYLOAD) {
    if (!fs.existsSync(path.join(SOURCE_ROOT, item))) {
      fail(`安装包不完整，缺少 ${item}`);
    }
  }

  if (fs.existsSync(path.join(opts.target, 'SKILL.md')) && !opts.force) {
    console.error(`目标已存在: ${opts.target}`);
    console.error('如需覆盖升级，请加 --force 重新运行。');
    process.exit(1);
  }

  fs.mkdirSync(opts.target, { recursive: true });
  for (const item of PAYLOAD) {
    copyRecursive(path.join(SOURCE_ROOT, item), path.join(opts.target, item));
  }

  const files = countFiles(opts.target);
  console.log(`✅ code-security-audit v${PKG.version} 已安装到 ${opts.target}（${files} 个文件）`);
  if (opts.defaulted) {
    console.log('（默认目录 ./.agents/skills；Claude Code 用 --claude，Codex 用 --codex，Muse 用 --muse）');
  }
  console.log(`
用法: 对你的 Agent 说
  “审计这个项目”              全面审计（0–12 阶段）
  “审计这个模块的 SQL 注入”    定向审计
  “审查这个 PR 是否引入安全问题” 差异审查
  “复核这份漏洞报告”          逐条证伪/确认
入口文件: ${path.join(opts.target, 'SKILL.md')}`);
}

main();
