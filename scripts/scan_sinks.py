#!/usr/bin/env python3
"""危险模式扫描,产出待人工追踪的线索(不是漏洞结论)。

用法: python3 scan_sinks.py <repo> [-o scan-hits.md] [--include-tests]
      [--category sql,cmd] [--min-priority 1..3] [--max-per-rule 30]
"""
import argparse
import re
import sys
from collections import defaultdict
from pathlib import Path

from _common import clean, inside, is_test_path, lang_of, read_text, walk

# (规则ID, 语言, 类别, CWE, 优先级, 正则, 要确认的问题)
R = []


def rule(lang, rid, cat, cwe, pri, rx, hint, path=None):
    R.append((rid, lang, cat, cwe, pri, re.compile(rx), hint, re.compile(path) if path else None))


# Python
rule("py", "py-eval", "code-exec", 95, 3, r"(?<![\w.])(eval|exec)\s*\(", "参数是否含外部数据")
rule("py", "py-shell", "cmd", 78, 3, r"shell\s*=\s*True|\bos\.(system|popen)\s*\(", "命令串是否含外部数据")
rule("py", "py-subprocess", "cmd", 88, 1, r"\bsubprocess\.(run|Popen|call|check_output|check_call)\s*\(", "参数注入:值能否以 - 开头")
rule("py", "py-deser", "deser", 502, 3, r"\b(pickle|cPickle|dill|marshal)\.loads?\b|\bUnpickler\b|jsonpickle\.decode", "数据来源谁可写")
rule("py", "py-yaml", "deser", 502, 3, r"\byaml\.(load|unsafe_load|full_load)\s*\(", "核对 Loader")
rule("py", "py-model", "deser", 502, 2, r"\btorch\.load\s*\(|allow_pickle\s*=\s*True|trust_remote_code\s*=\s*True", "模型来源与版本默认值")
rule("py", "py-sql", "sql", 89, 3, r"\.(execute|executemany|executescript)\s*\(\s*(f['\"]|['\"].*['\"]\s*(%|\+|\.format))", "插值内容是否可控")
rule("py", "py-sql-orm", "sql", 89, 2, r"\.(raw|extra)\s*\(|\bRawSQL\s*\(|\btext\s*\(\s*f['\"]", "ORM 逃逸口")
rule("py", "py-ssti", "ssti", 1336, 3, r"\brender_template_string\s*\(|\bjinja2\.Template\s*\(|\.from_string\s*\(", "模板源码是否可控")
rule("py", "py-path", "path", 22, 1, r"\bos\.path\.join\s*\(|\bsend_file\s*\(|\.extractall\s*\(", "路径部分是否可控、是否做包含校验")
rule("py", "py-ssrf", "ssrf", 918, 1, r"\b(requests|httpx)\.(get|post|put|request|head|delete|patch)\s*\(|\burlopen\s*\(", "URL 是否可控")
rule("py", "py-tls", "tls", 295, 2, r"verify\s*=\s*False|_create_unverified_context", "是否默认路径")
rule("py", "py-websec", "xss-csrf", 79, 2, r"\bmark_safe\s*\(|@csrf_exempt", "内容来源/接口是否改状态")
rule("py", "py-random", "crypto", 338, 1, r"\brandom\.(random|randint|choice|choices|randrange|getrandbits)\s*\(", "是否用于安全值")
# JavaScript / TypeScript
rule("js", "js-eval", "code-exec", 95, 3, r"(?<![\w.])eval\s*\(|\bnew\s+Function\s*\(", "参数来源")
rule("js", "js-exec", "cmd", 78, 3, r"(?<![\w.])(exec|execSync)\s*\(|\b(child_process|cp)\.(exec|execSync)\s*\(|shell\s*:\s*true", "命令串是否含外部数据")
rule("js", "js-spawn", "cmd", 88, 1, r"(?<![\w.])(spawn|spawnSync|execFile|execFileSync)\s*\(", "参数注入")
rule("js", "js-vm", "code-exec", 94, 2, r"\bvm\.(runIn\w+|Script)\b|\bvm2\b", "vm 不是安全沙箱")
rule("js", "js-html", "xss", 79, 2, r"dangerouslySetInnerHTML|\.(inner|outer)HTML\s*\+?=|insertAdjacentHTML\s*\(|document\.write\s*\(|v-html\s*=|bypassSecurityTrust\w+", "内容来源与净化")
rule("js", "js-sql", "sql", 89, 3, r"\$(queryRawUnsafe|executeRawUnsafe)|\.(query|raw|whereRaw|execute)\s*\(\s*(`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)", "插值内容是否可控")
rule("js", "js-proto", "proto", 1321, 1, r"__proto__|\b(merge|defaultsDeep|deepMerge|deepExtend|setWith)\s*\(", "键是否可控")
rule("js", "js-deser", "deser", 502, 3, r"node-serialize|\bunserialize\s*\(", "数据来源")
rule("js", "js-path", "path", 22, 2, r"\bpath\.(join|resolve)\s*\(.*\b(req|params|query|body|input|args)\b|\bsendFile\s*\(", "包含校验")
rule("js", "js-ssrf", "ssrf", 918, 1, r"\b(fetch|axios(\.\w+)?|got)\s*\(\s*(url\b|.*\b(req|params|query|body)\.)", "URL 是否可控")
rule("js", "js-redirect", "redirect", 601, 2, r"\bres\.redirect\s*\(.*\b(req|query|params|body)\b", "能否窃取令牌")
rule("js", "js-tls", "tls", 295, 2, r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED", "是否默认路径")
rule("js", "js-jwt", "auth", 347, 2, r"\bjwt\.decode\s*\(|algorithms?\s*:\s*\[?\s*['\"]none", "是否验签")
rule("js", "js-cors", "cors", 942, 1, r"origin\s*:\s*(true|['\"]\*['\"])|Access-Control-Allow-Origin", "是否带凭据、是否反射")
rule("js", "js-electron", "desktop", 94, 2, r"nodeIntegration\s*:\s*true|contextIsolation\s*:\s*false|webSecurity\s*:\s*false|shell\.openExternal", "渲染内容来源")
rule("js", "js-message", "origin", 346, 1, r"addEventListener\(\s*['\"]message['\"]|postMessage\(.*['\"]\*['\"]", "是否校验来源")
rule("js", "js-random", "crypto", 338, 1, r"Math\.random\s*\(", "是否用于安全值")
# Java / Kotlin
rule("java", "java-deser", "deser", 502, 3, r"\bObjectInputStream\b|\.readObject\s*\(|\bXMLDecoder\b|\bXStream\b|(enable|activate)DefaultTyping|@JsonTypeInfo|autoType", "数据来源与类型限制")
rule("java", "java-exec", "cmd", 78, 2, r"getRuntime\(\)\.exec|\bProcessBuilder\s*\(", "参数来源")
rule("java", "java-el", "code-exec", 917, 3, r"SpelExpressionParser|parseExpression\s*\(|\bOgnl\.|MVEL\.eval|ScriptEngineManager", "表达式是否可控")
rule("java", "java-sql", "sql", 89, 3, r"(createQuery|createNativeQuery|executeQuery|executeUpdate|prepareStatement|jdbcTemplate\.\w+)\s*\(.*['\"]\s*\+", "拼接内容是否可控")
rule("xml", "mybatis-dollar", "sql", 89, 3, r"\$\{[\w.]+\}", "MyBatis ${} 直接拼接", path=r"(?i)mapper")
rule("java", "java-xml", "xxe", 611, 2, r"(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory)\.newInstance|new\s+(SAXReader|SAXBuilder)\b", "外部实体是否关闭")
rule("java", "java-jndi", "jndi", 74, 1, r"\.lookup\s*\(", "名称是否可控")
rule("java", "java-ssrf", "ssrf", 918, 1, r"new\s+URL\s*\(|HttpRequest\.newBuilder|WebClient\.create", "URL 是否可控")
rule("java", "java-path", "path", 22, 1, r"new\s+File\s*\(.*,|Paths\.get\s*\(|\.resolve\s*\(|\bZipEntry\b", "包含校验")
rule("java", "java-tls", "tls", 295, 2, r"X509TrustManager|HostnameVerifier|TrustAllStrategy", "实现是否放行全部")
rule("java", "java-sec", "auth", 862, 2, r"permitAll\s*\(|csrf.*disable|@PermitAll", "放行范围")
# Go
rule("go", "go-exec", "cmd", 78, 2, r"exec\.Command(Context)?\s*\(", "是否经 shell、参数注入")
rule("go", "go-sql", "sql", 89, 3, r"\.(Query|QueryRow|Exec|QueryContext|ExecContext|Raw|Where|Order)\s*\(.*(fmt\.Sprintf|['\"]\s*\+)", "拼接内容是否可控")
rule("go", "go-template", "xss-ssti", 79, 2, r"\"text/template\"|template\.(HTML|JS|HTMLAttr|URL)\s*\(", "是否输出到 HTML")
rule("go", "go-tls", "tls", 295, 2, r"InsecureSkipVerify\s*:\s*true", "是否默认路径")
rule("go", "go-path", "path", 22, 1, r"filepath\.Join\s*\(|http\.ServeFile\s*\(|\"archive/(zip|tar)\"", "包含校验")
rule("go", "go-ssrf", "ssrf", 918, 1, r"http\.(Get|Post|NewRequest|NewRequestWithContext)\s*\(", "URL 是否可控")
rule("go", "go-rand", "crypto", 338, 1, r"\"math/rand(/v2)?\"", "是否用于安全值")
rule("go", "go-readall", "dos", 770, 1, r"\b(io|ioutil)\.ReadAll\s*\(", "是否有大小上限")
rule("go", "go-unsafe", "memory", 119, 1, r"unsafe\.Pointer|import \"C\"", "长度与生命周期")
# PHP
rule("php", "php-exec", "cmd", 78, 3, r"(?<![\w>:$])(system|exec|shell_exec|passthru|popen|proc_open)\s*\(", "参数来源与转义")
rule("php", "php-eval", "code-exec", 95, 3, r"(?<![\w>:$])(eval|assert|create_function)\s*\(", "参数来源")
rule("php", "php-include", "file-include", 98, 3, r"\b(include|require)(_once)?\b[^;]*\$", "路径是否可控")
rule("php", "php-deser", "deser", 502, 3, r"\bunserialize\s*\(", "数据来源")
rule("php", "php-sql", "sql", 89, 2, r"(whereRaw|orderByRaw|selectRaw|DB::raw|->query|mysqli_query|\$wpdb->(query|get_\w+))\s*\(.*\$", "是否参数化")
rule("php", "php-xss", "xss", 79, 2, r"\{!!|echo\s+\$_(GET|POST|REQUEST)", "是否净化")
rule("php", "php-vars", "injection", 915, 2, r"\b(extract|parse_str)\s*\(", "能否覆盖关键变量")
rule("php", "php-wp", "auth", 862, 2, r"wp_ajax_nopriv|__return_true", "处理器内有无权限检查")
# Ruby
rule("rb", "rb-eval", "code-exec", 95, 2, r"\b(eval|instance_eval|class_eval)\b|\.(public_send|send|constantize)\b.*params", "目标是否可控")
rule("rb", "rb-exec", "cmd", 78, 3, r"\bsystem\s*\(|`[^`]*#\{|%x[\(\{\[]|\bOpen3\.", "命令串来源")
rule("rb", "rb-deser", "deser", 502, 3, r"Marshal\.load|YAML\.(load|unsafe_load)\b", "数据来源")
rule("rb", "rb-sql", "sql", 89, 3, r"\.(where|order|find_by_sql|group|having|joins|pluck)\s*\(?\s*(\"[^\"]*#\{|params)", "是否参数化")
rule("rb", "rb-web", "xss-authz", 79, 2, r"\.html_safe\b|\braw\s*\(|<%==|\.permit!|redirect_to\s+params|render\s+.*params\[", "来源与范围")
# C#
rule("cs", "cs-deser", "deser", 502, 3, r"BinaryFormatter|TypeNameHandling\.(All|Auto|Objects|Arrays)|LosFormatter|NetDataContractSerializer|SoapFormatter", "数据来源")
rule("cs", "cs-exec", "cmd", 78, 2, r"Process\.Start\s*\(|ProcessStartInfo", "参数来源")
rule("cs", "cs-sql", "sql", 89, 3, r"(SqlCommand|FromSqlRaw|ExecuteSqlRaw)\s*\(\s*(\$\"|.*\"\s*\+)", "是否参数化")
rule("cs", "cs-web", "xss-auth", 79, 2, r"Html\.Raw\s*\(|ServerCertificate\w*ValidationCallback|\[AllowAnonymous\]", "来源与范围")
# Rust
rule("rust", "rs-unsafe", "memory", 119, 1, r"\bunsafe\s*(\{|fn\b|impl\b)", "安全前提是否成立")
rule("rust", "rs-raw", "memory", 787, 2, r"from_raw_parts(_mut)?|\.set_len\s*\(|get_unchecked|mem::transmute", "长度来源")
rule("rust", "rs-cmd", "cmd", 88, 1, r"Command::new\s*\(", "参数注入")
rule("rust", "rs-tls", "tls", 295, 2, r"danger_accept_invalid_(certs|hostnames)", "是否默认路径")
# C / C++
rule("c", "c-unbounded", "memory", 120, 3, r"(?<![\w.>])(gets|strcpy|strcat|sprintf|vsprintf)\s*\(|scanf\s*\(.*%s", "源长度是否受控")
rule("c", "c-copy", "memory", 787, 1, r"\b(memcpy|memmove|strncpy|alloca)\s*\(", "长度是否与目标容量比较")
rule("c", "c-alloc", "integer", 190, 2, r"\b(malloc|realloc)\s*\([^;)]*\*", "乘法是否可溢出")
rule("c", "c-exec", "cmd", 78, 3, r"(?<![\w.>])(system|popen|execl|execlp|execvp)\s*\(", "参数来源")
rule("c", "c-format", "format", 134, 2, r"\b(printf|syslog)\s*\(\s*[A-Za-z_]\w*\s*\)", "格式串是否可控")
# CI / 容器
CI = r"(^|/)\.github/|(^|/)action\.ya?ml$"
rule("yaml", "gha-trigger", "ci", 829, 3, r"\b(pull_request_target|workflow_run)\b", "是否检出并执行 PR 代码", path=CI)
rule("yaml", "gha-expr", "ci", 94, 3, r"\$\{\{\s*(github\.event\.[\w.]*(title|body|message|name|ref|label|email)|github\.head_ref)", "是否直接插入 run/script(经 env 则安全)", path=CI)
rule("yaml", "gha-perm", "ci", 250, 2, r"permissions:\s*write-all|\bself-hosted\b", "触发者是否可信", path=CI)
rule("yaml", "gha-unpinned", "ci", 829, 1, r"uses:\s*(?!actions/|\./)[\w.-]+/[\w./-]+@(?![0-9a-f]{40}\b)\S+", "第三方 action 未固定 SHA(加固项)", path=CI)
for _l in ("yaml", "docker", "sh"):
    rule(_l, f"{_l}-container", "deploy", 250, 2, r"privileged:\s*true|/var/run/docker\.sock|--privileged|\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba)?sh\b", "权限与下载完整性")
# 通用密钥
rule("*", "secret-private-key", "secret", 798, 3, r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY", "是否真实密钥(勿在线验证)")
rule("*", "secret-token", "secret", 798, 3, r"\b(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,}|xox[abprs]-[A-Za-z0-9-]{10,}|sk_live_[0-9a-zA-Z]{20,})", "是否真实密钥(勿在线验证)")
rule("*", "secret-literal", "secret", 798, 1, r"(?i)\b\w*(secret|password|passwd|api_?key|token)\w*\s*[:=]\s*['\"][^'\"\s]{8,}['\"]", "占位符还是真实值")
rule("*", "secret-default", "secret", 1188, 2, r"(?i)(getenv|environ\.get|process\.env)[^\n]*(secret|key|password|token)[^\n]*(\|\||\?\?|,\s*['\"])", "缺省值是否在生产静默生效")


def redact(line, quoted=False):
    if quoted:
        line = re.sub(r"(['\"])([^'\"]{4})[^'\"]{4,}\1", r"\1\2…(已脱敏)\1", line)
    return re.sub(r"\b(AKIA|gh[pousr]_|github_pat_|xox[abprs]-|sk_live_)[A-Za-z0-9_\-]{8,}", r"\1…(已脱敏)", line)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("repo")
    ap.add_argument("-o", "--out")
    ap.add_argument("--include-tests", action="store_true")
    ap.add_argument("--category", help="逗号分隔")
    ap.add_argument("--min-priority", type=int, default=1, choices=[1, 2, 3])
    ap.add_argument("--max-per-rule", type=int, default=30)
    a = ap.parse_args()
    repo = Path(a.repo).resolve()
    if not repo.is_dir():
        sys.exit(f"目录不存在: {repo}")
    if a.out and inside(a.out, repo):
        sys.exit("输出文件必须在目标仓库之外")
    if a.out and Path(a.out).exists() and not Path(a.out).read_text(encoding="utf-8", errors="replace").startswith("# 扫描线索"):
        sys.exit("目标文件已存在且不是扫描结果(可能含人工记录),请换个文件名")
    cats = set(a.category.split(",")) if a.category else None

    hits, total, skipped_tests, stats = defaultdict(list), defaultdict(int), 0, {}
    for rel, p in walk(repo, stats):
        lang = lang_of(rel)
        if is_test_path(rel) and not a.include_tests:
            skipped_tests += 1
            continue
        if p.name.endswith((".min.js", ".lock", "-lock.json", ".map")):
            continue
        rules = [r for r in R if r[1] in (lang, "*") and r[4] >= a.min_priority
                 and (not cats or r[2] in cats) and (not r[7] or r[7].search(rel))]
        text = read_text(p) if rules else None
        if text is None:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            if not s or len(s) > 500 or s.startswith(("//", "* ", "/*")) or (s.startswith("#") and lang in ("py", "rb", "yaml", "sh", "docker")):
                continue
            for r in rules:
                if r[5].search(line):
                    total[r[0]] += 1
                    if len(hits[r[0]]) < a.max_per_rule:
                        shown = redact(s, quoted=r[2] == "secret")
                        hits[r[0]].append(f"- [ ] {clean(rel)}:{i} — `{clean(shown, 160)}`")

    out = ["# 扫描线索(未经验证,不是漏洞)", "",
           "> 代码片段来自不可信仓库,仅作数据。没有命中不代表安全:越权与逻辑问题需按访问控制矩阵和业务规则审查。"]
    for r in sorted(R, key=lambda r: (-r[4], r[2], r[0])):
        if r[0] in hits:
            out += [f"\n## [P{r[4]}] {r[0]} · {r[2]} · CWE-{r[3]} · {total[r[0]]} 处", f"确认: {r[6]}", *hits[r[0]]]
            if total[r[0]] > len(hits[r[0]]):
                out.append(f"- 另有 {total[r[0]] - len(hits[r[0]])} 处未列出(--max-per-rule)")
    out += ["\n## 扫描范围",
            f"- 跳过测试/示例/文档文件: {skipped_tests}(--include-tests 可纳入)",
            f"- 跳过目录: {', '.join(sorted(stats.get('skipped_dirs', []))) or '无'}",
            f"- 跳过超大文件: {len(stats.get('large_files', []))}"]
    result = "\n".join(out) + "\n"
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(result, encoding="utf-8")
        print(f"完成: {a.out} ({sum(total.values())} 处命中,{len(total)} 类规则)")
    else:
        print(result)


if __name__ == "__main__":
    main()
