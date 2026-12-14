# 发现策略

九种互补方法。先广后深:第一轮快速覆盖并记线索,第二轮按优先级逐条追透。追一条线索超过预期时,记下卡点,换下一条,避免钻牛角尖。

## A. 访问控制矩阵

开源项目高价值漏洞的主要来源之一,且几乎无法靠规则扫描。

1. 列出全部入口(含 GraphQL、RPC、WebSocket)。
2. 每个入口记录:认证装饰器或中间件、角色检查、**对象归属检查**。
3. 找异类:同一资源的增删改查里缺检查的那个;`export`、`preview`、`download`、`search`、`bulk`、`clone`、`move` 等次要操作;新旧 API 版本不一致。
4. 检查归属校验用的 ID 与实际操作的 ID 是否同一个(校验 URL 里的 `projectId`,却操作请求体里的 `itemId`)。
5. 嵌套资源:只校验了父对象权限,没校验子对象属于该父对象。

## B. 正向追踪(source → sink)

从高暴露入口出发,跟随每个可控字段直到消亡或到达危险操作。不只是查询参数和请求体:路径段、请求头(`Host`、`X-Forwarded-*`、`Content-Type`)、Cookie、文件名、文件内容与元数据、压缩包条目名、JSON 的**类型**(期望字符串却传对象或数组)。

## C. 反向追踪(sink → source)

用 `scan_sinks.py` 或搜索找到危险操作,递归找调用者直到外部入口或常量。注意接口实现、回调表、反射、配置驱动的分发。无外部路径的记入 `dismissed.md`;库项目中公开 API 本身就是入口。

## D. 变体分析

投入产出比通常最高:维护者修过的地方,旁边常有没修的。

```bash
git -c core.fsmonitor= -c log.showSignature=false log -i -E --grep='security|cve-|ghsa|xss|ssrf|traversal|inject|sanitiz|escape|auth[a-z]* bypass|permission|overflow' --oneline
git -c core.fsmonitor= -c log.showSignature=false show --no-ext-diff --no-textconv <sha>
```
没有写明安全字样的“静默修复”也要看(新增校验、改比较方式、加转义)。

对每个历史修复问:
- 修复是否完整?换编码、换字段、换方法、换平台能否绕过?
- 同一模式还出现在哪里?(复制粘贴的处理器、另一语言的 SDK、v1 接口)
- 是修在 sink 还是只修在某一个入口?
- 后续重构有没有把它改回去?有没有回归测试?

同样适用于同类项目的已知漏洞:实现相似功能的项目常犯相似错误。

## E. 审查防护函数本身

找出 `sanitize*`、`validate*`、`is_safe*`、`check_permission`、URL 或路径校验等。它们被多处依赖,一处缺陷影响全局。

- 黑名单:漏了什么?大小写、编码、空白、Unicode 归一化
- 正则:缺 `^$` 锚点、`.` 不匹配换行、`match` 与 `fullmatch`、多行模式
- 前缀/后缀判断:`startsWith("/data")` 放过 `/data-evil`;域名 `endsWith("example.com")` 放过 `evilexample.com`
- 检查之后又做了解码、拼接、归一化、类型转换
- 返回值是否真的被使用;异常是否被吞掉后继续执行
- 测试只覆盖了正例?写几个边界输入实际跑一下

## F. 差异分析

两个组件对同一数据理解不同,就可能绕过:
- 校验时的 URL 解析器与发请求的库
- 代理与应用对路径的归一化(`;`、`%2f`、双斜杠、点段)
- JSON 重复键、超大整数、XML 与 YAML 的隐式类型
- 检查时刻与使用时刻(TOCTOU、DNS 重解析、符号链接替换)
- 数据库大小写或尾随空格不敏感,应用层敏感
- 签名验证的字节与后续解析使用的字节不同

## G. 状态机与业务规则

画出状态和允许的迁移(注册→验证→激活;下单→支付→发货)。尝试:跳步、乱序、重放、并发、撤销后继续使用、负数/零/超大值、一个流程的令牌用到另一个流程。成员移除、角色降级、密码重置后,旧会话、API key、分享链接、订阅是否失效。

## H. 默认配置与失败路径

按官方快速开始部署后是什么状态?
- 默认密钥或口令在环境变量缺失时是否静默生效(`SECRET || "changeme"`)
- 调试、管理端口默认开启,监听 `0.0.0.0`
- 安全开关默认关闭,或配置写错时回退到不安全
- `try { verify() } catch { /* continue */ }`、默认分支放行、空列表表示“全部允许”、超时视为通过

## I. 工具与模糊测试

可用时使用,不可用则跳过,不要为装工具耗尽预算:
- 通用:Semgrep、CodeQL
- 密钥:gitleaks、trufflehog(**关闭在线验证**)
- 依赖:osv-scanner、govulncheck、pip-audit、npm audit、cargo audit
- 语言:bandit、gosec、brakeman、FindSecBugs、phpstan/psalm
- CI/IaC:zizmor、actionlint、checkov、hadolint、trivy

自定义规则很有价值:确认一个漏洞后写一条 Semgrep 规则扫全仓找变体。解析器、协议、编解码模块优先考虑模糊测试或属性测试(Atheris、Jazzer、go test -fuzz、cargo-fuzz、libFuzzer、fast-check)。

## 卡住时换角度

- 读测试:没测什么、测试里为了方便关掉了什么
- 搜 `TODO|FIXME|HACK|unsafe|trust|internal only|assume`
- 追问“内部接口”“内部字段”:外部能否构造或到达
- 从影响倒推:要读到别人的数据有哪几条路?要执行代码呢?
- 组合低危原语:可写任意文件 + 哪个文件会被执行?
