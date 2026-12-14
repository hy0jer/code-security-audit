---
id: F-001
title: 下载接口路径穿越导致未认证任意文件读取
status: confirmed
severity: high
cwe: CWE-22
owasp: A01:2025
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N (7.5)
commit: example-only
---

> 范例:针对一个虚构的单文件服务 `app.py`,展示应达到的细致程度。输出来自实际运行。

## 摘要
匿名访问者可通过 `/download` 的 `name` 参数读取数据目录之外、服务进程有权读取的任意文件。

## 攻击者与前置条件
能访问服务端口的任何人,无需账号、无需受害者交互。默认监听 `0.0.0.0:8765`,无需改配置。

## 缺陷链
1. [入口] `app.py:13` — `name = parse_qs(url.query).get("name", [""])[0]`
   查询参数,已做 URL 解码,完全可控。
2. [控制] `app.py:14` — `if name.startswith("/"):`
   只拒绝绝对路径,对 `..` 无效。
3. [传播] `app.py:16` — `path = os.path.join(DATA_DIR, name)`
   `join` 不归一化,`..` 保留到文件系统调用。
4. [缺失控制] `app.py:17` — `if not os.path.isfile(path):`
   只判断文件是否存在,未判断是否仍在 `DATA_DIR` 内。
5. [触发点] `app.py:19` — `with open(path, "rb") as f:`
   内容在第 23 行写回响应。

## 根因
第 16 行拼接后缺少基于真实路径的包含校验;第 14 行的黑名单式检查给出了错误的安全感。应在打开文件前修复。范例无 git 历史,引入版本未确定。

## 发现过程
`scan_sinks.py` 的 `py-path` 规则命中第 16 行 → 反向追到第 13 行的请求参数(策略 C)→ 审查第 14 行防护函数逻辑(策略 E),发现只覆盖绝对路径 → 本地验证。

## 复现步骤
环境:Linux,Python 3.12.3,默认配置。在仓库副本中执行:

```bash
echo "CANARY-7f3a91" > canary.txt        # 位于数据目录 data/ 之外
python3 app.py &
curl -s -i 'http://127.0.0.1:8765/download?name=../canary.txt'
```

预期(安全行为):404 或 400。实际:

```
HTTP/1.0 200 OK

CANARY-7f3a91
```
(省略 Server、Date 头。)清理:结束进程,删除 `canary.txt`。

## 反向对照
合法请求 `?name=hello.txt` 返回 200 和 `hello`。应用下述补丁后,`?name=../canary.txt` 返回 404,合法请求仍返回 200。绝对路径请求在补丁前为 400,说明现有检查只挡住了这一种写法。

## 影响
已证明:读取数据目录外的文件。可读范围受进程权限限制,实际部署中可能包括配置和密钥(推测,取决于部署)。无写入和执行能力,故 I、A 为 N;匿名且网络可达,故 PR:N、AV:N。

## 修复建议
```diff
-        path = os.path.join(DATA_DIR, name)
-        if not os.path.isfile(path):
+        root = os.path.realpath(DATA_DIR)
+        path = os.path.realpath(os.path.join(root, name))
+        if os.path.commonpath([root, path]) != root or not os.path.isfile(path):
             return self.send_error(404)
```
若攻击者还能在数据目录内创建或替换符号链接,需改用限定根目录的打开方式以消除检查与使用之间的竞态。

## 回归测试
启动服务于临时目录,断言 `../canary.txt`、`%2e%2e%2fcanary.txt`、指向外部的符号链接均返回 404,`hello.txt` 返回 200。

## 证伪记录
- 无中间件或反向代理配置:仓库只有该处理器
- `send_error` 后有 `return`,分支确实终止;但 `..` 不进入该分支
- 非测试或示例路径(就范例项目而言)
- 标准库 `BaseHTTPRequestHandler` 不对查询串做路径归一化,已由实测确认

## 变体排查
检索 `open(`、`os.path.join`:仅此一处接收外部输入。
