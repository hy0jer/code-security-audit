# 语言与框架要点

只读与目标项目相关的小节。框架默认行为随版本变化,以锁定版本的源码为准。C/C++ 见 `vuln-memory-native.md`。未列出的语言按同样框架处理:找输入来源、危险接口、默认防护、逃逸口。

## 目录
Python · JavaScript/TypeScript · Java/Kotlin · Go · PHP · Ruby · C#/.NET · Rust

## Python
- 危险:`eval/exec`、`pickle`、`yaml.load`、`subprocess(..., shell=True)`、`os.system`、`render_template_string`、`tarfile.extractall`
- 陷阱:`os.path.join` 遇绝对路径丢弃前缀;`assert` 做权限检查会被 `-O` 去除;`re.match` 不锚定结尾;`urlparse` 不做校验;可变默认参数和模块级缓存造成跨用户串数据
- Django:`raw/extra/RawSQL`、`mark_safe`、`csrf_exempt`、`fields = "__all__"`、ORM 查询参数字典直传、`DEBUG`、`SECRET_KEY` 默认值
- Flask:路由装饰器顺序(鉴权应在 `route` 之下)、`send_file` 与 `send_from_directory` 区别、客户端会话依赖密钥
- FastAPI:`Depends` 是否每个路由都有;响应模型缺失导致多返回字段

## JavaScript / TypeScript
- 危险:`eval`、`Function`、`child_process.exec`、`vm`、动态 `require/import`、`innerHTML`、`dangerouslySetInnerHTML`
- 陷阱:**TS 类型在运行时不存在**;查询串和 JSON 可得到数组/对象;`path.join` 不阻止 `..`;原型污染;异步函数漏 `await`(鉴权返回 Promise 恒为真);`replace` 只替换首个匹配;带 `g` 标志的正则 `test` 有状态
- Express:中间件顺序、路由大小写与尾斜杠、`express.static` 根目录、`cors({origin:true, credentials:true})`
- Next.js 等:Server Action 与 Route Handler 是公开端点需各自鉴权;只靠中间件鉴权需核对匹配范围和版本公告;服务端数据进入客户端包
- `jsonwebtoken` 类库:`decode` ≠ `verify`

## Java / Kotlin
- 危险:`ObjectInputStream`、`Runtime.exec`、`ProcessBuilder`、SpEL/OGNL、JNDI `lookup`、`ScriptEngine`、XML 工厂、`Class.forName`
- Spring:`SecurityFilterChain` 匹配顺序与 `permitAll` 通配;方法安全注解未启用则无效,同类内部调用绕过代理;Actuator 暴露;实体直接做 `@RequestBody`;Thymeleaf 视图名拼接
- MyBatis `${}`;JPA/HQL 拼接;`String.matches` 是全匹配而 `find` 不是;`Path.resolve` 遇绝对路径丢弃基路径

## Go
- 危险:`exec.Command("sh","-c",…)`、`text/template` 输出 HTML、`template.HTML/JS`、`filepath.Join` 拼外部输入、`InsecureSkipVerify`、`math/rand` 生成秘密
- 陷阱:忽略 `err`;`path.Clean` 不能单独防穿越;归档条目名未校验;`io.ReadAll` 无上限;HTTP 服务缺超时;shadowing 使鉴权错误丢失;`http.Redirect` 目标未校验;JSON 字段名大小写不敏感匹配与重复键

## PHP
- 危险:`eval`、`include/require` 变量路径、`unserialize`、`system` 族、`preg_replace /e`(旧版本)、`extract`、`parse_str`
- 陷阱:松散比较 `==`;`in_array` 默认非严格;`md5` 魔术哈希;上传只查扩展名黑名单;`header("Location")` 后未 `exit`
- Laravel:`whereRaw/DB::raw`、`$guarded = []`、`{!! !!}`、`APP_DEBUG`、`APP_KEY` 泄露
- WordPress 插件:`wp_ajax_nopriv_*`;nonce 不是权限检查,需 `current_user_can`;`$wpdb->prepare`;REST `permission_callback` 返回恒真

## Ruby
- 危险:`eval`、`send/public_send/constantize` 用户可控、`Marshal.load`、`YAML.load`、`system`/反引号、`Kernel#open` 参数以 `|` 开头
- Rails:`where("... #{x}")`、`order(params[:o])`、`html_safe/raw`、`permit!`、`render params[...]`、`skip_before_action`、`redirect_to` 外部地址、正则用 `^$` 而非 `\A\z`

## C# / .NET
- 危险:`BinaryFormatter`、`TypeNameHandling`、`Process.Start`、`FromSqlRaw` 拼接、`Html.Raw`、`XmlDocument` 配置解析器
- 陷阱:`Path.Combine` 遇根路径丢弃前缀;控制器级 `[AllowAnonymous]` 覆盖方法级 `[Authorize]`;过度绑定;防伪令牌缺失

## Rust
- `unsafe`、FFI、`Command` 参数、`Path::join` 遇绝对路径替换、`unwrap` 导致服务退出、release 整数回绕、`serde` 默认忽略未知字段与多种解析器差异、阻塞调用拖垮异步运行时
