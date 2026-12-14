# 反序列化、原型污染、密码学与敏感数据

## 不安全反序列化 (CWE-502)
| 语言 | 危险接口 |
|---|---|
| Python | `pickle`、`marshal`、`shelve`、`jsonpickle`、`yaml.load`(非 SafeLoader)、`torch.load`(`weights_only=False`)、`joblib.load`、`numpy.load(allow_pickle=True)` |
| Java | `ObjectInputStream`、`XMLDecoder`、XStream、Jackson 多态类型、Fastjson autoType、SnakeYAML 默认构造器 |
| .NET | `BinaryFormatter`、`TypeNameHandling` ≠ None、`LosFormatter`、`NetDataContractSerializer` |
| PHP | `unserialize`、部分版本的 `phar://` 元数据 |
| Ruby | `Marshal.load`、`YAML.load`(核对 Psych 版本)、`Oj` 对象模式 |
| JS | `node-serialize` 类库、把函数文本还原执行的实现 |

需证明:数据来源可被低信任方控制(含缓存、队列、Cookie、模型与项目文件);类型过滤缺失。通常**无需**构造利用链:在隔离环境证明能实例化一个无害的、预期之外的类型即可。
修复:换数据格式;类型白名单;签名仅在密钥确实保密时有效。

## 原型污染 (CWE-1321)
查:递归合并、深拷贝、按路径赋值(`set(obj, "a.b", v)`)、查询串解析,键来自输入且未拦截 `__proto__`、`constructor`、`prototype`。
库项目中污染本身可受理;应用中应找到**使用点**(gadget):权限判断读取未定义属性、模板编译选项、子进程参数。分别记录污染与利用两段。
证明:污染后一个新建空对象上出现标记属性(在独立进程中)。

## 密码学 (CWE-327/330/345/347/208)
有实质意义的缺陷:
- 安全值(会话、重置令牌、密钥、验证码)用非密码学随机数,或种子可预测
- 加密无认证,攻击者可篡改密文;CBC 错误可区分(填充预言)
- nonce/IV 复用(GCM/CTR/流密码);ECB 泄露结构
- 密钥硬编码或有公开默认值;口令直接当密钥
- 签名校验可跳过、算法由数据决定、校验结果未使用
- 令牌/MAC 非恒定时间比较(远程利用难度高,如实评级)
- 证书或插件签名验证形同虚设

不算:MD5/SHA1 用于缓存键、去重;测试密钥;非安全场景的随机数。**先确认这个值保护什么。**

## 密钥与凭据 (CWE-798/312)
- 查工作树和 git 历史、CI 配置、镜像层、前端打包产物、示例配置
- 区分:占位符、测试值、公开标识符(publishable key)、真实密钥
- **不要调用验证**;报告只写前后几位、位置、类型;建议立即轮换(删除提交不够)
- 硬编码默认密钥如果被生产部署沿用,是实质漏洞,要证明缺省时静默启用

## 敏感信息暴露 (CWE-200/209/532)
API 响应多余字段;错误响应含堆栈、SQL、路径、环境变量;调试与指标端点未认证;日志记录令牌或口令;`.env`、`.git`、备份文件被静态服务;浏览器缓存或 URL 中携带令牌;删除不彻底。
说明**谁**能读到**什么**,以及由此能做什么。仅版本号或路径泄露通常不报。
