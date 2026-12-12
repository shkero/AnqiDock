# 开发前核查记录

2026-12-12，工作站为 Windows，另有 WSL2 Ubuntu-D（Python 3.12.3）。本地未安装宝塔 Linux 面板，无已授权的隔离双机。未访问生产机，未改变 API、白名单或业务数据。以下为源码和文档证据，本记录不授予写权限。

## 版本与差异

以 [v3.8.6](https://github.com/fesiong/anqicms/tree/v3.8.6) 的原始文件逐个计算 SHA-256。此次 git ls-remote 返回 01306bef2181aa77f94a44262d471dc3b39cfb62，规格所列 [c71efea](https://github.com/fesiong/anqicms/tree/c71efeaf48fe69cfeb0d77bfbcbb5efba5699270) 与标签不同。下列八个文件分别从标签、两个提交下载，比对均逐字节相同。其他文件不推定相同。

| 文件 | SHA-256 前 16 位 | 本项目约束 |
| --- | --- | --- |
| [model/website.go](https://github.com/fesiong/anqicms/blob/v3.8.6/model/website.go) | 3E6DA749B1F208D3 | BaseUrl 不入主库，按 id、root_path、parent_id、mysql 定位 |
| [config/mysql.go](https://github.com/fesiong/anqicms/blob/v3.8.6/config/mysql.go) | A6DBDFE213463751 | use_default 会共用默认站凭据，须查实际引用 |
| [provider/setting.go](https://github.com/fesiong/anqicms/blob/v3.8.6/provider/setting.go) | BF89AFFFD1590780 | 子库 settings 取 system 与 storage，核对地址和模板 |
| [route/manage.go](https://github.com/fesiong/anqicms/blob/v3.8.6/route/manage.go) | E37A4F7A587DBBA6 | 管理接口需要独立管理员鉴权 |
| [controller/manageController/website.go](https://github.com/fesiong/anqicms/blob/v3.8.6/controller/manageController/website.go) | 1F87DA74C090634C | 新建流程初始化模板、管理员和存储，禁止用于存量挂载 |
| [bootstrap.go](https://github.com/fesiong/anqicms/blob/v3.8.6/bootstrap.go) | F9FDD7EB595ED8DC | 模板重载与进程重启分开 |
| [provider/website.go](https://github.com/fesiong/anqicms/blob/v3.8.6/provider/website.go) | B093632975B46C7D | 初始化有迁表和后台工作，必须验证单站隔离 |
| [provider/startup.go](https://github.com/fesiong/anqicms/blob/v3.8.6/provider/startup.go) | 3C8271EA96CC733C | /__startup 提供总进度，站点仍可能返回 503 |

## 宝塔契约

- [Linux 插件规范](https://www.bt.cn/data/BT-Panel-Plugin-Doc.pdf)（本次文件 SHA-256 为 6fd01b212efab676a10aa7e625472a76a1bedc349d5617bc2764b519e93424a7）第 1、8、9 页及 [官方示例](https://www.bt.cn/demo.zip) 已读。插件名、目录名和主类名对应。管理请求经 /plugin 的 POST，参数避开保留名。插件动态路由需独立校验权限，静态目录不放私密文件。
- [面板 API](https://docs.bt.cn/api/) 的签名依赖面板级密钥，不能替代插件授权。[Go 项目管理](https://docs.bt.cn/user-guide/site/go/) 提供项目目录、启动与端口观测线索，不据此推定任何内部 Python 模块稳定。
- [创建反代](https://docs.bt.cn/api/proxy/create/) 后比较[项目](https://docs.bt.cn/api/proxy/get-list/)、[绑定域名](https://docs.bt.cn/api/proxy/get-domain-list/)和[上游规则](https://docs.bt.cn/api/proxy/get-proxy-list/)。[删除反代](https://docs.bt.cn/api/proxy/delete/) 的 remove_path=0 仍需在隔离机验证保留目录效果。
- [PSL](https://publicsuffix.org/list/) 离线快照 2026-12-11_12-59-20_UTC，SHA-256 为 0907e7d7aadac7a58895734e14e75c4691efc622aa5d9393ef12a605e15c5944，保留 MPL 2.0 声明。域名编码随包附带 [idna 3.10](https://pypi.org/project/idna/3.10/) 与 BSD 许可证。Context7 未匹配此库，已直接检查所打包版本的 core.py 参数。

## 实机解锁条件

必须逐版本记录面板构建号、CMS 二进制版本和两端指纹、API 开关、入口限制、资源变化前后快照摘要及操作员验收时间。隔离双机分别验证本机原生能力、空白与存量两分支、直连与临时签名权限、大流及中断恢复。模拟结果不得用作自动解锁依据。
