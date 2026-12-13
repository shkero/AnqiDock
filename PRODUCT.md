# Product — bt-AnqiDock

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

在宝塔 Linux 服务器上运营多个 AnqiCMS 分站的模板开发者与站点管理员。插件按每台服务器独立安装、管理本机站点的方式运行，同一个安装包同时兼容宝塔面板 `10.0.2`（Python 3.7.16）与 `13.2.0`（Python 3.13.14）。

## Product Purpose

**AnqiDock** 是在宝塔面板本地导入的单机个人插件。用户已经完成网站开发。插件负责查看当前服务器上的 AnqiCMS 实例与分站状态，为新分站准备独立空库、数据库账号、专属目录和宝塔原生反代。开发者自行放入成品文件并导入 SQL。插件永远只读核验分站库，不初始化、不改址、不导库、不删库。

资源准备与启用严格分离：准备阶段不提前向主库 `websites` 写入残缺记录（避免 AnqiCMS `InitWebsites` 在人工导入前对空库自动建表），也不在插件状态中保存数据库密码；反代创建后保持正常开启状态（便于同步配置 SSL 证书等）；待开发者导入成品文件与 SQL 并通过只读核验后，由管理员明确确认才向主库 `websites` 登记完整分站、合并重启一次共享 Go 实例并完成回环验站。

## Operating Context

单个 AnqiCMS Go 进程在同一端口承载多个分站，各分站拥有独立的 MySQL 数据库与专属站点目录，由宝塔原生反向代理绑定域名并向共享进程发送规范 `Host`。本机站点页采用全宽 `38px` 紧凑列表（异常默认置顶、连续纵向滚动、单列状态、点击域名就地展开详情、待办独立筛选）；单实例仅展示 `anqi (:8001) · 运行中 · N 站`，多实例时展示实例切换器。

## Capabilities and Constraints

- **分站数据库永久只读**：对分站库仅执行 `SELECT` / `SHOW` 只读查询；任何向分站库写入、初始化、改址或删除分站库的动作均不提供实现。
- **未知绝不猜为缺失**：数据库权限不足、连接超时、面板表不可读或透传 `Host` 缺乏独立覆盖证据时，一律标记为 `unknown` 并加锁保护，严禁误判为缺失或孤儿资源。
- **共享实例邻站保护**：批量启用合并为一次 Go 进程重启，探测就绪后逐站做回环黑盒核验并对比邻站摘要；若重启或邻站异常，立即回退本次新增 `websites` 记录并停用对应反代。
- **单机极简架构**：无分布式管理、无跨机通信、无跨机迁移或分块传包通道，零第三方内置运行库。
- **明确边界**：不包含跨机资产总表、SSH 密钥托管、DNS 解析修改、SSL 证书签发、模板上传器、母站克隆、CMS 内容编辑及数据库备份导入导出。

## Evidence on Hand

- 当前本机对账与防腐层契约见[四端对账与适配契约](docs/live.md)、[开发进度](docs/next-steps.md)与[验收记录](docs/verification.md)。
- 历史规格归档（仅保留背景参考，跨机迁移部分已按单机产品范围裁剪）：[anqi-bt-plugin.md](anqi-bt-plugin.md) · [anqi-bt-plugin-prompt.md](anqi-bt-plugin-prompt.md)
- 界面交互基准：[ui-reference.html](design-assets/ui-reference.html) · [local-sites.png](design-assets/local-sites.png)
