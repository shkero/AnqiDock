# AnqiDock

AnqiCMS 多站点管理的宝塔 Linux 单机个人插件（包名 `anqidock`，版本 `0.4.7`），通过单一离线安装包同时兼容宝塔 Linux 面板 `10.0.2`（Python `3.7.16`）与 `13.2.0`（Python `3.13.14`），零第三方运行依赖。

插件面向已完成站点开发的模板开发者与管理员：负责巡检本机 AnqiCMS 实例与分站四端状态（主库 `websites`、分站 MySQL 库、宝塔原生反代、站点物理目录），为新分站幂等准备空库、独立账号、专属目录与开启态反代，在开发者手工上传成品文件并导入 SQL 后只读核验配置、合并重启一次共享 Go 实例并完成本机回环验站启用，同时支持缺失反代补建以及宝塔网站与数据库双删后的主库残留记录确认清理。

## 架构与安全不变量

- **单机边界与分站库永久只读**：每台服务器独立安装管理本机站点，无跨机通信、跨机迁移、DNS/SSL 签发、模板上传器或 CMS 内容编辑能力；对所有分站业务库仅执行本机回环 `SELECT` / `SHOW`（强制 `local_infile=False` 与 `3s` 超时），绝不初始化表结构、自动改址、导库、删库或删除站点磁盘文件。
- **验站后延迟入表与零密码旁路落盘**：准备阶段不在主库 `websites` 预写残缺记录（防止上游 AnqiCMS `InitWebsites` 在人工导入 SQL 前对空库自动建空白表），也不在 `/www/server/panel/data/anqidock/state.json`（目录 `0700`、文件 `0600`）保存任何数据库密码；站点目录限制在受控根目录（如 `/www/wwwroot`）下的单层真实目录（拒绝 `..` 与软链，以 `AnqiDock:<domain>` 备注标识自有待导入资源）；确认启用瞬间才从宝塔 `public.M('databases')` 即时读取对应库密组装写入 `websites`。
- **未知绝不猜为缺失（`unknown` ≠ `bad`）**：主库或子库无权限（MySQL `1044/1045/1142`）、连接超时、面板表不可读、目录 `PermissionError`、HTTPS 站点反代未开本地 SSL（可能由前置网关卸载），或透传 `Host` 缺乏独立覆盖证据时，一律标为 `unknown` 并加锁保护（`protected=True`），严禁误判为缺失或孤儿资源；仅当宝塔网站与数据库均确证不存在时才允许确认移除主库残留记录。
- **共享实例邻站保护**：单站或批量启用合并为一次 Go 进程重启，经 `127.0.0.1` 禁重定向回环探针校验目标站点与邻站摘要；若探针失败、串站或邻站异常，立即回退本次新增 `websites` 记录并停用对应反代。
- **入口鉴权与生产零试写**：控制器仅接受已登录宝塔面板同源 `POST /plugin` 请求并校验会话 CSRF（缺少面板运行模块时自动退回只读预览）；生产服务器严禁执行破坏性试写。

## 宝塔 `10.0.2` 与 `13.2.0` 宿主兼容要点

`anqidock/dockcore/baota_acl.py` 通过单一防腐层与运行时能力探测抹平双版本差异，业务层零版本分支：

- **Python 运行时跨度（`3.7.16` → `3.13.14`）**：全代码库遵循 Python `3.7` 语法子集（禁用 `:=`、`match`、`removeprefix` 等 `3.8+` 特性）且不引用 Python `3.13` 已移除标准库模块，由 `tests/test_baota_contract.py` AST 测试守卫。
- **面板库密按需读取**：两个版本的 `public.M('databases')` 查询均自动解密返回明文字符串；只读巡检不查 `password` 列，仅在启用入表瞬间按库名读取。
- **反代真实元数据与默认生成物**：创建反代后 `sites.project_config` 可能保留空白模板，防腐层优先读取 `/www/server/proxy_project/sites/<name>/<name>.json`；`comMod.create` 默认生成的 `proxy_cache_dir` 与 `.user.ini`（连同 `.well-known`）在目录检查白名单放行。
- **反代启停能力探测**：`13.2.0` 提供 `comMod.main.set_site_stop(site_name, status)`（整数 `status`），`10.0.2` 无此方法，通过 `hasattr(proxy_obj, "set_site_stop")` 自动回退至 `panelSite().SiteStop` / `SiteStart`。
- **Go 实例重启与启动探针**：统一显式调用 `stop_project`（忽略已停失败）+ `start_project`，规避 `10.0.2` 中 `restart_project` 在已停状态中止启动的问题；启动探针同时兼容 AnqiCMS `v3.8.6+` 的 `GET /__startup`（`phase=ready`）与 `v3.6.6` / `v3.8.0` 返回的 HTTP `404`。

## 快速演练与构建

在项目根目录用 Python 3.9+ 启动仅绑定 `127.0.0.1` 的本机演练服（复用生产 `PanelService` 与纯函数对账核心，默认退出自动清理临时目录）：

```sh
python -m simulator --sites 26 --instances 1
python -m simulator --sites 26 --instances 2 --state .run/demo
```

构建或逐字节校验确定性离线安装包 [dist/anqidock.zip](dist/anqidock.zip) 与 [dist/anqidock.zip.sha256](dist/anqidock.zip.sha256)：

```sh
python scripts/build.py
python scripts/build.py --check
```

## 安装、升级与卸载

1. **安装**：保持全局面板 API 关闭，在宝塔「软件商店 → 第三方应用 → 导入插件」上传校验过的 `dist/anqidock.zip`（安装脚本优先使用 `/www/server/panel/pyenv/bin/python`）。
2. **建站与启用**：点击「新建分站」按行粘贴域名（裸域默认双绑裸域与 `www`，目录带 `/www/wwwroot/` 前缀，备注自动取纯净域名）准备资源；手工放入成品文件并导入 SQL 后返回重查（`base_url` 不符则阻断），核验通过后确认启用。
3. **升级与卸载**：同名覆盖导入即可升级并保留 `/www/server/panel/data/anqidock/state.json`；卸载仅移除 `/www/server/panel/plugin/anqidock` 插件代码，保留私有状态文件与全部站点目录、反代和数据库。

## 自动化与隔离机验收

```sh
python -B -m unittest discover -s tests -v
npm ci
npx playwright install chromium
python -B -m tests.browser
```

首次在授权隔离的宝塔 `10.0.2` / `13.2.0` 测试主机验证破坏性写操作前，按序核对：
1. 导入 `dist/anqidock.zip`，确认登录态、CSRF 校验与 `writable=True` 正常。
2. 新建 1 个测试待导入分站，确认宝塔空库、`/www/wwwroot/<dir>` 目录及开启态原生反代均已就位，且主库 `websites` **未新增记录**。
3. 手工放入测试模板文件并导入测试 SQL，重查确认进入「待启用」（改错测试库 `base_url` 时确认显示「地址不符」并阻断启用）。
4. 点击「核验并启用」，确认主库 `websites` 新增 `status=1` 记录、共享 Go 实例仅合并重启一次，且目标分站与邻站访问均正常。
