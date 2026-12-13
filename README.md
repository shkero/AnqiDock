# AnqiDock

AnqiCMS 多站点管理的宝塔 Linux 单机个人插件，包名 `anqidock`，版本 `0.4.7`。

**`0.4.7` 采用「函数式核心 + 单一宝塔防腐层 + 验站后延迟入表」架构与四态静默微图标界面（单行工具栏、待上线准备区、内联展开式批量建站台、三图标悬停提示运行检查、四栏双列键值详情带、右侧宿主与操作记录滑出抽屉），支持宝塔网站与数据库双删后的主库残留记录一键确认清理，通过单一安装包同时兼容宝塔 Linux 面板 `10.0.2`（Python `3.7.16`）与 `13.2.0`（Python `3.13.14`），零内置第三方依赖。**

| 入口 | 当前可以做什么 | 明确限制 |
| --- | --- | --- |
| 宝塔个人插件 ZIP | 当面板可导入 `public`、`database`、`mod.project.proxy.comMod`、`goModel` 与 `pymysql` 时开启单机写模式（`writable=True`）：扫描全机已占域名/库/账号/目录，幂等准备分站资源（空库、独立账号、目录及原生反代，准备期不向主库 `websites` 写入残缺记录、不在插件状态保存密码），只读核对开发者手工导入结果，合并重启一次 Go 实例完成本机回环验站与主库启用（异常自动摘除新增登记回退），支持「补建反代」以及宝塔网站与数据库均已删除后的「移除残留记录」；缺少面板运行模块时自动退回只读查看与预览 | 管理入口仅接受已登录、同源且通过 CSRF 检查的请求。每台服务器独立安装管理本机站点，不包含分布式或跨机迁移能力。所有分站业务数据库永久只读（仅 `SELECT`/`SHOW`），从不初始化表结构、导库、删库或删除磁盘文件 |
| 本地演练服务器 | 直接复用生产 `PanelService` 与纯函数对账核心，在临时或标记目录演练巡检、新建空库与停用反代、手工导入核对、单站/批量启用、补建缺失反代与宿主/操作记录抽屉 | 使用本机轻量宝塔/MySQL 桩对象，仅绑定 `127.0.0.1` 回环地址 |
| 自动化套件 | `test_reconcile` 纯函数表驱动测试、`test_baota_contract` 宝塔 `10.0.2` / `13.2.0` 真机脱敏夹具契约与 Python `3.7`–`3.13` 静态兼容性测试、`test_integration` 有状态中断恢复与邻站回滚测试、`test_plugin` 控制器鉴权与 Linux 安装卸载测试、Playwright 浏览器端到端回归 | 生产服务器仅执行零落盘只读核验；涉及建库、改反代、写主库与重启 Go 进程的破坏性副作用在本地有状态集成测试及授权隔离测试环境验证 |

## 快速演练

在项目根目录用 Python 3.9 或更高版本运行（实机插件后端本身兼容 Python `3.7`–`3.13`），无需安装第三方 Python 包：

```sh
python -m simulator --sites 26 --instances 1
```

打开 [本机演练界面](http://127.0.0.1:8765/)。服务仅绑定 IPv4 回环地址，默认退出时自动清理临时目录。使用 `--port 8766` 可更换端口；需要跨进程保留演练状态时可指定独立新子目录：

```sh
python -m simulator --sites 26 --instances 2 --state .run/demo
```

1. 点击「新建分站」展开内联建站台，按行输入域名或网址（支持批量粘贴、中文域名及常见多级后缀如 `.com.cn` / `.co.uk`）。裸域默认推导 `www` 主域名并同时绑定裸域，网站目录带 `/www/wwwroot/` 内联前缀，宝塔网站与数据库备注自动取纯净裸域或独特二级域（如 `abc.com`、`ts.abc.com`）。
2. 确认后幂等准备空库、独立账号、专属目录与宝塔原生反代（无需停用反代，便于直接配置 SSL 或重定向），顶部自动出现「待上线准备条」（提供空库与目录一键复制）。准备期间主库 `websites` 不写入记录，避免 AnqiCMS `InitWebsites` 在导入前对空库自动建表。
3. 开发者自行放入成品文件并导入 SQL 后，切回页面自动刷新或点击「重新检查」。若 `base_url` 与目标地址不符则展示差异并阻断；核对通过后点击「核验并启用」或「批量启用 N」，插件从宝塔 `databases` 表即时读取对应库密写入 `websites`、合并重启一次 Go 实例并完成回环黑盒验站。

## 构建与核验

仓库随附确定性发布包 [anqidock.zip](dist/anqidock.zip)（约 199 KiB）与 [SHA-256 摘要](dist/anqidock.zip.sha256)。执行 `python scripts/build.py --check` 会在临时目录重新构建并逐字节校验。

```sh
python scripts/build.py
python scripts/build.py --check
```

压缩包唯一根目录为 `anqidock/`，仅包含插件元数据、控制器、安装脚本、单机核心模块（`baota_acl`、`reconcile`、`probe`、`domains`、`state`、`guard`、`rpc`）与原生前端静态文件；不含任何第三方库、模拟器或测试文件。

## 宝塔 `10.0.2` 与 `13.2.0` 兼容机制

`anqidock/dockcore/baota_acl.py` 通过单一防腐层与**运行时能力探测**抹平两个版本的真实差异，业务层零版本分支：

- **Python 运行时跨度（`3.7.16` → `3.13.14`）**：全代码库遵循 Python `3.7` 语法子集，不使用海象运算符 `:=`、`match`、`str.removeprefix` 等 `3.8+` 特性，同时不引用 Python `3.13` 已移除的标准库模块，由 `test_baota_contract` AST 测试强制守卫。
- **反代启停能力探测**：`13.2.0` 的 `comMod.main` 提供 `set_site_stop(site_name, status)`（整数 `status` 参数）；`10.0.2` 的 `comMod.main` 无此方法，防腐层通过 `hasattr(proxy_obj, "set_site_stop")` 自动回退至 `panelSite().SiteStop` / `SiteStart`。
- **反代真实元数据读取**：两个版本的 `sites.project_config` 在创建反代后均可能保留空白模板，防腐层优先读取 `/www/server/proxy_project/sites/<name>/<name>.json` 获取真实转发规则、SSL 与重定向配置。
- **Go 实例重启与启动探测**：统一采用 `stop_project`（忽略已停状态）+ `start_project`，规避 `10.0.2` 中 `restart_project` 因进程未运行而中断启动的问题；启动探针同时兼容 AnqiCMS `v3.8.6+` 的 `GET /__startup` JSON 响应与 `v3.6.6` / `v3.8.0` 返回的 HTTP `404` 就绪响应。

## 安装、升级与卸载

1. **安装**：保持全局面板 API 关闭，在宝塔「软件商店 → 第三方应用 → 导入插件」上传校验过的 `anqidock.zip`。安装脚本优先使用 `/www/server/panel/pyenv/bin/python`。
2. **巡检与建站**：打开插件核对实例端口与分站状态（未知状态绝不判定为缺失）。新建分站准备资源后，按页面提示手工上传站点成品文件并导入 SQL，核验通过后确认启用。
3. **升级与卸载**：相同插件名覆盖导入即可升级并保留 `/www/server/panel/data/anqidock`（`0700`）下的轻量 `state.json`（`0600`，不含任何数据库密码）。卸载仅移除 `/www/server/panel/plugin/anqidock` 插件代码，保留私有状态文件与全部站点目录、反代和数据库。

## 自动化验收

```sh
python -B -m unittest discover -s tests -v
npm ci
npx playwright install chromium
python -B -m tests.browser
```

## 维护文档

- [四端对账、防腐层与兼容性契约](docs/live.md)
- [重构进度与实机写入验收清单](docs/next-steps.md)
- [版本验收记录与真机核验结果](docs/verification.md)
- [产品边界定义](PRODUCT.md)
