# `baota_acl` 与 `reconcile` — 单一防腐层与纯函数四端对账说明

本文档说明 `0.4.0` 重构后的后端核心分层、安全边界、四端对账矩阵，以及宝塔 `10.0.2` 与 `13.2.0` 的真实接口兼容性契约。

---

## 1. 架构分层（Functional Core, Imperative Shell）

后端按职责收敛为 7 个核心模块（无第三方内置依赖）：

1. **[reconcile.py](../anqidock/dockcore/reconcile.py)（零 I/O 函数式核心）**：
   - 只接收标准化字典快照，输出四端对账结果（`[登记, 库, 反代, 目录]`）、待启用分站阶段（`waiting / mismatch / ready / failed / incomplete`）、备份四态分类（`ok / failed / uncovered / unknown`）、资源冲突结果与补建反代计划。
2. **[baota_acl.py](../anqidock/dockcore/baota_acl.py)（宝塔单一防腐层 `BaotaRuntime` + 命令式外壳 `PanelService`）**：
   - 统一封装宝塔 `public.M`、`database`、`mod.project.proxy.comMod`、`panelSite`、`mod.project.go.goModel` 与 `pymysql` 调用，吞掉 `10.0.2` 与 `13.2.0` 的内部差异，向上只暴露结构固定的标准字典。
   - 执行基于当前真实状态的水平触发幂等收敛（Level-Triggered Reconciliation）与验站后延迟入表（Deferred Registration）。
3. **[probe.py](../anqidock/dockcore/probe.py)（本机回环黑盒 HTTP/HTTPS 探针）**：
   - 基于标准库 `http.client` 与 `ssl` 直连 `127.0.0.1`，自定义 `Host` 与 TLS SNI、禁止自动跟随重定向，核验 AnqiCMS 启动状态（兼容 `v3.8.6+` `/__startup` JSON 与 `v3.6.6` / `v3.8.0` HTTP `404`）及站点特征标记。
4. **[domains.py](../anqidock/dockcore/domains.py)（轻量标准库域名规范化）**：
   - 基于 Python 内置 `encodings.idna` 与常用多级公共后缀集合推导规范域名、绑定列表、默认库名与目录名。
5. **[state.py](../anqidock/dockcore/state.py)（无密码轻量私有状态存储）**：
   - 在 `/www/server/panel/data/anqidock/state.json`（目录 `0700`、文件 `0600`）原子持久化手工补录实例、待导入分站元数据与脱敏审计记录，通过 `fcntl.flock`（Windows 为 `msvcrt.locking`）保护单实例并发写操作；**不存储任何数据库密码或密钥**。
6. **[guard.py](../anqidock/dockcore/guard.py) & [rpc.py](../anqidock/dockcore/rpc.py)**：输入标识符校验、确定性摘要与统一 JSON 错误响应封装。

---

## 2. 安全与数据边界不变量

1. **分站库永久只读**：对分站 MySQL 数据库仅执行 `SELECT` / `SHOW` 只读查询（强制 `local_infile=False` 与 `3s` 短超时，仅校验本机回环地址 `127.0.0.1` / `localhost` / `::1`），绝不建表、导库、改址或删库。
2. **零密码旁路落盘**：准备阶段不在主库 `websites` 预写残缺记录，也不在 `state.json` 保存密码；启用时直接从宝塔 `public.M('databases')` 即时读取对应空库凭据组装 `websites.mysql`。
3. **路径约束与防误认领**：站点目录限制在受控站点根目录（如 `/www/wwwroot`）下的单层真实目录，拒绝 `..` 与符号链接；新建目录、数据库与反代必须先确认未被现有非本批资源占用，并通过 `AnqiDock:<domain>` 备注标记识别自有待导入资源，绝不误认领用户已有资源。
4. **共享实例爆炸半径保护**：多站启用合并为单次 Go 进程重启；若重启后启动探针失败、目标站点回环黑盒探测串站或邻站摘要不一致，立即删除刚插入的 `websites` 记录、保持反代停用并刷新实例回退。

---

## 3. 四端对账与「未知绝不猜为缺失」判定矩阵

| 维度 (`checks` 下标) | `ok` 条件 | `bad`（确证异常/缺失）条件 | `unknown`（核对失败/未知，强制 `protected=True`）条件 |
| --- | --- | --- | --- |
| **0 · 登记** (`websites`) | `status=1`，连接 JSON 与路径有效，库与目录排他，`parent_id` 合法 | `status!=1`；连接 JSON 损坏或库名为空；非本机数据库地址；多站共用库或目录；`parent_id` 悬空或循环 | 主库自身连接认证失败或超时（整实例 `db_status="unknown"`，禁判孤儿） |
| **1 · 库**（子库 + 面板 `databases`） | 子库可连接、`settings.system.base_url` 合法，且已在宝塔 `databases` 表登记 | MySQL `1049`（库不存在）；MySQL `1146`（缺 `settings` 表）；`system` 记录缺失或 `base_url` 无效；面板 `databases` 表可读但未登记；多站共用库 | MySQL `1044/1045/1142`（无权限/认证失败）；连接或查询超时；缺少 `pymysql`；宝塔 `databases` 表不可读 |
| **2 · 反代**（宝塔反代元数据 + 回环探测） | 唯一命中启用的宝塔 `proxy` 项目，覆盖全部 CMS 域名，上游指向 `127.0.0.1:<实例端口>`，发送规范 `Host`（或透传 `Host` 已被重定向/回环探针覆盖） | 面板表可读且域名已知，但无匹配反代、命中多个反代、反代已停用、域名被非反代站点占用、上游端口不符或 `Host` 不符 | 透传 `Host` 存在未覆盖别名且缺少独立探测特征；HTTPS 站点反代未开启 SSL（可能由前置网关卸载）；子库或面板反代表不可读 |
| **3 · 目录**（物理目录） | 受控根目录下的真实单层目录，无符号链接，存在 `template/<启用模板>` 与 `public/` | 目录或必需 `template/<包名>` / `public/` 不存在；含符号链接或路径越界；多站共用目录 | 目录或子目录触发 `PermissionError` 或底层 I/O 异常 |

---

## 4. 宝塔 `10.0.2` 与 `13.2.0` 真机实测兼容性矩阵

| 调查项 | 宝塔 `10.0.2` 实测结果 | 宝塔 `13.2.0` 实测结果 | `baota_acl` 统一处理方式 |
| --- | --- | --- | --- |
| 面板 Python / SQLite / Flask | `Python 3.7.16` / `SQLite 3.45.1` / `Flask 2.2.5` | `Python 3.13.14` / `SQLite 3.53.1` / `Flask 3.1.3` | 严格遵循 `3.7`–`3.13` 公共标准库子集，AST 自动测试守卫 |
| `public.M('databases')` 密码字段 | ORM 查询自动解密返回明文字符串 | ORM 查询自动解密返回明文字符串 | 只读巡检不查 `password` 列；仅在启用入表瞬间按库名读取 |
| 反代配置文件真实落盘位置 | `/www/server/proxy_project/sites/<name>/<name>.json`（`sites.project_config` 为空白模板） | 同左 | 优先读取 `<name>.json`，兼容回退 `sites.project_config` |
| `comMod.create` 默认生成项 | 自动创建 `/www/wwwroot/<site>/proxy_cache_dir` 与 `.user.ini` | 同左 | 目录白名单放行 `proxy_cache_dir`、`.user.ini`、`.well-known` |
| 反代启停接口 | `comMod.main` **无** `set_site_stop`，使用 `panelSite().SiteStop` / `SiteStart` | `comMod.main.set_site_stop(site_name, status)`（读取整数 `status`） | `hasattr(proxy_obj, "set_site_stop")` 能力探测自动分发 |
| Go 项目重启接口 | `goModel.restart_project` 在进程已停时会因 `stop_project` 返回失败而中止启动 | `restart_project` 忽略停止失败继续启动 | 统一显式调用 `stop_project` + `start_project` |
| AnqiCMS 启动探测 (`/__startup`) | 实机 `v3.8.0` 返回 HTTP `404` | 实机 `v3.6.6` 返回 HTTP `404`（`v3.8.6+` 返回 JSON `phase`） | 应用端口返回有效 HTTP `404` 或 `phase=ready` 均视为进程就绪 |
