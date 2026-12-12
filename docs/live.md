# `anqidock.dockcore.live` — 本机只读发现与四端对账模块说明

本文档定义 `anqidock/dockcore/live.py` 的接口契约、安全边界、四端对账与未知态判定规则，以及在取得授权隔离测试机前后的实机核验清单。

---

## 1. 职责边界与只读安全不变量

`anqidock.dockcore.live` 仅负责当前宝塔服务器上的**只读探测与四端状态对账**，不执行任何建站、改库、反代增删、进程重启或跨机通信操作：

1. **延迟导入**　本机只读模块顶层兼容 Python 3.7 标准库。宝塔内部 `public` 模块与 `pymysql` 均在调用 `discover()` 时按需延迟导入，缺失时标为 `unknown`。双端演练仍需 Python 3.9 或更高版本。
2. **严禁外部命令与数据库写操作**：
   - 不导入、不调用 `subprocess`、`os.system`、`os.popen` 或 `public.ExecShell`。
   - 对宝塔面板仅执行 `public.M('sites' | 'domain' | 'databases' | 'backup').field(...).order(...).select()` 只读查询（且从不查询 `databases.password` 列）。
   - 对 MySQL 仅执行 `SELECT` 只读查询（不读取 `websites.token_secret` 列，不读取 `ai_setting`、`pay`、`sms`、`sendmail` 等第三方密钥配置键），强制传入 `local_infile=False` 与连接/读写短超时（默认 `3s`）。
3. **防任意文件读取与防伪造 `config.json` 泄密**：
   - 所有实例与分站目录校验均通过 `os.lstat` 与逐级路径段检查拒绝符号链接（Symlink / Reparse Point）、`..` 路径穿越、系统敏感目录（如 `/etc`、`/proc`、`/www/server/panel/data`）以及嵌套在其他站点 `public/`、`uploads/`、`cache/`、`template/` 下的伪造子目录。
   - **先确认实例归属，再连接本机数据库**：候选目录必须同时满足受控站点根目录约束，并通过「宝塔 Go 项目登记」或「本机 AnqiCMS 可执行程序魔数/权限 + `locales/` 或 `template/` 结构特征」归属核验后，才读取 `config.json`；任何非本机回环（`127.0.0.1` / `localhost` / `::1` 之外）的 MySQL 地址一律拒绝建立网络连接，防止伪造 `config.json` 诱导插件连接外部恶意 MySQL 或跨库探测泄密。
4. **全链路脱敏**：读取到的数据库密码、存储密钥、令牌与连接信息即时注册至当次调用内存脱敏器（`_Redactor`），对所有输出证据文本擦除明文密码、JSON/DSN 凭据串、URL 内嵌账号密码与原始 SQL 文本，同时保护 `/www/wwwroot/...` 等正常路径不被弱口令（如 `root`）误伤替换。

---

## 2. 接口契约

### 2.1 `live.discover(path=None, port=None, **test_hooks) -> dict`

```python
from anqidock.dockcore import live

# 1. 自动扫描宝塔面板已登记的本机 Go 项目并对账全部实例
snapshot = live.discover()

# 2. 按端口过滤本机已登记实例
snapshot_8001 = live.discover(port=8001)

# 3. 手工补录路径与端口（强制归属核验与 config.json 端口交叉比对）
manual_snapshot = live.discover(path="/www/wwwroot/anqicms", port=8001)
from_binary = live.discover(path="/www/wwwroot/anqicms/anqicms", port=8001)
```

宝塔 Go 项目的「根目录」字段可能指向程序文件。发现流程将登记路径和补录路径统一解析为受控目录，按这个目录匹配登记、去重并计算实例指纹。文件形式须先通过父目录、普通文件、执行权限和程序头校验。只读程序的前 64 字节，不受整个程序大小影响。配置和反代文件仍需完整读取并满足原有大小限制。归属校验先于读取配置和连接主库。

可选测试/适配注入关键字参数（生产环境无需传参）：
- `allowed_roots`: 受控站点根目录列表（实机默认 `("/www/wwwroot", "/www/server/go_project", "/www/dk_project")` 及面板 `sites_path`）。
- `backup_roots`: 宝塔备份归档根目录列表（默认 `("/www/backup",)`）。
- `vhost_dir`: 宝塔 Nginx vhost 配置目录（默认 `"/www/server/panel/vhost/nginx"`）。
- `panel_module` / `mysql_connect` / `probe_runtime` / `machine_id`: 供离线模拟器与单元测试注入只读桩对象。

### 2.2 返回结构定义

顶层返回 `dict`：

```python
{
    "instances": list[dict],  # 已确认归属的本机 AnqiCMS 实例列表（按 port, name, id 稳定排序）
    "evidence": list[str],    # 可读、已脱敏的实例发现、端口探测与未认领资源诊断证据
}
```

#### 实例 `instance` 字典字段

| 字段 | 类型 | 必选 | 说明 |
| --- | --- | --- | --- |
| `id` | `str` | 是 | 16 位十六进制稳定实例指纹（绑定本机 machine-id/节点种子 + 规范真实目录 + 端口） |
| `name` | `str` | 是 | 实例显示名（优先取宝塔 Go 项目名，回退为实例目录名） |
| `port` | `int` | 是 | 实例配置/监听端口（AnqiCMS 未显式配置时按上游规范默认 `8001`） |
| `running` | `bool` | 是 | 本机回环 `127.0.0.1:<port>` 与面板进程归属核验确认的运行态 |
| `sites` | `list[dict]` | 是 | 当前实例下按 `websites.id` 升序排列的对账站点列表 |
| `path` | `str` | 扩展 | 规范化实例根目录路径 |
| `main_db` | `str` | 扩展 | 主库名称（不含账号密码） |
| `panel_site_id` | `int \| None` | 扩展 | 宝塔 `sites` 表中的 Go 项目 ID（手工未登记实例为 `None`） |
| `db_status` | `str` | 扩展 | 主库连接状态：`ok` / `bad` / `unknown` |
| `startup_phase` | `str \| None` | 扩展 | 本机禁重定向探测 `GET /__startup` 返回的启动阶段（如 `ready` / `running` / `failed`） |

#### 站点 `site` 字典字段

| 字段 | 类型 | 必选 | 说明 |
| --- | --- | --- | --- |
| `id` | `int` | 是 | 主库 `websites.id`（`1` 为默认主站） |
| `domain` | `str` | 是 | 从分站子库 `settings.system.base_url` 解析出的规范域名（子库不可读或缺失时为 `""`，严禁靠 `websites` 猜域名） |
| `db` | `str` | 是 | 站点实际 MySQL 数据库名（`id=1` 按上游规范取 `config.json` 主库名） |
| `root` | `str` | 是 | 规范化站点物理目录路径 |
| `hosts` | `list[str]` | 是 | 去重保序的站点域名集合（规范域名优先，合并子库 `front_url`/`mobile_url`/`admin_url` 及已匹配反代绑定域名） |
| `template` | `str` | 是 | 子库启用的模板包名（子库不可读时为 `""`） |
| `checks` | `list[str]` | 是 | **严格固定顺序 `[登记, 库, 反代, 目录]`**，每项取值限定为 `"ok"` / `"bad"` / `"unknown"` |
| `issues` | `list[str]` | 是 | 面向管理员的可读脱敏异常/未知/风险证据列表 |
| `protected` | `bool` | 是 | 保护锁标记：主站、含任一 `unknown` 项、父子/多语言/子目录关联、共用库/目录/反代、目录软链或外置存储时为 `True` |
| `proxy_id` | `int \| None` | 是 | 唯一匹配的宝塔原生 `proxy` 项目真实 ID；未找到、未知或命中多个反代冲突时为 `None` |
| `parent` | `int` | 是 | `websites.parent_id`（顶级独立站点为 `0`） |
| `scheme` | `str` | 扩展 | 子库 `BaseUrl` 协议（`"http"` / `"https"`，子库未知时为 `""`） |
| `proxy_host` | `str` | 扩展 | 命中的宝塔反代上游发送 `Host` 值（未命中或未知时为 `""`） |
| `backup` | `dict` | 扩展 | 宝塔定时备份只读核对结果：`{"status": "ok"\|"failed"\|"uncovered"\|"unknown", "db_status": ..., "site_status": ..., "last_time": ..., "detail": ...}` |
| `db_registered` | `str` | 扩展 | 宝塔 `databases` 面板登记状态：`ok` / `bad` / `unknown` |
| `db_user` | `str` | 扩展 | 站点生效的数据库用户名（不含密码） |
| `use_default_db_auth` | `bool` | 扩展 | 是否启用 AnqiCMS `use_default` 复用主站数据库凭据 |
| `shared_db_user` | `bool` | 扩展 | 数据库账号是否被同实例多站共用（清源阶段严禁连带删账号的直接依据） |
| `shared_db` / `shared_root` | `bool` | 扩展 | 是否与其他分站或跨实例共用同一数据库 / 同一物理目录 |
| `external_storage` | `bool` | 扩展 | 子库 `settings.storage` 是否启用非 `local` 外置对象存储 |
| `non_empty_data` | `bool` | 扩展 | `data/` 除本地常规 `statistic/` 目录外是否还有内容 |
| `unexpected_dirs` | `list[str]` | 扩展 | 非常规目录，含 `data/backup`。本地非链接、非挂载的 `.well-known/` 及 `proxy_cache_dir/` 按常规目录处理 |
| `extra_files` | `bool` | 扩展 | 非白名单根文件或硬链接，限制迁移，不单独判为运行故障 |
| `excluded_entries` | `list[str]` | 扩展 | 顶层扫描发现的迁移应排除项（`cache/`、`logs/`、`.user.ini`、`*.log`、`*.sql*`、压缩包） |
| `custom_proxy_rules` | `bool` | 扩展 | 反代是否包含自定义重写或多 `location` 复杂 Nginx 规则 |
| `protect_reasons` / `cleanup_guards` | `list[str]` | 扩展 | 触发 `protected` 的脱敏原因清单与清源前置保护提示 |

---

## 3. 四端对账与「未知绝不猜为缺失」判定矩阵

0.2.0 将运行检查与迁移限制独立投影。空替换项 `{"sub_filter_str":[]}` 不构成自定义规则。透传 `$http_host` 或 `$host` 时，尚无独立正文特征和静态摘要的站点显示未知。当前实机发现不会从响应本身推算证据，也不接受浏览器提供的指纹。

| 维度 (`checks` 下标) | `ok` 条件 | `bad`（确证异常/缺失）条件 | `unknown`（核对失败/未知，强制 `protected=True`）条件 |
| --- | --- | --- | --- |
| **0 · 登记** (`websites`) | `status=1`，连接 JSON 与路径有效，库与目录排他，`parent_id` 合法 | `status!=1`；连接 JSON 损坏或库名为空；非本机数据库地址；多站共用同一业务库或目录；`parent_id` 悬空或循环 | 主库自身连接认证失败或超时（此时实例 `db_status="unknown"`，整实例禁判孤儿） |
| **1 · 库**（子库 + 面板 `databases`） | 子库可连接、`settings.system.base_url` 合法，且已在宝塔 `databases` 表登记 | MySQL `1049`（确证库不存在）；MySQL `1146`（缺 `settings` 表）；`system` 记录缺失/损坏或分站 `base_url` 无效；面板 `databases` 表可读但未登记该库；多站共用库 | MySQL `1044/1045/1142`（账号无权限/认证失败）；连接或查询超时（`2002/2003/2006/2013/TimeoutError`）；缺少 `pymysql`；宝塔 `databases` 表不可读或锁死 |
| **2 · 反代**（宝塔原生 `proxy` + Nginx 配置） | 唯一命中启用的宝塔 `proxy` 项目，覆盖全部 CMS 绑定域名，上游指向 `127.0.0.1:<实例端口>`，发送规范 Host 或有独立证据验证全部透传入口，且与生效 Nginx 配置一致 | 面板表可读且子库域名已知，但无匹配反代、命中多个反代冲突、反代已停用、域名被非反代站点占用、上游端口不符、固定 Host 不符、入口内容与可信证据不符或 Nginx `.conf` 漂移/缺失 | 透传 Host 缺少独立特征，子库未知或无有效域名，宝塔登记或 Nginx 配置无法读取 |
| **3 · 目录**（物理目录） | 受控根目录下的真实单层目录，无符号链接，存在 `template/<启用模板>` 与 `public/` | `FileNotFoundError`（确证目录或必需 `template/`、`public/`、`template/<包名>` 不存在）；路径含符号链接/越界/非单层目录；与主站或其他分站共用目录 | 目录、`template/` 或 `data/` 触发 `PermissionError` 或底层 I/O 异常 |

> **防误删铁律**：当实例内存在任一分站 `checks[1] == "unknown"`（或主库不可读）时，指向当前实例端口但暂未被认领的宝塔 `proxy` 项目会在 `evidence` 中显式标记为「因存在未完成核对的子库，严禁判定为孤儿反代」。

---

## 4. 契约核对状态与授权实机待测清单

### 4.1 当前核对与验证状态表

| 能力项 | 核对依据 | 当前状态 |
| --- | --- | --- |
| `Website` 表结构、`id=1` 复用 `config.json` 主库及 `BaseUrl` 标记 `gorm:"-"` | AnqiCMS v3.8.6 `model/website.go`、`provider/website.go`、`controller/manageController/website.go` | **源码已核对 / 模拟测试通过** |
| 子库 `settings`（`system` / `storage` / `multi_lang`）与 `use_default` 账号复用 | AnqiCMS v3.8.6 `config/mysql.go`、`config/setting.go`、`provider/setting.go` | **源码已核对 / 模拟测试通过** |
| 启动闸门 `GET /__startup` 就绪态探测与本机禁跟随 `301/302` | AnqiCMS v3.8.6 `bootstrap.go`、`provider/startup.go` + 本机 HTTP 回环实测 | **源码已核对 / 模拟测试通过** |
| 宝塔 `public.M` 只读查询、`error:` 字符串返回容错与旧版列回退 | `BT-Panel-Plugin-Doc.pdf` + 宝塔 API 文档 + 离线桩测试 | **源码已核对 / 模拟测试通过** |
| 备份四态分类（`ok / failed / uncovered / unknown`）、共享依赖与脱敏扫描 | 10 组离线单元测试矩阵（`tests/test_live.py`） | **模拟测试通过** |
| 真实宝塔 Linux 面板（外部 API 关闭）插件进程内 `public.M` 与文件权限实测 | 需已授权隔离测试服务器（当前无授权实机，严禁试写或冒充实机验证） | **未验证（待实机解锁）** |

### 4.2 授权隔离测试机待测项（Live Verification Checklist）

在获得授权的宝塔 Linux 隔离测试环境后，上线写操作前须逐项执行以下**纯只读**实机核验并记录面板与 CMS 具体版本号：

1. **宝塔 `sites` 表 Go 项目与原生 `proxy` 字段实测**：
   - 在外部面板 API 关闭状态下，于插件上下文调用 `live.discover()`，核实当前宝塔版本（8.x / 9.x / 11.x）中 `public.M('sites')` 的 `project_type` 实际存储值（`'Go'` / `'go'`、`'proxy'` / `'Proxy'`）及 `project_config` JSON 内部键名（`proxys` / `proxy_list` / `proxy_pass` / `proxy_host` / `todomain`）。
2. **Nginx 生效配置文件路径与指令核验**：
   - 核实该面板版本为原生 `proxy` 项目生成的 Nginx 配置文件位于 `/www/server/panel/vhost/nginx/proxy_<name>.conf`、`dir_proxy_<name>.conf` 还是 `<name>.conf` + `proxy/<name>/*.conf`，确认 `proxy_set_header Host` 的实际落盘格式与 `live.py` 解析结果完全一致。
3. **面板运行用户权限与 `public.process_exists` 行为核验**：
   - 验证插件运行态对 `/www/wwwroot/<实例>/config.json`、各分站目录及 `/www/backup/database/*` 的只读 `lstat`/`scandir` 权限，以及 `public.process_exists(name, exe=...)` 在多 Go 实例并存时的精确匹配表现。
4. **宝塔 `backup` 表真实记录对账**：
   - 对照已跑过一次成功定时备份、一次失败备份与未配置备份的测试库，核实 `public.M('backup')` 中 `type`（`0` 站点 / `1` 数据库）、`pid` 关联关系、`size` 与 `filename` 路径与 `site["backup"]["status"]` 四态输出完全吻合。
5. **目标 AnqiCMS 实际版本兼容性复核**：
   - 若实机运行的 AnqiCMS 早于 v3.8.6（例如未提供 `/__startup` 端点或历史升级库 `websites` 行字段存在旧格式），确认 `running` 回环探测与子库 `settings` 解析无假阴性或假阳性。
