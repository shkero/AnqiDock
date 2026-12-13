# AnqiDock 验收记录

## 0.3.0 本地回归

本版尚未部署到真实宝塔服务器，未修改或读取任何生产站点。以下均为本地合成环境、有状态替身与自动化检查结果。

- Windows（Python 3.14.0）运行 `python -B -W default -m unittest discover -s tests -v`：共 137 项，通过 136 项，跳过 1 项（Linux 安装脚本测试），耗时 92.874 秒。
- Ubuntu WSL2（Python 3.12.3）运行 `python3 -B -W default -m unittest discover -s tests -v`：共 137 项全部通过（0 跳过），耗时 573.443 秒，包含插件目录安装、升级、活动任务拦截与保账本卸载测试。
- 新增[单机面板适配器集成测试](../tests/test_panel_live.py) 5 项，使用有状态宝塔（`database`、`mod.project.proxy.comMod`、`public`、Go 实例管理）、MySQL 替身与回环 HTTP 替身覆盖：新增分站→空库/账号/目录/停用反代/密码封存停用登记→SQL 导入与模板核对→合并 Go 重启+Layer-1 隔离验站+开放反代+Layer-2 复验；部分创建失败+丢回执续做+外部抢占碰撞阻断；部分验站失败保护与邻站变更自动回退；缺失反代「补建反代」及失败隔离；手动录入实例持久化与 Python 3.7 AST/禁用标准库静态检查（验证无 `removeprefix` 等 3.8+/3.9+ API）。
- [独立进程恢复](../tests/restart.py)运行 `python -B -m tests.restart --mib 64` 通过（耗时 13.76 秒，`resumed_file_bytes=1048576`，`attachment_bytes=67108864`，`source_unchanged=true`）。
- [Playwright 浏览器回归](../tests/ui.cjs)运行 `python -B -m tests.browser` 全部 5 组用例通过（耗时 38 秒）。
- Windows 与 Linux 运行 `python scripts/build.py --check` 均通过且构建产物字节一致：`dist/anqidock.zip` 共 1,310,696 字节（含 41 个条目、28 个 Python 模块），SHA-256 为 `98305050660af170951477a518c9bc90fd0e4bdb5d8f47eaee051f6d3e57249f`，全部 28 个模块通过 `ast.parse(..., feature_version=(3, 7))` 解析。本版尚未直接在 Python 3.7.16 运行时或真实宝塔主机运行。

## 0.2.0 本地回归

本版没有部署，也没有读取或更改生产站点。以下均为合成数据和自动化检查。

- Python 3.12 共 132 项。Windows 通过 131 项，跳过 Linux 安装生命周期。Ubuntu WSL 通过 132 项，发现、控制器与安装等 22 项在常规临时目录运行，另 110 项使用内存临时目录。发现模块拒绝 `/dev` 下的站点路径，测试保留该限制。
- [14 站脱敏回归](../tests/test_catalog.py)得到 10 个四项通过、4 个透传 Host 未核实、0 个确证故障。两站含额外备份，仍限制迁出。此结果不代表实机复测。
- [成品站用例](../tests/test_prepared.py)覆盖部分创建重试、丢回执、空库、导入不完整、协议与路径差异、同数量邻站变更、验站失败和一次合并刷新。测试外部写入 SQLite 样本，插件不导入 SQL。
- [浏览器回归](../tests/ui.cjs)使用真实回环演练服务和模拟面板。全局外边距归零后，1220 × 800 视口弹窗中心误差小于 1 像素。800 × 540 编辑第 20 行后底部按钮仍可见。重复域名独立编辑、响应乱序、连续展开、Esc 返回、关闭重开、地址变更阻断和单批启用均已覆盖。三份样本库启用前后逐字节相同。
- [中断恢复](../tests/restart.py)用 64 MiB 随机附件触发子进程退出。默认演练重开不触发写库。仅一次性迁移样本从已持久化的 1 MiB 继续，文件摘要和源端状态一致，暂存区已释放。
- Windows 和 Linux 运行 `python scripts/build.py --check` 都通过。ZIP 共 1,206,127 字节，27 个 Python 模块通过 Python 3.7 语法解析。没有在 Python 3.7 运行本版。以下旧版迁移、写库和清源记录只说明历史测试覆盖。当前交付以[开发进度](next-steps.md)为准。

## 0.1.4 实机记录

2026-12-12，在授权的宝塔 Linux 10.0.2（Python 3.7.16）上通过 T3 浏览器覆盖安装插件，并验证单机只读发现。未核实 AnqiCMS 具体发行版本，未进行双机迁移或修改真实站点、业务数据库、反代、DNS、证书及面板安全设置。

## 单机回归

- 面板的 Go 项目记录指向约 84 MB 的可执行文件。旧测试只覆盖目录登记和不足 64 字节的模拟程序。回归用例同时覆盖文件登记、目录登记、重复记录、64 与 65 字节边界、84 MiB 稀疏文件、链接、无效类型、越界目录和错误端口。
- 0.1.2 覆盖安装后，面板已显示新版本，接口仍返回旧版目录错误。0.1.3 起以版本隔离控制器的 Python 包并区分 ZIP 修改时间与静态资源 URL。0.1.4 覆盖 0.1.3 后，无需重启面板，软件列表、初始化返回值与 JS、CSS 均显示 0.1.4。
- 自动发现、通过只读接口补录目录、补录程序文件三者均返回同一实例和相同站点 ID 集合。端口 8001，1 个主站、14 个分站，错误端口未加载实例。实测重开窗口、展开详情和重新巡检均成功。
- 14 个分站的登记、子库和目录核验通过，10 个通过反代检查，4 个因单域名反代使用 `$http_host` 被标记。所有分站均触发复杂规则和目录内容复核。界面将待复核项计入「异常」，该计数不代表网站不可用。未测试公网访问和写操作。
- Windows Python 3.14 运行 119 项测试，118 项通过，跳过 Linux 安装测试。WSL2 Python 3.7.16 运行 `test_live`、`test_plugin`、`test_probe`、`test_domains`、`test_ledger` 共 35 项，全部通过。离线浏览器回归通过。发布包按 [SHA-256 摘要](../dist/anqidock.zip.sha256) 和 `python scripts/build.py --check` 校验。

## 0.1.x 历史证据分级与能力表

「源码已核对」指已读取对应版本的实现或官方文档。「模拟测试通过」指可由本仓库测试重现。「实机验证通过」需要有授权隔离面板的版本、时间、变更前后与回读证据。「未验证」包括尚缺可用生产适配器的路径。上游链接、提交差异及文件摘要见[开发前核查记录](contracts.md)。

| 能力与版本范围 | 源码已核对 | 模拟测试通过 | 实机验证通过 | 未验证或未接入 |
| --- | --- | --- | --- | --- |
| 宝塔 Linux 面板 10.0.2 | 插件开发规范、示例、Go 项目、API 与原生反代文档 | ZIP 结构、隔离导入模块、临时面板目录内安装升级卸载、活动任务拦截 | 已登录会话下覆盖安装、打开、静态资源与只读入口 | 其他面板版本、权限角色和实机卸载 |
| 本机只读发现 | 对照 Go 项目和 CMS v3.8.6 配置结构 | 模拟 `public.M`、本机 DB-API 与非默认 Nginx 布局，实际临时目录和回环探测 | 单机 Go 项目、主站及分站列表，目录与程序路径归属一致 | 其他部署结构、备份落盘路径与实际配置对应关系 |
| AnqiCMS v3.8.6 新建与存量挂载 | 核对 8 个 Go 文件，标签与规格提交的这些文件内容相同 | 空白站无演示内容，存量站保留业务、模板、管理员哈希和配置，重映射父子 ID | 无 | 正式管理员授权、验证码、官方建站 API、真实主库事务、密钥兼容、缓存刷新、单站定时任务及写入口隔离 |
| MySQL，服务器版本未指定 | 已检查 CMS 连接配置和子库读取路径 | 用 DB-API 替身检查 InnoDB、一致性事务、DDL 漂移及结构化导出。真实 SQLite 样本库执行还原 | 无 | MySQL 账号权限、备份完整性和真实导入。导入函数固定拒绝写入，SQLite 的六表模型只用于演练 |
| 原生反代与 Go 刷新 | 已核对项目、绑定、规则、`/www/server/proxy_project/sites/<site>/<site>.json` 与 `set_site_stop` 字符串参数约束 | 本地替身覆盖创建、停用（`set_site_stop` 字符串参数）、按 ID 回读认领、Layer-1/Layer-2 验站、补建反代与失败回退 | 无（0.3.0 待实机） | 真实宝塔 10.0.2/Python 3.7.16 写接口、`nginx -t`、真实重启时间与路由就绪 |
| 插件直连与签名备选 | 核对面板路由及签名约定 | 角色分离、单次授权、撤销过期、版本限制、显式同意、密钥擦除、带 MAC 的二进制分块、真实回环 TLS | 无 | 面板动态路由与出口 IP 限制。签名分支仅在内存验证授权条件并计算模拟请求签名，没有连接真实面板 API 或实现生产签名接收端 |
| 文件迁移与清源 | 已核对业务范围及反代删除契约 | 临时文件、真实 tar、限额、摘要、进程中断、隔离快照替换、授权回执与剩余步骤恢复 | 无 | 公网链路、面板请求大小与超时、磁盘实际峰值、目标 `www:www` 属主、真实写入与残余流量采集、双端清源权限 |

面板控制器提供登录后的 `manage` 入口与 `bootstrap` 会话校验。检测到面板运行模块（`BtRuntime().available` 为真）时开启单机写模式（`writable=True`），开放 `state`、`poll`、`discover`、`plan`、`apply`、`recheck_site`、`review_activation`、`activate` 与 `export`，保持 `CROSS_HOST_LOCK` 拒绝所有跨机迁移/接收操作；缺少面板运行模块时自动退回只读预览模式（仅开放 `state`、`poll`、`discover`、`plan`、`export`）。演练服务器、测试密钥、原型图片及测试代码均不在 ZIP 中。

## 0.1.0 离线基线与复现环境

- 共 116 项 Python 自动化测试。Windows 通过 115 项，跳过 1 项 Linux 安装测试。Linux 通过 116 项。Linux 全量分组复跑时 106 项使用私有内存临时目录，10 项本机适配测试使用普通临时目录，保留对 `/dev` 路径的拒绝规则。
- Windows 11 10.0.26300，Python 3.12.14。Linux 使用 WSL2 Ubuntu-D，内核 6.6.87.2，Python 3.12.3。两端均执行实际文件和 SQLite 操作。隔离脚本测试只在 Linux 运行，安装前缀映射到新建临时目录。
- 浏览器使用 Node.js 24.22.1、Playwright 1.62.1 与 Chromium 151.0.7922.34。桌面视口 1280 × 820，窄屏 390 × 844。界面使用仓库中的真实 HTML、CSS、JS。双端操作走回环演练服务，面板入口和指定泳道分布使用接口替身。
- 构建器在 Windows 与 WSL2 上分别生成 `anqidock.zip`，大小 1,175,701 字节，SHA-256 均为 `fe081ce85d3a57046251e6a41f91c90c139c4836dbcf8be61946cf4c7b3fba0b`。归档内容依照[清单](../scripts/build.py)检查，并做 CRC 校验及解压后独立导入测试。
- Python 3.9 文法检查不等于在 Python 3.9 下执行。浏览器依赖只在仓库测试阶段使用。复现命令见[使用说明](../README.md#自动化验收)。

### 大文件与重启

[独立进程演练](../tests/restart.py)创建不可压缩随机附件。每块 262,144 字节，第 5 个分块落盘后子进程以状态码 72 强制退出。新进程读取同代次进度，验证已收到 1,048,576 字节的附件归档，随后检查完整附件摘要、源端控制数据摘要、两端暂存目录及最终阶段。

| 平台与附件 | 总耗时 | 中断进程 / 恢复进程 Python 分配峰值，字节 | 中断进程 / 恢复进程 RSS 峰值，KiB | 结果 |
| --- | --- | --- | --- | --- |
| Windows，128 MiB | 28.67 秒 | 2,779,551 / 1,168,587 | 未采集 | `PENDING_CUTOVER`，源端未变，暂存已释放 |
| Linux，32 MiB | 56.91 秒 | 2,777,724 / 945,565 | 34,112 / 28,724 | 同上 |

这是开发机上的两次独立演练，介质及样本大小不同，耗时不能用于估算生产吞吐量。Python 峰值来自 `tracemalloc`，不包括所有本机内存。进程演练默认在进程内分发认证帧。[通道测试](../tests/test_channel.py)另用本机临时 HTTPS 服务器验证证书校验、禁重定向与身份绑定。单站应用响应使用演练探针，真实 HTTP 回环、模拟 SNI 与跳转约束另见[探针测试](../tests/test_probe.py)。

## 原始需求的 18 类历史验收对应关系

场景按[需求矩阵](../anqi-bt-plugin-prompt.md)编号。各行组合检查计划与授权、实际副作用、呈现给管理员的状态和可恢复性。底层错误通过后端投影或按钮禁用断言，完整浏览器路径集中在 [ui.cjs](../tests/ui.cjs)。不把单元测试计为浏览器实测。

| 编号与场景 | 断言及恢复证据 | 测试入口 |
| --- | --- | --- |
| 1 关闭 API、多实例、权限失败 | 未知与确证缺失分离，受保护行不可选择，禁修复、禁迁出。重新巡检时按实例核对 | [live](../tests/test_live.py)、[plugin](../tests/test_plugin.py)、[ui](../tests/ui.cjs) |
| 2 根域、中文、多级后缀 | PSL 和 IDNA 推导绑定及 Host。批内或全机冲突拒绝写入，编辑后重算，重复提交不重建 | [domains](../tests/test_domains.py)、[workflow](../tests/test_workflow.py)、[ui](../tests/ui.cjs) |
| 3 仅迁 b | 预检与核准无业务副作用，源端及邻站文件比对，目标库和附件摘要一致，验收后停止，归档保留源站 | [workflow](../tests/test_workflow.py)、[acceptance](../tests/test_acceptance.py) |
| 4 反代无 ID、丢回执或冲突 | 创建前后属性差分唯一认领。同名和多重命中重试不盲建，原项目保留 | [workflow](../tests/test_workflow.py)、[acceptance](../tests/test_acceptance.py) |
| 5 503、301、默认站 200 | 校验正文和资源，跳转目标受限，失败保留迁入中并标记原因。恢复后再验，不再重启 | [probe](../tests/test_probe.py)、[workflow](../tests/test_workflow.py)、[service](../tests/test_service.py) |
| 6 关闭网页、断流、重放 | 浏览器重开查进度，强退后同代恢复。拒绝截断、伪造、重复序号、跨代和过期授权 | [transfer](../tests/test_transfer.py)、[channel](../tests/test_channel.py)、[restart](../tests/restart.py)、[ui](../tests/ui.cjs) |
| 7 通道不得自动降级 | 超时、TLS 失败、版本不符、拒绝授权均阻断，开关和白名单原样保留，直连请求无密钥字段 | [ledger](../tests/test_ledger.py)、[workflow](../tests/test_workflow.py)、[ui](../tests/ui.cjs) |
| 8 临时签名授权 | 成功、失败、撤销、取消、到期和重建进程均失效。检查可变密钥缓冲、双端文件及导出，不复用旧密钥 | [service](../tests/test_service.py)、[workflow](../tests/test_workflow.py)、[ledger](../tests/test_ledger.py) |
| 9 单、双实例密集列表 | 单实例隐藏选择器，双实例 52 个分站。行高 38 px，切回恢复勾选和滚动，异常置顶 | [ui](../tests/ui.cjs) |
| 10 跨筛选、返回与新增站 | 检查筛选外数量、全选范围、展开互斥、变化后重新确认。配对后新增站不加入原批 | [ui](../tests/ui.cjs)、[acceptance](../tests/test_acceptance.py) |
| 11 双端方向 | 未配对无对端，回读后方向相反，撤销后双方移除提示，新码需重新核准 | [service](../tests/test_service.py)、[ui](../tests/ui.cjs) |
| 12 三列、紧凑阈值与改库名 | 3、14、15、20 站和 10 / 7 / 3 分布，列独立滚动与窄屏返回。改名只影响当前批并要求重新核准 | [ui](../tests/ui.cjs)、[workflow](../tests/test_workflow.py) |
| 13 阶段与回执 | 100% 串站仍留第二列。复验过期后禁止清源，重复挑战产生不同证据，旧令牌失效 | [service](../tests/test_service.py)、[workflow](../tests/test_workflow.py) |
| 14 例外与越界 | 共享账户保留，非空 data、替换软链、越界归档与嵌套挂载均拦截。公开压缩包单列 | [workflow](../tests/test_workflow.py)、[transfer](../tests/test_transfer.py)、[plugin](../tests/test_plugin.py) |
| 15 接写之后禁止覆盖 | 双端锁、未知隔离态、真实模拟库新增内容均阻断重做。替换或落锁中断先核对再恢复 | [workflow](../tests/test_workflow.py) |
| 16 清源逐步中断 | 六个动作逐个丢失回执，再次挑战后只做剩余项。归属变化、残余写入、流量计数缺失立即停止 | [workflow](../tests/test_workflow.py) 的 `test_recover_*` 及批量用例 |
| 17 批量部分失败 | 目标按站结算，失败站继续迁入，已成功站保留验收。恢复后同实例本批仅记录一次重启 | [workflow](../tests/test_workflow.py) 的 `test_partial_results_one_shared_restart` |
| 18 审计与保密 | 注入随机密码、接收码、连接 JSON 和业务 SQL，检查错误、账本文件、前端存储和导出。记录指纹、资源 ID 及证据摘要 | [acceptance](../tests/test_acceptance.py)、[live](../tests/test_live.py)、[service](../tests/test_service.py)、[ui](../tests/ui.cjs) |

## 下一阶段实机记录要求

取得授权的两台隔离机后，每组记录面板构建号、CMS 二进制版本、Python / MySQL / Nginx 版本、双方实例指纹、时间、操作前后状态摘要与失败点。记录中排除会话、密码、令牌、原始连接 JSON 与 SQL 正文。

1. 保持全局 API 关闭，验证 ZIP 导入、升级、卸载、权限和管理会话。逐项确认本机原生数据库、账号、反代 ID、Go 刷新、备份查询的参数与失败行为。
2. 用可丢弃数据验证主库停用登记、空库等待、开发者手工导入和显式启用。比对管理员、模板、存储和业务表，确认隔离期间定时任务和外发行为。验证文件属主、权限和目录回读。
3. 在既有 HTTPS 安全入口测试直连、未授权拒绝、取消和撤销。只有有证据的版本限制才评估手工授权签名通道，保留 TLS 校验与原访问限制。
4. 核对迁出范围、串站阻断、面板重启、写入隔离、复验及保留源站。缺少版本及回读证据的项目仍列为未验证。实机版本结果与离线结果分开归档。
