# 实际账本交接取回缺口及最小修复（2026-12-26）

## 结论

在生产源码固定基线 `59712e058a681a5994d29f1b2c1e11c2a97fc163` 的**真实 ext4 本地账本、真实 Service.submit/read、真实身份凭据解析**中复现：A 完成交付并由指定外部接收者退回，随后 A 实际停止并交接；退出后重开 Service，B 独立领取并取得完整交接 JSON，其中引用 A 的封存 manifest。B 却无法读取被明确交接的 manifest 和产物，均返回 Service 层 404。历史评审记录不可见，本身不是授权缺陷；只需要把明确交接的文件交给当前授权的继任者，不自动继承历史评价。

上一轮研究分支 `research/cold-handoff-v01` 的 head 为 `be126a3a5ae42bb7d499afa283bf2d68f13c8fe6`，其独立打包实验已经证明应复用 ZIP / Git bundle；这轮不重造传输、不加数据库或评分器。在其独立后继分支修复真实的工程缺口，主分支不变。

## 验证边界和运行

- Debian 13 云端工作区 ext4，系统 Python 3.13.5；实际官方初始化已通过资格 33/33，本地账本从原模式实际按 CLI 迁移至安全语义 5，没有替换存储后端、模拟账本或修改 guard。
- 默认 Python 3.12 的官方 HTTP 回归先因版本门拒绝；使用系统 Python 3.13.5 后，三项官方 HTTP 检查（verify_phase1、verify_round、verify_assistant_integration）在启动实际服务时因 [Errno 1] Operation not permitted 阻断。独立最小探针表明 TCP loopback 可绑定，而 AF_UNIX socket 构造即 EPERM。保留生命周期/控制 socket 和前置检查不变；**没有宣称 HTTP 或网络部署实测通过**。
- 使用实际 `Service.submit`（authorize 回调调用已有 token/密码认证）和 `Service.read`，保持真实只读/写入和权限链；重开 Service 访问真实持久账本。调用真实 `round-client.download_task` 的文件下载/校验/落盘逻辑，通过直接 Service 适配器读取同一权限数据，并不经过网络 HTTP 序列化、TLS 或 socket。
- 测试用全新合成账本、出厂客户端包及三名不同执行者、指定外部接收者。故意删除/改写的是本次隔离存储中的合成文件，完成负对照即恢复精确原始字节，不涉及实际工程文件、服务、模型或用户凭据。合成检查不是对业务评价的自动推断。

## 修补前后结果

| 控制 | 原基线 | 修复后 |
|---|---|---|
| 当前合法继任者取得交接 JSON | 成功，摘要一致 | 成功 |
| 继任者取回明确交接 manifest + 真实输出 | Service 404 / 404 | Service 成功，SHA-256 一致 |
| 指定接收者及原持有者取回本修订 | 成功 | 成功 |
| 同项目未参与者 | 404 | 404，包括已领取后的第三人 |
| 旧持有者写继任者的领取 | 403 | 403 |
| 原持有者自行独立验收 | 403 | 403 |
| 错 manifest 或产物摘要、缺失/损坏产物 | 拒绝 | 拒绝；恢复原字节后可取回 |
| 迟到旧修订验收 | 未测 | 409 |
| 执行权限撤回／恢复 | 未测 | 404／明确恢复后可取回 |
| 交接文件丢失或内容损坏 | 未测 | 不派生任何读取权限，恢复前保持404 |
| 项目范围变更 | 未测 | 原范围派生文件访问404 |
| 历史评审记录 | 继任者不可读 | 仍不可读，不新增权限 |
| 实际 CLI 下载恢复 | 只见交接材料 | 6 个文件成功落盘，其中原产物 SHA 一致 |

原始合成输出 `a1fea093bbaba0d23051a52a30206d33b6439469b39ae5e2d1a66f412bdb49e9`。详见 `integration-baseline.log`（修补前16项对照与关键缺口）、`integration-final.log`（最终脚本27/27）和 `integration-regression.log`。最终9组原有测试全部通过，共178项。

## 最小更改

- `pool/task_views.py`：仅向同一任务当前活动、明确拥有执行权、范围匹配、未取消的继任者投影 `handoff_deliveries`。仅前任已实际停止且结束（replace）的合法交接文件，经已记录 SHA 验证后，要求 task/claim/origin/epoch/scope 与原账本绑定；只列交接 JSON 明确引用且已封存、清单 digest 与当前范围均一致的 manifest。不可读取/异常交接文件不派生任何权限。
- `pool/reads.py`：只允许上述清单本体及其严格校验的输出，沿用原有 `checked_file` 和 `delivery_refs`，无任何通用路径权限或额外写权限。整份同修订输出仍须通过原本的 manifest 验证，没有改变交付完整性的门槛。
- `ops/round-client.py`：逐文件下载已明确授权的清单/输出，与原本冻结输入和持有者自身输出一起走现有去重、路径安全、预算与 SHA 校验。
- `docs/AI客户端操作.md`：说明新字段和边界；未增加自动接受、评分、排序、实时判断或物理资源许可逻辑。历史外部审查和决定保留原始角色权限。需要后续审查授权如何把必要的历史评价证据传交，不能将原决定自动当现时业务验收。

## 复现

在真正本地 ext4（Linux）或符合现有资格检查的环境、Python 3.13+：

```sh
python -B build.py
python -B experiments/async-results/verify_cold_service.py
python -B run_checks.py --no-build --only verify_v030_review_read,verify_v030_input_packages,verify_direct_completion,verify_client_workflow,verify_r2_execution,verify_environment_domains,verify_privacy,verify_delegation_scope_regression,verify_v030_r2_client
```

可将 `TASKPOOL_VERIFY_TMP` 指向独立合格本地数据卷。报告所列 200/404 等系 Service 成功或 ClientError status 的适配观测，缺文件/损坏的异常是未通过 HTTP 包装的生产方法实际异常；不冒称线上 HTTP 状态或 TLS 行为。下一步在允许 AF_UNIX 的真实部署环境跑 HTTP 和真实跨设备接续，不绕过安全 gate。
