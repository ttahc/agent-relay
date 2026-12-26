# 多次接续及最小返修目标投影（2026-12-26）

## 结论

在上轮修正取件权限的独立研究提交 `048d515a8e90e515eb23eea357b8834d6437b0c3` 上，从 GitHub 完整固定检出、重新构建并确认包摘要与上一轮一致，执行真实 ext4、安全语义 5 的生产 Service 与真实角色认证。A→B→C 多次接续、同范围/同任务/真实显式交接文件读权正常：首次 17 项实际对照均通过。C 即使已领取同项目另一任务，也不可读未领取 T1 的 A/B 成果；实际领取 T1 后，可读该任务两次独立显式交接的封存文件；已交接结束的 B 立即失去派生 A 读权而保有正常自身成果，原 A 不得读后任 B，取消 T1 则 C 两件派生访问均为404，另一任务仍活动。

**另有确切 API 缺口**：既有 Web task detail 的 participant 可见真实未解决必做返修项，B 一条、C 两条；已验证交接 JSON notes 只是通用位置说明、没有人为重复外部返修原因，真实 CLI `show` 所调用的 `/v1/tasks/<id>` 对应 task_view 不投影 items，C 的结构化返修目标为 0，而 Web detail 有 2，历史评审记录仍不可读（0）。这会迫使 AI 执行端依赖人工重复录入，无法从软件接口完整恢复明确接续目标。

该轮只新增最小只读 `handoff_remaining`：复用已授权 `handoff_deliveries` 中精确绑定的 manifest 与同任务当前 scope。仅投影仍归同任务、未解决、必做、来自该交接修订的外部退回且与具体失败/未运行判据关联的 action item。输出字段限定 item_id / criterion / description / kind / status / required / source_claim_id / source_revision / manifest_sha256；不继承历史评审身份、原始评价意见、证据、整份记录、实时决定或写权。已有 CLI show 无需改变，实际读取新字段。并未新建评分器、评价决定或打包方式。

## 实测

| 控制 | 结果 |
|---|---|
| A→B→C 明确交接同 scope 原字节 | C 读取 A、B 自己显式交接的2件输出；精确绑定两条独立 handoff 文件 |
| 同项目另一任务持有者 / 同项目未领取 | 404，T1 不派生目标 |
| B 结束且交接给 C 后 | 不可读 A，不返回派生目标；B 自身正常授权成果可读 |
| B 初次接续、C 二次接续 | API actionable items 与 Web 原已授权交集分别1条/2条；原 review rows 0 |
| 真实 round-client show | 正常调用生产命令处理器，通过 Service read 适配返回2条明确目标 |
| 角色撤权及明确恢复 | 实际撤去 executor 权限即不派生；恢复后 same current handoff 的目标恢复 |
| T1 cancel | 当前活动领取的派生访问和目标立即消失；另一任务 T2 活动不受影响 |
| 实际任务 scope 变更 | 原 scope 对应文件404且返修目标不再派生 |
| 实际授权外部验收解决返修项 | 继任仍持有活动领取、仍可读取明确历史交接文件；已解决项消失，不是通过撤走访问掩盖 |
| 单独在真实 ledger snapshot 的独立副本上改变 nonrequired/resolved/other_holder/wrong_manifest/wrong_revision/old_scope/wrong_check | 各返回空投影；最后核验真实账本未变化。这7项为纯读取投影负对照，不是生产写入或数据篡改攻防测试 |
| 原有历史评审记录 | 仍不向继任者开放，没有自动评分、接受或实时状态推断 |

最终 39/39 专项断言（其中9项为基于真实快照的纯投影对照，30项真实本地账本/认证/客户端适配控制），既有9组178/178；实际 ext4 初始化资格33/33及安全语义5迁移通过。查看 [首次实测](chain-baseline.log)、[最终实测](chain-final.log)、[回归](chain-regression.log)。

## 限制与复现

沿用前一轮 [实际服务报告](service-integration-report.md) 的边界：环境此前证实 AF_UNIX 创建 EPERM，本轮不重复、不绕过。实测生产 `Service.submit/read`、真实凭据认证、真实 ext4 序号账本、客户端 show 的正常处理逻辑（直接 Service adapter），不是网络 HTTP/TLS、跨设备或正式部署验证；历史返修 action item 是外部接收者明确提供的必要任务描述，不表示外部原始评审证据的共享，且未改变任何决定。无人工或模型成本比较。

在本地 ext4（或其他由现有项目资格规则接受的环境）、Python 3.13+：

```sh
python -B build.py
python -B experiments/async-results/verify_handoff_chain.py
python -B run_checks.py --no-build --only verify_v030_review_read,verify_v030_input_packages,verify_direct_completion,verify_client_workflow,verify_r2_execution,verify_environment_domains,verify_privacy,verify_delegation_scope_regression,verify_v030_r2_client
```

可用 `TASKPOOL_VERIFY_TMP` 指向独立合格数据卷。所有数据均为合成，删除/篡改只用于临时 fixture 的独立快照副本。下一步仍需在允许 AF_UNIX 的真实隔离环境验证 HTTP，不提前合并主分支。
