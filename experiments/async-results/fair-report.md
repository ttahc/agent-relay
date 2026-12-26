# 公平对照实验：Git 自动验收与异步评优 v0.2

## 目的与约束

在 Qoder 的三方式对比基础上，去除两项混杂因素：人为指定的逐项人工判定点、一次结算与滚动晋升规则不同。两边均使用同一冻结合成库存合同、同一预置成果原字节和同一固定 `arena.grade()`；不运行模型、不使用网络、不读取真实生产数据。

- Git 对照采用本机临时裸仓库，冻结合同与验收器摘要，每个候选 commit **直接以同一冻结 base 为父**，保存候选原字节和提交清单。遍历候选 refs 获得固定 commit 快照，按 commit 读取并验收；候选 ID 创建和已接受 ref 晋升使用 `git update-ref <ref> <new> <expected-old>`。未授权写实际仓库。
- Relay 采用现有 `arena.py` CLI，每次创建新的临时 SQLite 研究账本。由共同实验驱动器按相同顺序提交、评估和选择。
- 同分规则：首次选取按照成本、产物 SHA256、候选 ID 排序；已有合格基线时，同分保留原成果。两边使用相同政策。增加一个原字节不同但语义和成本相同的对照。
- 本实验的“结算”由实验驱动器控制提交/评估时机，**不等于 Relay 已实现生产轮次关闭协议**。

## 实际结果

Python 3.12.16，Git 2.56.1（Linux）。`fair-results.json` 保存本次真实运行逐候选验收、回执、选择与负对照。两边在三组回放中完整匹配。

| 场景 | Git 晋升次数 | Relay 晋升次数 | 最终合成成本 | 结果 |
| --- | ---: | ---: | ---: | --- |
| 固定快照后一次选择 | 1 | 1 | 14 | 同分按摘要排序、重复选择不变 |
| 滚动接受、晚到更优、同分晚到 | 3 | 3 | 14 | 保留既有同分成果 |
| 局部挑战、越界、旧父版本、范围纠正 | 3 | 3 | 14 | 越界拒绝，旧基线拒绝，新范围合格 |

一次结算和滚动结算最终成本相同，但能选择不同原字节的等分结果；这属于共同政策，而不是产品优势。两边同时验证了幂等提交、同 ID 改内容拒绝和错误合同版本拒绝。Git 的旧预期 ref CAS 被实际拒绝；Relay 的旧版本挑战与重复选择通过现有规则保持当前结果。两者存储机制不同，不把 Relay 的重选描述为提供了外部 CAS API。

本次实际 Git 子进程 119/134/151 次（一次/滚动/局部），Relay CLI 20/20/16 次。这是参考脚本的内部调用粒度，不是人需要操作的次数。耗时也包含不同程序的启动成本，不能作为性能基准。没有真实模型生成、真人操作时长或额度计量；合成评分不是钱或 token。Git 的验收结果在本次受信进程内保存，候选与接受 ref 持久保留；没有实现多用户安全、跨机器事务、崩溃恢复或完整持续审计。Relay 此时也只是本地受信操作者的研究原型。两边使用相同评估器，不构成独立算法正确性证明。

## 可复现

从本分支进入本目录（Python 3.12+/Git 2.56.1 实测）：

```sh
python -B fair_compare.py
python -B -m unittest -v test_arena test_compare test_fair_compare
```

本机完整回归 **32/32**：历史18 + Qoder8 + 新增6；日志见 `fair-tests.txt`。没有修改生产接口、数据库、资源治理、CI 或主分支。本次没有独立 GitHub CI 运行新测试。

## 生产复用边界：以 main 59712e0 的源码为准

- [任务封存与验收代码](https://github.com/ttahc/agent-relay/blob/59712e058a681a5994d29f1b2c1e11c2a97fc163/pool/task_plans.py#L355-L415)：deliver 要求当前领取处于 draft/running，绑定 claim、revision、scope、inputs、manifest SHA；review 检查当前待验修订、清单摘要、授权及实际产物引用。可复用包装与验收证据，**但现有 review 是当前单次领取的接受/返修，不是跨候选排名或轮次关闭**。不将一个候选的独立 PASS 当作父任务已选优。独立受信评分器与父级选择决定需要进一步设计，不能让提交者自报分数。
- [客户端手册](https://github.com/ttahc/agent-relay/blob/59712e058a681a5994d29f1b2c1e11c2a97fc163/docs/AI客户端操作.md#L142-L149) 已有 deliver-files、服务端封存与指纹，传输有 8 MiB 上限及目录/文件名限制；[验收读取](https://github.com/ttahc/agent-relay/blob/59712e058a681a5994d29f1b2c1e11c2a97fc163/docs/AI客户端操作.md#L228-L238) 已有 claim/revision/manifest 关联的返修证据，不自动领取或启动。真实停止和提交分开确认。
- [artifact OpenAPI](https://github.com/ttahc/agent-relay/blob/59712e058a681a5994d29f1b2c1e11c2a97fc163/pool/openapi.py) 与 [实际客户端校验例程](https://github.com/ttahc/agent-relay/blob/59712e058a681a5994d29f1b2c1e11c2a97fc163/ops/verify-peer.py) 已有授权取件与读回 SHA 验证。源码存在不代表当前部署已实测。下一阶段仅复用现有能力，先测试离线接手是否比 Git bundle/ZIP+清单减少用户投入；不为已打平的比拼能力新建生产服务。

**决策建议：** 纯评优目前与强 Git 基线打平，不以该能力本身证明 Agent Relay 独立存在价值。对 Git 项目优先保留、复用 Git；下一阶段验证跨平台、离线交付可恢复性、非 Git 成果及现有交付/验收约束。只有实际有增量收益才继续生产集成。
