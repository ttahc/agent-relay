# Agent Relay · 异步成果评优原型 v0.1

本独立研究目录落实 [Agent Relay](../../README.md) 的候选新方向：执行者可以在不同时刻独立提交文件，统一验证并选择；其他执行者可挑战已接受成果的特定范围，而不破坏已通过部分。**本实验不修改主服务、主账本、现有资源互斥规则或客户端协议。** 用户无需启动模型或提供真实工程资料。

## 运行

需要 Python 3.13（仅标准库，使用本机 SQLite）。在仓库根目录：

```sh
cd experiments/async-results
python -B demo.py
python -B -m unittest -v test_arena
```

demo 在独立临时目录中初始化单任务研究账本，使用多个独立 CLI 进程按非同步顺序提交预制合成结果，随后评估、选取、挑战和再次选取。测试启动独立真实 CLI 进程并验证返回值和持久化回执；其中有同 ID 两个并发提交的测试。无需联网、模型调用或生产服务。首次运行：Debian 云端 Python 3.13.5，18/18 通过，[完整输出](test-results.txt)，[实际 demo 结果](demo-results.json)。独立 [GitHub Actions 公共 Linux runner #1](https://github.com/ttahc/agent-relay/actions/runs/51752239075) 也实际通过 18/18，demo 选取一致；日志中测试耗时 3.859 秒。CI 仅在研究分支相关路径变更触发、只读权限、5 分钟上限。

## 最小契约与流程

- **contract.json**：固定任务协议、任务 ID、需求、库存和单位成本。初始化时核验并冻结规范化 JSON 摘要。
- **fixtures/**：实际输入到评估器的候选成果数据，而不是代理自填分数。提交保存原文件字节与摘要，提交成功只表示收到，不代表合格。候选可任意顺序、不同时间独立提交；不需要彼此知情或实时通信。
- **arena.py**：init / submit / evaluate / select / status / audit。一个研究 DB 对应单个冻结契约；不覆盖已存在的 DB；普通状态视图不包含 actor label，审计保留标签。标签是操作者记录，不是认证。
- evaluate 以受信任固定库存评估器检查每一项需求、库存范围和字段合法性，然后计算固定约定的成本。任何不合格结果不会因便宜而被选取。选取前重新计算 PASS 与评分并检查产物版本及摘要，不以自报分数为依据。
- select 只选当前合格、仍适用的已评估候选；相同成本保留当前已选成果。提交 ID 幂等，改变同 ID 数据会被拒绝。选择保留历史事件；旧挑战不会越过后继基线重新夺取结果。
- 局部挑战必须声明当前已接受的父候选及一个 item 范围，提交完整的新产物，并保证范围外数据不变、全部硬门通过、成本严格降低。不能将独立成功无条件拼接；新成果仍全量核验。

## 实验的实际结果

固定 5 个 bolt、4 个 washer 的合成需求。成本只是由固定合同计算的**虚构单位**，不是金额、实际模型消耗或工程采购成本。

| 候选 | 评估结果 | 选取 |
| --- | --- | --- |
| A | 合格，37 单位 | 初始接受 |
| B | washer 数量不足 | 拒绝 |
| C | bolt 更便宜但 washer 回归 | 拒绝 |
| scope_violation | 整体需求合格、成本更低，但超出 bolt 局部挑战授权范围 | 拒绝 |
| old | 有效的 washer 局部挑战（基于 A） | 新基线接受后不再有选择资格 |
| challenge | 保留已通过的 washer 部分，只改善 bolt，合格，22 单位 | 选为新成果 |

首次选择 A；后续严格同契约、同验收改进的 challenge 被选取，合成成本从 37 降至 22，而不牺牲数量要求。旧候选、选择和验收事件保留，不覆盖原始成果。具体事件和摘要见 demo-results.json。

## 手动操作示例

```sh
python arena.py --db trial.db init contract.json
# 使用初始化 JSON 回执中的 contract_sha；以下 SHA 是占位符，必须换成实际值
python arena.py --db trial.db submit attempt1 --actor worker-A --artifact fixtures/01-baseline.json --contract-sha <contract_sha>
python arena.py --db trial.db evaluate attempt1
python arena.py --db trial.db select
python arena.py --db trial.db status
python arena.py --db trial.db audit
```

再次执行 demo.py 会创建新的临时账本，避免已有状态污染试验；不会修改用户的实际项目。

## 实现边界和下一阶段

这是一个**独立、可运行、需受信本机操作者的实验模块**，不是新的生产 HTTP/MCP 服务，也没有修改原 Relay 的 pool/、vendor/ledger/ 或生产数据格式。使用 SQLite 是隔离原型的本机事务存储，不是迁移现有账本的决定。本机 DB 由操作者控制；没有实现多用户认证、访问控制、远程安全部署或抗数据库管理员篡改。SHA-256 可核对已保存内容是否匹配，但不能替代可信来源或防御可同时重写数据及摘要的恶意 DB 管理员。候选是 JSON 数据，不执行外部候选代码。环境/物理资源安全、独立评估执行隔离以及邮件式事项仍依赖后续明确的生产集成设计和原 Relay 安全规则。

下一步应以同一任务比较普通手工交付、完整独立比拼和适量局部挑战，实测用户操作、AI 成本/额度、验收质量和返工，然后决定是否将该模块接入现有 Relay。当前仅说明策略与接口可运行；未实际启动 Codex、Qoder 或其他模型，也不宣称降低实际模型成本或证明生产规模的效果。

## 三方式脚本对比

[对比报告](comparison-report.md) 与 [实际结果](comparison-results.json) 使用同一 `contract.json`、同一组六个 fixture 和同一 `arena.grade()` 验收器，对比普通 Git + 脚本化人工验收、完整独立比拼和局部挑战；[compare.py](compare.py) 可复现，[test_compare.py](test_compare.py) 校验行为。它只测量脚本化流程的步骤、人工判定点、拒绝/返工、最终质量与本机墙钟耗时；成果仍是预置 fixture，审核者是脚本替身，合同成本是虚构单位，**不包含真实模型额度/成本或真实人工耗时**，也不宣称模型成本节省。

```sh
cd experiments/async-results
python -B compare.py > comparison-results.json
python -B -m unittest -v test_arena test_compare
```

参考：[Agentless](https://github.com/OpenAutoCoder/Agentless)、[SWE-bench](https://github.com/SWE-bench/SWE-bench/blob/main/docs/guides/evaluation.md)、[OpenEvolve](https://github.com/algorithmicsuperintelligence/openevolve)、[Qwen Code Agent Arena](https://github.com/QwenLM/qwen-code/blob/main/docs/users/features/arena.md)、[Handover](https://github.com/abhid1234/handover)。独立评优、修复、可移植交接都有相邻成果，本实验不宣称首创。

### 公平自动化对照（v0.2）

[公平对照报告](fair-report.md) 与 [实测结果](fair-results.json) 把 Git 自动选取和 Relay 放在同一冻结合同、产物、评分及晋升规则下：一次结算、滚动接受、局部挑战均达到相同结果，并复现同分及旧版本保护。不能由此宣称 Relay 有额度或时间收益。运行 `python -B fair_compare.py`，回归 `python -B -m unittest -v test_arena test_compare test_fair_compare`；本机 32/32。

## 当前研究职责边界（v0.3，2026-12-26）

**Relay 不是评分器或裁判。** 以上 v0.1/v0.2 历史评优实验仅用于研究，不能作为生产功能设计。当前候选接口为 [外部评价证据与授权决定的交换原型](exchange-report.md)（`exchange.py`），只绑定任务、交付字节、外部报告和明确授权的决定，不设置评分、排名或自动选择。两名内部独立子智能体核验与外部决定回放见 `demo_exchange.py` / `exchange-demo-results.json`，新增 12 项回归通过。未接入生产或认证，真实多平台协作未验证。

## v0.4 离线成果接续 / Cold handoff

[冷交付报告](handoff-report.md)：普通 Git bundle/ZIP 与 Relay 原字节取回使用字节完全一致的包；两次 11/11，区分产物、源版本、外部证据、历史截点及可接续性。仅研究分支，不作为业务评优、实时状态或生产执行授权。
