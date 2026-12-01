# 认证器签计数矛盾的隔离裁决

判断无密码（WebAuthn 类）认证器的 signature counter 是否给出克隆疑点，并对矛盾断言做
**隔离裁决**：隔离/冻结/拒入均不改变被裁决凭据的计数状态，全部裁决可追溯、可复查。

## 规则映射

| 规则 | 实现位置 | 含义 |
|---|---|---|
| R1 | `Adjudicator._process_assertion` 签名闸 | 签名验证为真值输入，坏签名直接拒入，不触碰状态 |
| R2 | `_reliable` / `_reliable_with_seq` | 可靠设备正值严格前进；倒退=`QUARANTINE_CLONE_REVERSED`，等值/非正=`..._NON_ADVANCE` |
| R3 | `_never_count` / `_process_policy` | 永不计数只接受零；克隆疑点未消时禁止降级为 never_count 掩盖冲突 |
| R4 | `challenge_ledger` 重读分支 | 同挑战重读仅确认原裁决，不产生第二次推进 |
| R5 | `_reliable_unbound` / `resolve_reorder` | 反序断言按可信 `challenge_seq` 重建实际递增；不可区分则 `FROZEN_REVIEW` |
| R6 | `_backup_optional` + 迁移换桶 | 备份型非强制计数按观察桶评估，桶间不连续比较；桶内下降仅 `OPTIONAL_DECREASE_REVIEW` |
| R7 | `_process_reset` / `_ticket_problems` / `historical_review` | 重置票精确绑定旧凭据+旧代次+新登记；旧代原样归档可历史复查 |
| R8 | `GenState.state_hash` 前后比对 | 每条无突变裁决自证前后哈希相同；运行器额外校验其他凭据不受影响 |
| R9 | `Evidence` | 仅保留证明该裁决所需的最少字段 |

## 文件

- `engine.py` — 裁决引擎（仅标准库）
- `case_main.py` — 主用例：5 凭据、24 事件（打满上限）
- `case_control.py` — 独立对照：2 凭据、各 6 事件，双裁决器实例逐轮交叉核对
- `run_cases.py` — 运行器，产出 `outputs/` 下 JSON 与 Markdown 报告
- `test_engine.py` — 13 个规则边界单元测试
- `outputs/report.md` — 逐断言理由、实际推进计数、最小矛盾证据、隔离不变性、历史复查

## 运行

```powershell
python -I -B run_cases.py     # 生成 outputs/
python -I -B test_engine.py   # 单元测试
```

`-I` 隔离模式下脚本目录不自动进 `sys.path`，运行器与测试已自行注入脚本目录。

## 主用例覆盖（24 事件 / 5 凭据）

| 凭据 | 类别 | 关键覆盖 |
|---|---|---|
| CR-01 | reliable | 前进、同挑战重读、倒退克隆隔离、隔离后继续评估、合法重置、重置后仍禁止降级 |
| CR-02 | reliable | 两条有效断言接收反序，按可信挑战号重建 180→205→230 |
| CR-03 | never_count | 合法零、正值矛盾隔离、冲突标记保留 |
| CR-04 | reliable | 无序号断言暂挂→配对仍不可区分→冻结；带序号但等值→未前进隔离 |
| CR-05 | backup_optional | 零起步、桶内前进、批准迁移换桶、桶内下降仅复核、未批准迁移拒入、拒入后状态未污染 |

裁决计数：隔离 3、冻结/暂挂 2、拒入/拒票 2，隔离不变性全部成立。

## 对照用例独立性

两个 `Adjudicator` 实例不共享任何容器；每轮处理一条 K-01 事件后立即核对 K-02 状态哈希，
反之亦然，共 12 项跨实例无污染检查 + 11 项隔离/拒入哈希不变检查，全部成立。
