# -*- coding: utf-8 -*-
"""
运行主用例与独立对照用例，产出：
  outputs/main_verdicts.json     主用例逐断言裁决（机器可读）
  outputs/control_verdicts.json  对照用例逐事件裁决与独立性证据
  outputs/report.md              人类可读报告：逐断言理由、实际推进计数、
                                 最小矛盾证据、隔离不变性、历史复查

运行：python -I -B run_cases.py
"""
from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from engine import (Adjudicator, DeviceClass, VerdictCode,
                    QUARANTINE_CODES, FROZEN_CODES, REJECT_CODES)
from case_main import CREDENTIALS, EVENTS, CR02_BASELINE
from case_control import CONTROL_CREDENTIALS, CONTROL_ROUNDS

OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "outputs")

CODE_CN = {
    VerdictCode.OK_FIRST: "首次观察-正常",
    VerdictCode.OK_ADVANCE: "严格前进-正常",
    VerdictCode.OK_REREAD: "重读-仅确认原裁决",
    VerdictCode.OK_REORDERED: "反序重建-正常",
    VerdictCode.OK_ZERO: "永不计数-合法零",
    VerdictCode.OK_OPTIONAL: "备份设备-桶内观察",
    VerdictCode.OK_RESET: "重置票批准",
    VerdictCode.OK_MIGRATION: "跨设备转换批准-换桶",
    VerdictCode.OK_CLASS_CHANGE: "设备类别变更",
    VerdictCode.REJECT_BAD_SIGNATURE: "坏签名拒入",
    VerdictCode.REJECT_MALFORMED_TICKET: "重置票绑定不精确-拒票",
    VerdictCode.REJECT_UNAUTHORIZED_MIGRATION: "未批准迁移-拒入",
    VerdictCode.REJECT_FORBIDDEN_DOWNGRADE: "禁止降级掩盖冲突-拒绝",
    VerdictCode.REJECT_STALE_GENERATION: "陈旧代次-拒入",
    VerdictCode.QUARANTINE_CLONE_REVERSED: "隔离：计数倒退（克隆疑点）",
    VerdictCode.QUARANTINE_CLONE_NON_ADVANCE: "隔离：计数未前进（克隆疑点）",
    VerdictCode.QUARANTINE_NEVER_COUNT_POSITIVE: "隔离：永不计数设备出现正值",
    VerdictCode.FROZEN_REVIEW: "冻结待复核",
    VerdictCode.PENDING_UNBOUND: "暂挂：缺可信顺序",
    VerdictCode.OPTIONAL_DECREASE_REVIEW: "备份桶内下降-复核",
}


def run_main() -> dict:
    adj = Adjudicator("main")
    for cid, dc in CREDENTIALS.items():
        init = CR02_BASELINE if cid == "CR-02" else None
        adj.register(cid, dc, initial_counter=init)

    pair_buffer: dict[str, list] = {}
    results = []
    invariant_checks = []

    for ev in EVENTS:
        if ev.pair_group:
            pair_buffer.setdefault(ev.pair_group, []).append(ev)
            group = pair_buffer[ev.pair_group]
            if len(group) == 2:
                verdicts = adj.resolve_reorder(
                    ev.credential_id, group[0], group[1],
                    received_order=[group[0].seq, group[1].seq])
                for v in verdicts:
                    results.append(v)
                    _record_invariant(invariant_checks, v)
            continue

        before_hashes = adj.state_hashes()
        v = adj.process(ev)
        results.append(v)
        after_hashes = adj.state_hashes()
        _record_invariant(invariant_checks, v, before_hashes, after_hashes)

    summary = {
        "event_count": len(EVENTS),
        "verdict_count": len(results),
        "credential_count": len(CREDENTIALS),
        "quarantine_count": sum(1 for v in results if v.code in QUARANTINE_CODES),
        "frozen_count": sum(1 for v in results if v.code in FROZEN_CODES),
        "reject_count": sum(1 for v in results if v.code in REJECT_CODES),
        "all_invariants_held": all(c["held"] for c in invariant_checks),
    }
    return {
        "adj": adj,
        "verdicts": [v.to_dict() for v in results],
        "summary": summary,
        "invariant_checks": invariant_checks,
        "history": {cid: adj.historical_review(cid)
                    for cid in CREDENTIALS if adj.historical_review(cid)},
        "final_states": {cid: _state_snapshot(st)
                         for cid, st in sorted(adj.states.items())},
        "quarantine_ledger": [asdict(q) for q in adj.quarantine],
    }


def _record_invariant(checks, v, before_hashes=None, after_hashes=None):
    """R8：隔离/冻结/拒入/重读类裁决，被裁决凭据状态哈希必须前后相同。"""
    no_mutate_codes = QUARANTINE_CODES | FROZEN_CODES | REJECT_CODES | {
        VerdictCode.OK_REREAD, VerdictCode.OK_ZERO,
        VerdictCode.OPTIONAL_DECREASE_REVIEW}
    if v.code not in no_mutate_codes:
        return
    held = (v.before_hash == v.after_hash) and not v.state_mutated
    if before_hashes is not None and after_hashes is not None:
        other_unchanged = all(
            before_hashes.get(k) == h for k, h in after_hashes.items()
            if k != v.credential_id)
        held = held and other_unchanged
    checks.append({
        "event_seq": v.event_seq,
        "credential_id": v.credential_id,
        "code": v.code.value,
        "held": held,
        "before_hash": v.before_hash,
        "after_hash": v.after_hash,
    })


def run_control() -> dict:
    adj1 = Adjudicator("control-K01")
    adj2 = Adjudicator("control-K02")
    adj1.register("K-01", CONTROL_CREDENTIALS["K-01"])
    adj2.register("K-02", CONTROL_CREDENTIALS["K-02"])

    rounds = []
    cross_contamination = []
    for ev1, ev2 in CONTROL_ROUNDS:
        k02_before = adj2.state_hashes()
        v1 = adj1.process(ev1)
        k02_after = adj2.state_hashes()
        cross_contamination.append({
            "round": ev1.seq,
            "check": "处理 K-01 事件期间 K-02 状态哈希不变",
            "held": k02_before == k02_after,
        })

        k01_before = adj1.state_hashes()
        v2 = adj2.process(ev2)
        k01_after = adj1.state_hashes()
        cross_contamination.append({
            "round": ev2.seq,
            "check": "处理 K-02 事件期间 K-01 状态哈希不变",
            "held": k01_before == k01_after,
        })

        rounds.append({
            "round": ev1.seq,
            "K-01": v1.to_dict(),
            "K-02": v2.to_dict(),
        })

    invariant = []
    for adj in (adj1, adj2):
        for v in adj.verdicts:
            no_mutate = QUARANTINE_CODES | FROZEN_CODES | REJECT_CODES | {
                VerdictCode.OK_REREAD, VerdictCode.OK_ZERO}
            if v.code in no_mutate:
                invariant.append({
                    "credential_id": v.credential_id,
                    "event_seq": v.event_seq,
                    "code": v.code.value,
                    "held": v.before_hash == v.after_hash and not v.state_mutated,
                })

    return {
        "rounds": rounds,
        "cross_contamination_checks": cross_contamination,
        "invariant_checks": invariant,
        "final_states": {
            "K-01": _state_snapshot(adj1.states["K-01"]),
            "K-02": _state_snapshot(adj2.states["K-02"]),
        },
        "all_independent": all(c["held"] for c in cross_contamination)
        and all(c["held"] for c in invariant),
    }


def _state_snapshot(st) -> dict:
    return {
        "credential_id": st.credential_id,
        "generation": st.generation,
        "device_class": st.device_class.value,
        "bucket_id": st.bucket_id,
        "last_counter": st.last_counter,
        "archived_buckets": st.archived_buckets,
        "state_hash": st.state_hash(),
    }


def write_markdown(main: dict, control: dict, path: str):
    lines = []
    add = lines.append
    add("# 认证器签计数矛盾隔离裁决报告\n")
    add("## 1. 规则索引\n")
    add("| 规则 | 内容 |")
    add("|---|---|")
    rules = [
        ("R1", "底层签名验证为真值；坏签名直接拒入，不触碰状态"),
        ("R2", "可靠设备计数必须正值且严格前进；倒退/不前进即克隆隔离"),
        ("R3", "永不计数设备只接受零；禁止反向降级掩盖冲突"),
        ("R4", "同一挑战重读只确认原裁决，不产生第二次推进"),
        ("R5", "反序断言按可信挑战号重建实际递增；不可区分则冻结待复核"),
        ("R6", "备份型非强制计数设备经批准转换换观察桶；桶内下降仅复核"),
        ("R7", "重置票精确绑定旧凭据/旧代次/新登记；旧代计数归档可复查"),
        ("R8", "隔离、冻结、拒入均保持被裁决凭据状态不变（哈希自证）"),
        ("R9", "每条裁决附最小矛盾证据"),
    ]
    for r, t in rules:
        add(f"| {r} | {t} |")

    s = main["summary"]
    add("\n## 2. 主用例概况（5 凭据 / 24 事件上限）\n")
    add(f"- 事件数：{s['event_count']}；产出裁决条数：{s['verdict_count']}"
        f"（反序配对按断言逐条出裁决，故裁决数可大于事件数）")
    add(f"- 隔离条数：{s['quarantine_count']}；冻结/暂挂：{s['frozen_count']}；"
        f"拒入/拒票：{s['reject_count']}")
    add(f"- 隔离不变性全部成立：**{s['all_invariants_held']}**")

    add("\n### 2.1 逐断言裁决理由\n")
    add("| 事件 | 凭据 | 裁决 | 理由 | 变更 | 前哈希 | 后哈希 |")
    add("|---:|---|---|---|---|---|---|")
    for v in main["verdicts"]:
        add("| {seq} | {cid} | {code} | {reason} | {mut} | {bh} | {ah} |".format(
            seq=v["event_seq"], cid=v["credential_id"],
            code=CODE_CN[next(k for k in VerdictCode if k.value == v["code"])],
            reason=v["reason"], mut=("是" if v["state_mutated"] else "否"),
            bh=v["before_hash"][:18], ah=v["after_hash"][:18]))

    add("\n### 2.2 实际推进的计数（仅列出发生推进/重建的裁决）\n")
    add("| 事件 | 凭据 | 推进明细 |")
    add("|---:|---|---|")
    for v in main["verdicts"]:
        if v["actual_advance"]:
            add(f"| {v['event_seq']} | {v['credential_id']} | "
                f"`{json.dumps(v['actual_advance'], ensure_ascii=False)}` |")

    add("\n### 2.3 最小矛盾证据\n")
    for v in main["verdicts"]:
        code = next(k for k in VerdictCode if k.value == v["code"])
        if code in QUARANTINE_CODES or code in FROZEN_CODES or code in REJECT_CODES \
                or code == VerdictCode.OPTIONAL_DECREASE_REVIEW:
            add(f"- **事件 {v['event_seq']} / {v['credential_id']} / "
                f"{CODE_CN[code]}** → 规则 {v['evidence']['rule']}，"
                f"最小字段：`{json.dumps(v['evidence']['fields'], ensure_ascii=False)}`")

    add("\n### 2.4 隔离不变性（R8 哈希自证）\n")
    add("| 事件 | 凭据 | 裁决 | 成立 | 前哈希 | 后哈希 |")
    add("|---:|---|---|---|---|---|")
    for c in main["invariant_checks"]:
        add(f"| {c['event_seq']} | {c['credential_id']} | {c['code']} | "
            f"{'✅' if c['held'] else '❌'} | {c['before_hash'][:18]} | {c['after_hash'][:18]} |")

    add("\n### 2.5 历史复查（R7：旧代计数归档）\n")
    for cid, snaps in main["history"].items():
        add(f"- 凭据 {cid} 的归档代次：")
        for snap in snaps:
            add(f"  - 代次 {snap['generation']}，桶 {snap['bucket_id']}，"
                f"末次计数 {snap['last_counter']}，哈希 `{snap['state_hash']}`")

    add("\n### 2.6 最终状态快照\n")
    add("| 活跃凭据 | 代次 | 类别 | 观察桶 | 末次计数 | 哈希 |")
    add("|---|---:|---|---|---:|---|")
    for cid, st in main["final_states"].items():
        add(f"| {cid} | {st['generation']} | {st['device_class']} | "
            f"{st['bucket_id']} | {st['last_counter']} | `{st['state_hash']}` |")

    add("\n## 3. 独立对照：2 凭据逐事件（双裁决器实例）\n")
    add(f"- 跨实例无污染且隔离不变性全部成立：**{control['all_independent']}**")
    add("\n### 3.1 逐轮对照\n")
    add("| 轮次 | K-01（reliable）裁决 | K-02（never_count）裁决 |")
    add("|---:|---|---|")
    for r in control["rounds"]:
        c1 = next(k for k in VerdictCode if k.value == r["K-01"]["code"])
        c2 = next(k for k in VerdictCode if k.value == r["K-02"]["code"])
        add(f"| {r['round']} | {CODE_CN[c1]}：{r['K-01']['reason']} | "
            f"{CODE_CN[c2]}：{r['K-02']['reason']} |")

    add("\n### 3.2 独立性与不变性检查\n")
    for c in control["cross_contamination_checks"]:
        add(f"- 轮次 {c['round']}：{c['check']} → {'✅' if c['held'] else '❌'}")
    for c in control["invariant_checks"]:
        add(f"- {c['credential_id']} 事件 {c['event_seq']}（{c['code']}）"
            f"状态不变 → {'✅' if c['held'] else '❌'}")

    add("\n### 3.3 对照最终状态\n")
    for cid, st in control["final_states"].items():
        add(f"- {cid}：{st['device_class']}，末次计数 {st['last_counter']}，"
            f"哈希 `{st['state_hash']}`")

    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    main_result = run_main()
    control_result = run_control()

    main_payload = {k: v for k, v in main_result.items() if k != "adj"}
    with open(os.path.join(OUT_DIR, "main_verdicts.json"), "w", encoding="utf-8") as f:
        json.dump(main_payload, f, ensure_ascii=False, indent=2)
    with open(os.path.join(OUT_DIR, "control_verdicts.json"), "w", encoding="utf-8") as f:
        json.dump(control_result, f, ensure_ascii=False, indent=2)
    write_markdown(main_result, control_result,
                   os.path.join(OUT_DIR, "report.md"))

    print("== 主用例摘要 ==")
    print(json.dumps(main_result["summary"], ensure_ascii=False, indent=2))
    print("隔离台账条目数：", len(main_result["quarantine_ledger"]))
    print("对照独立性全部成立：", control_result["all_independent"])
    print("输出目录：", OUT_DIR)


if __name__ == "__main__":
    main()
