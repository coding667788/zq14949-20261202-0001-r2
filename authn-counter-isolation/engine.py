# -*- coding: utf-8 -*-
"""
认证器签计数（signature counter）矛盾的隔离裁决引擎。

设计要点（与题目规则一一对应，编号 R1..R9）：
  R1  底层签名验证是真值输入：sig_ok=False 直接拒入，不触碰任何状态。
  R2  计数可靠设备（reliable）：计数必须为正值且严格前进；不前进或倒退都是克隆疑点，
      断言被隔离，且同条更新所覆盖的状态在处理前后保持不变（以状态哈希自证）。
  R3  声明永不计数设备（never_count）：只接受 0；出现正值即矛盾；禁止把设备类别
      反向降成 never_count 来掩盖既有冲突（仍处于克隆疑点时拒绝降级）。
  R4  同一挑战重读：只能确认原裁决，绝不产生第二次状态推进。
  R5  两个有效断言接收反序：若可信 challenge 序号（绑定挑战号的可信顺序）足以重建
      实际递增，则按挑战顺序重建并提交；无法区分先后则冻结待复核，不提交任何更新。
  R6  非强制计数的备份型设备（backup_optional）：经批准的跨设备转换时换“观察桶”，
      桶间不做连续比较；桶内下降只标记复核，不做克隆隔离。
  R7  重置票精确绑定（旧凭据、旧代次、新登记）：三者任一不匹配即拒票；
      批准后开启新代次与新桶，旧代状态原样归档，仍可用于历史复查。
  R8  隔离/冻结/拒入均不改变被裁决凭据的计数状态（哈希不变即“同条更新保持不变”）。
  R9  每个裁决附带最小矛盾证据（只保留证明矛盾所需的最少字段）。

本模块仅使用 Python 标准库。
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any


class DeviceClass(str, Enum):
    RELIABLE = "reliable"            # 计数可靠：正值严格前进
    NEVER_COUNT = "never_count"      # 永不计数：只接受 0
    BACKUP_OPTIONAL = "backup_optional"  # 备份型，非强制计数，按观察桶评估


class VerdictCode(str, Enum):
    OK_FIRST = "OK_FIRST"                       # 首次登记观察，正常
    OK_ADVANCE = "OK_ADVANCE"                   # 正常严格推进
    OK_REREAD = "OK_REREAD"                     # 同挑战重读，仅确认原裁决
    OK_REORDERED = "OK_REORDERED"               # 反序接收但按可信挑战顺序重建
    OK_ZERO = "OK_ZERO"                         # never_count 的合法零
    OK_OPTIONAL = "OK_OPTIONAL"                 # 备份设备桶内观察（零/前进均合法）
    OK_RESET = "OK_RESET"                       # 重置票批准，新代次
    OK_MIGRATION = "OK_MIGRATION"               # 批准的跨设备转换，换观察桶
    OK_CLASS_CHANGE = "OK_CLASS_CHANGE"         # 无开放冲突时的设备类别变更
    REJECT_BAD_SIGNATURE = "REJECT_BAD_SIGNATURE"
    REJECT_MALFORMED_TICKET = "REJECT_MALFORMED_TICKET"
    REJECT_UNAUTHORIZED_MIGRATION = "REJECT_UNAUTHORIZED_MIGRATION"
    REJECT_FORBIDDEN_DOWNGRADE = "REJECT_FORBIDDEN_DOWNGRADE"
    REJECT_STALE_GENERATION = "REJECT_STALE_GENERATION"
    QUARANTINE_CLONE_REVERSED = "QUARANTINE_CLONE_REVERSED"   # 计数倒退（克隆疑点）
    QUARANTINE_CLONE_NON_ADVANCE = "QUARANTINE_CLONE_NON_ADVANCE"  # 正值但未前进
    QUARANTINE_NEVER_COUNT_POSITIVE = "QUARANTINE_NEVER_COUNT_POSITIVE"
    FROZEN_REVIEW = "FROZEN_REVIEW"             # 顺序不可区分，冻结待复核
    PENDING_UNBOUND = "PENDING_UNBOUND"         # 单条无序号断言，等待可配对的顺序证据
    OPTIONAL_DECREASE_REVIEW = "OPTIONAL_DECREASE_REVIEW"  # 备份桶内下降，仅复核


# 裁决大类，决定是否允许状态落盘
QUARANTINE_CODES = {
    VerdictCode.QUARANTINE_CLONE_REVERSED,
    VerdictCode.QUARANTINE_CLONE_NON_ADVANCE,
    VerdictCode.QUARANTINE_NEVER_COUNT_POSITIVE,
}
FROZEN_CODES = {VerdictCode.FROZEN_REVIEW, VerdictCode.PENDING_UNBOUND}
REJECT_CODES = {
    VerdictCode.REJECT_BAD_SIGNATURE,
    VerdictCode.REJECT_MALFORMED_TICKET,
    VerdictCode.REJECT_UNAUTHORIZED_MIGRATION,
    VerdictCode.REJECT_FORBIDDEN_DOWNGRADE,
    VerdictCode.REJECT_STALE_GENERATION,
}


@dataclass(frozen=True)
class ResetTicket:
    """重置/跨设备转换票：精确绑定旧凭据、旧代次、新登记。"""
    ticket_id: str
    old_credential_id: str
    old_generation: int
    new_registration_id: str
    approved: bool
    kind: str = "reset"          # "reset" 或 "migration"


@dataclass(frozen=True)
class Event:
    """统一事件流：断言 / 重置票 / 设备类别变更策略。"""
    seq: int                                   # 服务端接收序号（全局）
    account_id: str
    credential_id: str
    kind: str                                  # assertion | reset | policy
    counter: int | None = None                 # 断言的签计数
    challenge_id: str | None = None
    challenge_seq: int | None = None           # 绑定挑战号的可信顺序（None=不可信/缺失）
    sig_ok: bool | None = None                 # 底层签名验证真值
    ticket: ResetTicket | None = None
    requested_class: DeviceClass | None = None  # policy 事件请求变更到的类别
    pair_group: str | None = None   # 反序接收配对标识：同组两条断言走 R5 重建
    note: str = ""


@dataclass
class BucketState:
    """备份型设备的观察桶。"""
    bucket_id: str
    last_counter: int | None = None

    def hash_part(self) -> dict:
        return {"bucket_id": self.bucket_id, "last_counter": self.last_counter}


@dataclass
class GenState:
    """单个凭据代次的计数状态。只有本结构进入状态哈希。"""
    credential_id: str
    generation: int
    device_class: DeviceClass
    bucket_id: str
    last_counter: int | None = None
    archived_buckets: list[dict] = field(default_factory=list)
    parent_generation: int | None = None
    parent_ticket: str | None = None

    def canonical(self) -> str:
        payload = {
            "credential_id": self.credential_id,
            "generation": self.generation,
            "device_class": self.device_class.value,
            "bucket_id": self.bucket_id,
            "last_counter": self.last_counter,
            "archived_buckets": self.archived_buckets,
            "parent_generation": self.parent_generation,
            "parent_ticket": self.parent_ticket,
        }
        return json.dumps(payload, sort_keys=True, ensure_ascii=False)

    def state_hash(self) -> str:
        return "sha256:" + hashlib.sha256(self.canonical().encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class Evidence:
    """最小矛盾证据：只保留证明该裁决所必需的字段。"""
    rule: str
    fields: dict[str, Any]

    def to_dict(self) -> dict:
        return {"rule": self.rule, "fields": self.fields}


@dataclass
class Verdict:
    event_seq: int
    credential_id: str
    code: VerdictCode
    reason: str
    before_hash: str
    after_hash: str
    state_mutated: bool
    evidence: Evidence
    actual_advance: dict[str, Any] | None = None  # 实际推进的计数（重建后顺序）

    def to_dict(self) -> dict:
        return {
            "event_seq": self.event_seq,
            "credential_id": self.credential_id,
            "code": self.code.value,
            "reason": self.reason,
            "before_hash": self.before_hash,
            "after_hash": self.after_hash,
            "state_mutated": self.state_mutated,
            "evidence": self.evidence.to_dict(),
            "actual_advance": self.actual_advance,
        }


@dataclass
class _Pending:
    """无可信顺序、暂挂待配对的可靠设备断言。"""
    event: Event
    before_hash: str


@dataclass
class _QuarantineEntry:
    event_seq: int
    credential_id: str
    code: VerdictCode
    evidence: dict


class Adjudicator:
    def __init__(self, name: str = "case"):
        self.name = name
        # 活跃代次状态（哈希覆盖的对象）
        self.states: dict[str, GenState] = {}
        # 代次归档：credential_id -> [GenState 快照]，供历史复查
        self.archive: dict[str, list[GenState]] = {}
        # 审计性数据（不进入状态哈希）
        self.challenge_ledger: dict[tuple[str, str], VerdictCode] = {}
        self.clone_flags: dict[str, bool] = {}
        self.pending: dict[str, _Pending] = {}
        self.quarantine: list[_QuarantineEntry] = []
        self.verdicts: list[Verdict] = []
        # 代次/登记号账
        self.gen_counter: dict[str, int] = {}
        self.registration_index: dict[str, str] = {}  # new_registration_id -> credential_id

    # ------------------------------------------------------------------ 注册
    def register(self, credential_id: str, device_class: DeviceClass,
                 generation: int = 1, bucket_id: str | None = None,
                 parent_generation: int | None = None,
                 parent_ticket: str | None = None,
                 initial_counter: int | None = None) -> GenState:
        st = GenState(
            credential_id=credential_id,
            generation=generation,
            device_class=device_class,
            bucket_id=bucket_id or f"{credential_id}-g{generation}-b0",
            parent_generation=parent_generation,
            parent_ticket=parent_ticket,
            last_counter=initial_counter,
        )
        self.states[credential_id] = st
        self.gen_counter[credential_id] = generation
        return st

    # ------------------------------------------------------------------ 主入口
    def process(self, ev: Event) -> Verdict:
        if ev.kind == "assertion":
            v = self._process_assertion(ev)
        elif ev.kind == "reset":
            v = self._process_reset(ev)
        elif ev.kind == "policy":
            v = self._process_policy(ev)
        else:
            raise ValueError(f"未知事件类型: {ev.kind}")
        self.verdicts.append(v)
        return v

    # ---------------------------------------------------------- R1 签名真值
    def _process_assertion(self, ev: Event) -> Verdict:
        st = self.states.get(ev.credential_id)
        before = st.state_hash() if st else "sha256:none"
        if not ev.sig_ok:
            return self._reject(
                ev, before, VerdictCode.REJECT_BAD_SIGNATURE,
                "底层签名验证失败（真值输入），断言拒入，不触碰任何状态。",
                Evidence("R1", {"event_seq": ev.seq, "sig_ok": False}),
            )
        if st is None:
            return self._reject(
                ev, before, VerdictCode.REJECT_STALE_GENERATION,
                "凭据不存在或其代次已归档，断言属于陈旧代次，拒入。",
                Evidence("R7", {"event_seq": ev.seq, "active_credential": False}),
            )

        # R4 同一挑战重读：只确认原裁决
        key = (ev.credential_id, ev.challenge_id)
        if ev.challenge_id is not None and key in self.challenge_ledger:
            original = self.challenge_ledger[key]
            after = st.state_hash()
            return Verdict(
                ev.seq, ev.credential_id, VerdictCode.OK_REREAD,
                f"同一挑战 {ev.challenge_id} 的重读，仅确认原裁决 {original.value}，不产生第二次推进。",
                before, after, state_mutated=False,
                evidence=Evidence("R4", {
                    "challenge_id": ev.challenge_id,
                    "original_verdict": original.value,
                    "counter": ev.counter,
                }),
            )

        if st.device_class == DeviceClass.NEVER_COUNT:
            return self._never_count(ev, st, before)
        if st.device_class == DeviceClass.BACKUP_OPTIONAL:
            return self._backup_optional(ev, st, before)
        return self._reliable(ev, st, before)

    # ---------------------------------------------------------- R3 never_count
    def _never_count(self, ev: Event, st: GenState, before: str) -> Verdict:
        if ev.counter != 0:
            ev_obj = Evidence("R3", {
                "observed_counter": ev.counter,
                "required": 0,
                "device_class": st.device_class.value,
            })
            self.clone_flags[ev.credential_id] = True
            self.challenge_ledger[(ev.credential_id, ev.challenge_id)] = \
                VerdictCode.QUARANTINE_NEVER_COUNT_POSITIVE
            self.quarantine.append(_QuarantineEntry(
                ev.seq, ev.credential_id,
                VerdictCode.QUARANTINE_NEVER_COUNT_POSITIVE, ev_obj.fields))
            return Verdict(
                ev.seq, ev.credential_id,
                VerdictCode.QUARANTINE_NEVER_COUNT_POSITIVE,
                "永不计数设备出现正值，矛盾；断言隔离，状态不变。",
                before, st.state_hash(), state_mutated=False, evidence=ev_obj)
        # 合法零
        self.challenge_ledger[(ev.credential_id, ev.challenge_id)] = VerdictCode.OK_ZERO
        return Verdict(
            ev.seq, ev.credential_id, VerdictCode.OK_ZERO,
            "永不计数设备的合法零观察，无推进。",
            before, st.state_hash(), state_mutated=False,
            evidence=Evidence("R3", {"observed_counter": 0}))

    # ---------------------------------------------------------- R6 backup
    def _backup_optional(self, ev: Event, st: GenState, before: str) -> Verdict:
        bucket = self._bucket_of(st)
        if bucket.last_counter is None:
            bucket.last_counter = ev.counter
            self.challenge_ledger[(ev.credential_id, ev.challenge_id)] = VerdictCode.OK_OPTIONAL
            return Verdict(
                ev.seq, ev.credential_id, VerdictCode.OK_OPTIONAL,
                f"观察桶 {bucket.bucket_id} 首次观察，计数 {ev.counter}，非强制计数设备接受。",
                before, st.state_hash(), state_mutated=True,
                evidence=Evidence("R6", {"bucket_id": bucket.bucket_id,
                                         "counter": ev.counter}),
                actual_advance={"bucket_id": bucket.bucket_id,
                                "from": None, "to": ev.counter})
        if ev.counter >= bucket.last_counter:
            old = bucket.last_counter
            bucket.last_counter = ev.counter
            self.challenge_ledger[(ev.credential_id, ev.challenge_id)] = VerdictCode.OK_OPTIONAL
            return Verdict(
                ev.seq, ev.credential_id, VerdictCode.OK_OPTIONAL,
                f"桶 {bucket.bucket_id} 内观察 {old} -> {ev.counter}，备份设备接受（零保持亦合法）。",
                before, st.state_hash(), state_mutated=(old != ev.counter),
                evidence=Evidence("R6", {"bucket_id": bucket.bucket_id,
                                         "from": old, "to": ev.counter}),
                actual_advance={"bucket_id": bucket.bucket_id,
                                "from": old, "to": ev.counter})
        # 桶内下降：只复核，不克隆隔离
        ev_obj = Evidence("R6", {
            "bucket_id": bucket.bucket_id,
            "from": bucket.last_counter, "to": ev.counter,
            "note": "非强制计数设备桶内下降仅触发复核，不做克隆隔离",
        })
        self.challenge_ledger[(ev.credential_id, ev.challenge_id)] = \
            VerdictCode.OPTIONAL_DECREASE_REVIEW
        return Verdict(
            ev.seq, ev.credential_id, VerdictCode.OPTIONAL_DECREASE_REVIEW,
            f"桶 {bucket.bucket_id} 内计数下降 {bucket.last_counter} -> {ev.counter}，标记复核，状态不变。",
            before, st.state_hash(), state_mutated=False, evidence=ev_obj)

    def _bucket_of(self, st: GenState) -> BucketState:
        # 观察桶以 st.bucket_id 标识；其内容直接落在 GenState.last_counter，
        # 归档桶存于 archived_buckets。这里用轻量适配对象保持读写一致。
        return _BucketAdapter(st)

    # ---------------------------------------------------------- R2/R5 reliable
    def _reliable(self, ev: Event, st: GenState, before: str) -> Verdict:
        # 首次观察
        if st.last_counter is None:
            if ev.counter <= 0:
                ev_obj = Evidence("R2", {"observed_counter": ev.counter,
                                         "required": "positive"})
                self.clone_flags[ev.credential_id] = True
                self.challenge_ledger[(ev.credential_id, ev.challenge_id)] = \
                    VerdictCode.QUARANTINE_CLONE_NON_ADVANCE
                self.quarantine.append(_QuarantineEntry(
                    ev.seq, ev.credential_id,
                    VerdictCode.QUARANTINE_CLONE_NON_ADVANCE, ev_obj.fields))
                return Verdict(
                    ev.seq, ev.credential_id,
                    VerdictCode.QUARANTINE_CLONE_NON_ADVANCE,
                    "可靠设备首次观察必须为正值，非正值即隔离，状态不变。",
                    before, st.state_hash(), False, ev_obj)
            st.last_counter = ev.counter
            self.challenge_ledger[(ev.credential_id, ev.challenge_id)] = VerdictCode.OK_FIRST
            return Verdict(
                ev.seq, ev.credential_id, VerdictCode.OK_FIRST,
                f"首次登记观察，计数 {ev.counter}。",
                before, st.state_hash(), True,
                Evidence("R2", {"from": None, "to": ev.counter}),
                actual_advance={"from": None, "to": ev.counter})

        # 已有基线后的断言
        if ev.challenge_seq is not None:
            return self._reliable_with_seq(ev, st, before)
        # 无可信顺序：进入暂挂/冻结逻辑（R5 无法区分则冻结）
        return self._reliable_unbound(ev, st, before)

    def _reliable_with_seq(self, ev: Event, st: GenState, before: str) -> Verdict:
        baseline = st.last_counter
        if ev.counter > baseline:
            st.last_counter = ev.counter
            self.challenge_ledger[(ev.credential_id, ev.challenge_id)] = VerdictCode.OK_ADVANCE
            return Verdict(
                ev.seq, ev.credential_id, VerdictCode.OK_ADVANCE,
                f"可靠设备严格前进 {baseline} -> {ev.counter}。",
                before, st.state_hash(), True,
                Evidence("R2", {"from": baseline, "to": ev.counter}),
                actual_advance={"from": baseline, "to": ev.counter})
        code = (VerdictCode.QUARANTINE_CLONE_REVERSED if ev.counter < baseline
                else VerdictCode.QUARANTINE_CLONE_NON_ADVANCE)
        ev_obj = Evidence("R2", {"baseline": baseline,
                                 "observed_counter": ev.counter,
                                 "trusted_challenge_seq": ev.challenge_seq})
        self.clone_flags[ev.credential_id] = True
        self.challenge_ledger[(ev.credential_id, ev.challenge_id)] = code
        self.quarantine.append(_QuarantineEntry(
            ev.seq, ev.credential_id, code, ev_obj.fields))
        return Verdict(
            ev.seq, ev.credential_id, code,
            ("计数倒退，克隆疑点" if ev.counter < baseline
             else "计数未严格前进，克隆疑点") + "；断言隔离，状态不变。",
            before, st.state_hash(), False, ev_obj)

    def _reliable_unbound(self, ev: Event, st: GenState, before: str) -> Verdict:
        pending = self.pending.get(ev.credential_id)
        if pending is None:
            # 单条无序号断言：暂挂，等待可配对的顺序证据，不提交
            self.pending[ev.credential_id] = _Pending(ev, before)
            return Verdict(
                ev.seq, ev.credential_id, VerdictCode.PENDING_UNBOUND,
                "断言缺少绑定挑战号的可信顺序，暂挂待配对，未提交任何计数更新。",
                before, before, False,
                Evidence("R5", {"event_seq": ev.seq, "counter": ev.counter,
                                "trusted_challenge_seq": None}))
        # 配对出现：两条都无可信挑战顺序 => 实际先后无法区分 => 冻结
        prior = pending.event
        del self.pending[ev.credential_id]
        ev_obj = Evidence("R5", {
            "pair_event_seqs": [prior.seq, ev.seq],
            "counters": [prior.counter, ev.counter],
            "baseline": st.last_counter,
            "reason": "两条断言均无绑定挑战号的可信顺序，无法区分实际先后",
        })
        self.challenge_ledger[(ev.credential_id, prior.challenge_id)] = VerdictCode.FROZEN_REVIEW
        self.challenge_ledger[(ev.credential_id, ev.challenge_id)] = VerdictCode.FROZEN_REVIEW
        return Verdict(
            ev.seq, ev.credential_id, VerdictCode.FROZEN_REVIEW,
            f"事件 {prior.seq} 与 {ev.seq} 的实际顺序不可区分，冻结待复核；两条断言均不提交。",
            before, st.state_hash(), False, ev_obj)

    # ------------------------------------------------- R5 反序重建（外部配对）
    def resolve_reorder(self, credential_id: str, first: Event, second: Event,
                        received_order: list[int]) -> list[Verdict]:
        """对两条接收反序、但带可信 challenge_seq 的断言做重建裁决。

        要求两条断言签名均有效；按 challenge_seq 升序得到实际顺序，
        再在当前基线上验证严格递增；全部满足才一次性提交。
        """
        st = self.states[credential_id]
        before = st.state_hash()
        ordered = sorted([first, second], key=lambda e: e.challenge_seq)
        baseline = st.last_counter
        chain = [baseline] + [e.counter for e in ordered]
        strictly_increasing = all(chain[i] < chain[i + 1] for i in range(len(chain) - 1))
        seqs_ok = (first.challenge_seq is not None and second.challenge_seq is not None
                   and first.challenge_seq != second.challenge_seq)
        sigs_ok = bool(first.sig_ok and second.sig_ok)

        if not (sigs_ok and seqs_ok and strictly_increasing):
            ev_obj = Evidence("R5", {
                "received_order": received_order,
                "trusted_challenge_seqs": [first.challenge_seq, second.challenge_seq],
                "counters_by_reception": [first.counter, second.counter],
                "counters_by_challenge": [e.counter for e in ordered],
                "baseline": baseline,
                "strictly_increasing": strictly_increasing,
            })
            verdicts = []
            for e in (first, second):
                self.challenge_ledger[(credential_id, e.challenge_id)] = VerdictCode.FROZEN_REVIEW
                verdicts.append(Verdict(
                    e.seq, credential_id, VerdictCode.FROZEN_REVIEW,
                    "反序断言无法重建为严格递增（或缺可信序号/签名），冻结待复核，不提交。",
                    before, st.state_hash(), False,
                    Evidence("R5", dict(ev_obj.fields, event_seq=e.seq))))
            self.verdicts.extend(verdicts)
            return verdicts

        # 重建成功：按挑战顺序提交，last_counter 取重建链尾值
        advances = []
        prev = baseline
        for e in ordered:
            advances.append({"event_seq": e.seq, "challenge_seq": e.challenge_seq,
                             "from": prev, "to": e.counter})
            prev = e.counter
        # 中间哈希：应用第一条重建断言后的状态快照
        intermediate = GenState(**asdict(st))
        intermediate.last_counter = ordered[0].counter
        mid_hash = intermediate.state_hash()
        st.last_counter = ordered[-1].counter
        final_hash = st.state_hash()
        for e in ordered:
            self.challenge_ledger[(credential_id, e.challenge_id)] = VerdictCode.OK_REORDERED
        chain_desc = [
            {"event_seq": e.seq, "challenge_seq": e.challenge_seq, "counter": e.counter}
            for e in ordered]
        step_hashes = [before, mid_hash, final_hash]
        verdicts = []
        for idx, e in enumerate(ordered):
            verdicts.append(Verdict(
                e.seq, credential_id, VerdictCode.OK_REORDERED,
                f"接收反序 {received_order}，按可信挑战号重建为 {[x.seq for x in ordered]}；"
                f"本断言位于重建链第 {idx + 1} 位，实际递增 {advances[idx]['from']} -> "
                f"{advances[idx]['to']}。",
                step_hashes[idx], step_hashes[idx + 1], True,
                Evidence("R5", {
                    "received_order": received_order,
                    "rebuilt_order_by_challenge": chain_desc,
                    "baseline": baseline,
                    "position_in_rebuilt_chain": idx + 1,
                }),
                actual_advance=advances[idx]))
        self.verdicts.extend(verdicts)
        return verdicts

    # ---------------------------------------------------------- R7 重置/迁移
    def _process_reset(self, ev: Event) -> Verdict:
        t = ev.ticket
        st = self.states.get(ev.credential_id)
        before = st.state_hash() if st else "sha256:none"
        problems = self._ticket_problems(ev, t, st)
        if problems or not t.approved:
            ev_obj = Evidence("R7", {
                "ticket_id": t.ticket_id if t else None,
                "binding_required": ["old_credential_id", "old_generation",
                                     "new_registration_id"],
                "problems": problems or ["ticket_not_approved"],
            })
            code = (VerdictCode.REJECT_UNAUTHORIZED_MIGRATION
                    if t and t.kind == "migration"
                    else VerdictCode.REJECT_MALFORMED_TICKET)
            return self._reject(ev, before, code,
                                "重置票绑定不精确或未经批准，拒票，所有状态保持不变。",
                                ev_obj)

        old_gen = st.generation
        old_snapshot = GenState(**asdict(st))
        self.archive.setdefault(ev.credential_id, []).append(old_snapshot)
        new_reg = t.new_registration_id
        new_gen = old_gen + 1
        new_bucket = (f"{ev.credential_id}-g{new_gen}-mig-{t.ticket_id}"
                      if t.kind == "migration"
                      else f"{ev.credential_id}-g{new_gen}-b0")
        new_state = GenState(
            credential_id=new_reg,
            generation=new_gen,
            device_class=st.device_class,
            bucket_id=new_bucket,
            parent_generation=old_gen,
            parent_ticket=t.ticket_id,
        )
        # 旧凭据代次退场，新登记入场；旧代在 archive 中保留
        del self.states[ev.credential_id]
        self.states[new_reg] = new_state
        self.gen_counter[new_reg] = new_gen
        self.registration_index[new_reg] = ev.credential_id
        # 克隆疑点沿代次继承：重置不能洗白旧冲突，R3 的防掩盖检查在新代次仍有效
        if self.clone_flags.get(ev.credential_id, False):
            self.clone_flags[new_reg] = True
        code = (VerdictCode.OK_MIGRATION if t.kind == "migration"
                else VerdictCode.OK_RESET)
        ev_obj = Evidence("R7", {
            "ticket_id": t.ticket_id,
            "old_credential_id": t.old_credential_id,
            "old_generation": t.old_generation,
            "new_registration_id": t.new_registration_id,
            "archived_generation": old_gen,
            "new_bucket": new_bucket,
        })
        return Verdict(
            ev.seq, ev.credential_id, code,
            ("跨设备转换批准，换观察桶 " if t.kind == "migration"
             else "重置票批准，开启新代次 ") + new_bucket +
            "；旧代计数原样归档，仍可历史复查。",
            before, new_state.state_hash(), True, ev_obj)

    def _ticket_problems(self, ev: Event, t: ResetTicket | None,
                         st: GenState | None) -> list[str]:
        if t is None:
            return ["missing_ticket"]
        problems = []
        if st is None:
            problems.append("unknown_old_credential")
            return problems
        if t.old_credential_id != ev.credential_id:
            problems.append("old_credential_mismatch")
        if t.old_generation != st.generation:
            problems.append("old_generation_mismatch")
        if not t.new_registration_id:
            problems.append("missing_new_registration")
        elif t.new_registration_id in self.states:
            problems.append("new_registration_already_active")
        return problems

    # ---------------------------------------------------------- R3 禁止降级
    def _process_policy(self, ev: Event) -> Verdict:
        st = self.states.get(ev.credential_id)
        before = st.state_hash() if st else "sha256:none"
        if st is None:
            return self._reject(ev, before, VerdictCode.REJECT_STALE_GENERATION,
                                "凭据无活跃代次，策略变更拒入。",
                                Evidence("R3", {"event_seq": ev.seq}))
        if ev.requested_class == DeviceClass.NEVER_COUNT and \
                st.device_class != DeviceClass.NEVER_COUNT and \
                self.clone_flags.get(ev.credential_id, False):
            ev_obj = Evidence("R3", {
                "current_class": st.device_class.value,
                "requested_class": ev.requested_class.value,
                "open_clone_flag": True,
            })
            return self._reject(
                ev, before, VerdictCode.REJECT_FORBIDDEN_DOWNGRADE,
                "设备仍处克隆疑点，禁止反向降为永不计数以掩盖冲突，状态不变。",
                ev_obj)
        # 其他类别变更在本模型中不属于防掩盖范围，原样接受但不计入矛盾
        old = st.device_class
        st.device_class = ev.requested_class
        return Verdict(
            ev.seq, ev.credential_id, VerdictCode.OK_CLASS_CHANGE,
            f"设备类别由 {old.value} 变更为 {ev.requested_class.value}（无开放冲突）。",
            before, st.state_hash(), True,
            Evidence("R3", {"from": old.value, "to": ev.requested_class.value}))

    # ---------------------------------------------------------- 公共工具
    def _reject(self, ev: Event, before: str, code: VerdictCode,
                reason: str, evidence: Evidence) -> Verdict:
        st = self.states.get(ev.credential_id)
        after = st.state_hash() if st else before
        return Verdict(ev.seq, ev.credential_id, code, reason,
                       before, after, False, evidence)

    # ---------------------------------------------------------- 复查视图
    def historical_review(self, credential_id: str) -> list[dict]:
        """返回某凭据全部代次的归档计数，供历史复查（R7）。"""
        out = []
        for snap in self.archive.get(credential_id, []):
            out.append({"credential_id": snap.credential_id,
                        "generation": snap.generation,
                        "device_class": snap.device_class.value,
                        "bucket_id": snap.bucket_id,
                        "last_counter": snap.last_counter,
                        "state_hash": snap.state_hash()})
        return out

    def state_hashes(self) -> dict[str, str]:
        return {cid: st.state_hash() for cid, st in sorted(self.states.items())}


class _BucketAdapter:
    """让备份桶读写直接作用于 GenState，保证状态哈希覆盖桶内 last_counter。"""

    def __init__(self, st: GenState):
        self._st = st
        self.bucket_id = st.bucket_id

    @property
    def last_counter(self):
        return self._st.last_counter

    @last_counter.setter
    def last_counter(self, value):
        self._st.last_counter = value
