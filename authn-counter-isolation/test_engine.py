# -*- coding: utf-8 -*-
"""
规则边界单元测试（标准库 unittest）。
运行：python -I -B -m unittest -v test_engine
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from engine import (Adjudicator, DeviceClass, Event, ResetTicket, VerdictCode)


def assertion(seq, cid, counter, ch, ch_seq=None, sig_ok=True, pair=None):
    return Event(seq, "acct", cid, "assertion", counter=counter,
                 challenge_id=ch, challenge_seq=ch_seq, sig_ok=sig_ok,
                 pair_group=pair)


class RuleTests(unittest.TestCase):
    def setUp(self):
        self.adj = Adjudicator("unit")
        self.adj.register("REL", DeviceClass.RELIABLE)
        self.adj.register("NC", DeviceClass.NEVER_COUNT)
        self.adj.register("BK", DeviceClass.BACKUP_OPTIONAL)

    # R1
    def test_r1_bad_signature_touches_nothing(self):
        before = self.adj.state_hashes()
        v = self.adj.process(assertion(1, "REL", 5, "c1", 1, sig_ok=False))
        self.assertEqual(v.code, VerdictCode.REJECT_BAD_SIGNATURE)
        self.assertEqual(before, self.adj.state_hashes())
        self.assertFalse(v.state_mutated)

    # R2 严格前进、倒退隔离、等值隔离
    def test_r2_reliable_strict_advance_and_clone(self):
        self.assertEqual(self.adj.process(
            assertion(1, "REL", 10, "c1", 1)).code, VerdictCode.OK_FIRST)
        self.assertEqual(self.adj.process(
            assertion(2, "REL", 12, "c2", 2)).code, VerdictCode.OK_ADVANCE)
        v_rev = self.adj.process(assertion(3, "REL", 11, "c3", 3))
        self.assertEqual(v_rev.code, VerdictCode.QUARANTINE_CLONE_REVERSED)
        self.assertEqual(v_rev.before_hash, v_rev.after_hash)
        self.assertEqual(self.adj.states["REL"].last_counter, 12)
        v_eq = self.adj.process(assertion(4, "REL", 12, "c4", 4))
        self.assertEqual(v_eq.code, VerdictCode.QUARANTINE_CLONE_NON_ADVANCE)
        self.assertEqual(self.adj.states["REL"].last_counter, 12)

    def test_r2_first_observation_must_be_positive(self):
        v = self.adj.process(assertion(1, "REL", 0, "c0", 1))
        self.assertEqual(v.code, VerdictCode.QUARANTINE_CLONE_NON_ADVANCE)
        self.assertIsNone(self.adj.states["REL"].last_counter)

    # R3 never_count
    def test_r3_never_count_only_zero(self):
        self.assertEqual(self.adj.process(
            assertion(1, "NC", 0, "n1", 1)).code, VerdictCode.OK_ZERO)
        v = self.adj.process(assertion(2, "NC", 3, "n2", 2))
        self.assertEqual(v.code, VerdictCode.QUARANTINE_NEVER_COUNT_POSITIVE)
        self.assertEqual(v.before_hash, v.after_hash)

    # R3 禁止降级掩盖
    def test_r3_downgrade_blocked_while_clone_flag_open(self):
        self.adj.process(assertion(1, "REL", 10, "c1", 1))
        self.adj.process(assertion(2, "REL", 9, "c2", 2))  # 打上克隆标记
        v = self.adj.process(Event(3, "acct", "REL", "policy",
                                   requested_class=DeviceClass.NEVER_COUNT))
        self.assertEqual(v.code, VerdictCode.REJECT_FORBIDDEN_DOWNGRADE)
        self.assertEqual(self.adj.states["REL"].device_class,
                         DeviceClass.RELIABLE)

    # R4 重读只确认
    def test_r4_reread_confirms_without_second_advance(self):
        self.adj.process(assertion(1, "REL", 10, "same", 1))
        h = self.adj.states["REL"].state_hash()
        v = self.adj.process(assertion(2, "REL", 10, "same", 1))
        self.assertEqual(v.code, VerdictCode.OK_REREAD)
        self.assertEqual(h, self.adj.states["REL"].state_hash())

    # R5 重建成功
    def test_r5_reorder_rebuild_success(self):
        adj = self.adj
        adj.register("R2", DeviceClass.RELIABLE, initial_counter=100)
        e1 = assertion(1, "R2", 120, "ch2", 2, pair="g")
        e2 = assertion(2, "R2", 110, "ch1", 1, pair="g")
        vs = adj.resolve_reorder("R2", e1, e2, [1, 2])
        self.assertEqual([v.code for v in vs],
                         [VerdictCode.OK_REORDERED, VerdictCode.OK_REORDERED])
        self.assertEqual(adj.states["R2"].last_counter, 120)
        self.assertEqual(vs[0].actual_advance["to"], 110)  # 重建链第 1 位
        self.assertEqual(vs[1].actual_advance["to"], 120)

    # R5 重建失败 -> 冻结
    def test_r5_rebuild_failure_freezes(self):
        adj = self.adj
        adj.register("R3", DeviceClass.RELIABLE, initial_counter=100)
        # 按挑战号排序后 115 -> 110 不递增
        e1 = assertion(1, "R3", 110, "ch2", 2, pair="g")
        e2 = assertion(2, "R3", 115, "ch1", 1, pair="g")
        vs = adj.resolve_reorder("R3", e1, e2, [1, 2])
        self.assertTrue(all(v.code == VerdictCode.FROZEN_REVIEW for v in vs))
        self.assertEqual(adj.states["R3"].last_counter, 100)

    # R5 无可信顺序 -> 暂挂后冻结
    def test_r5_unbound_pair_freezes(self):
        self.adj.process(assertion(1, "REL", 10, "c1", 1))
        v1 = self.adj.process(Event(2, "acct", "REL", "assertion",
                                    counter=11, challenge_id="c2",
                                    challenge_seq=None, sig_ok=True))
        self.assertEqual(v1.code, VerdictCode.PENDING_UNBOUND)
        v2 = self.adj.process(Event(3, "acct", "REL", "assertion",
                                    counter=12, challenge_id="c3",
                                    challenge_seq=None, sig_ok=True))
        self.assertEqual(v2.code, VerdictCode.FROZEN_REVIEW)
        self.assertEqual(self.adj.states["REL"].last_counter, 10)

    # R6 备份桶
    def test_r6_backup_bucket_semantics(self):
        self.assertEqual(self.adj.process(
            assertion(1, "BK", 0, "b1", 1)).code, VerdictCode.OK_OPTIONAL)
        self.assertEqual(self.adj.process(
            assertion(2, "BK", 5, "b2", 2)).code, VerdictCode.OK_OPTIONAL)
        v = self.adj.process(assertion(3, "BK", 4, "b3", 3))
        self.assertEqual(v.code, VerdictCode.OPTIONAL_DECREASE_REVIEW)
        self.assertEqual(v.before_hash, v.after_hash)
        # 不产生克隆标记
        self.assertNotIn("BK", self.adj.clone_flags)

    # R7 重置票精确绑定
    def test_r7_ticket_binding_and_archive(self):
        adj = self.adj
        adj.process(assertion(1, "REL", 10, "c1", 1))
        good = ResetTicket("T", "REL", 1, "REL-NEW", approved=True)
        v = adj.process(Event(2, "acct", "REL", "reset", ticket=good))
        self.assertEqual(v.code, VerdictCode.OK_RESET)
        self.assertNotIn("REL", adj.states)
        self.assertIn("REL-NEW", adj.states)
        self.assertEqual(adj.historical_review("REL")[0]["last_counter"], 10)
        # 错误代次的票被拒
        bad = ResetTicket("T2", "REL-NEW", 99, "REL-X", approved=True)
        v2 = adj.process(Event(3, "acct", "REL-NEW", "reset", ticket=bad))
        self.assertEqual(v2.code, VerdictCode.REJECT_MALFORMED_TICKET)
        self.assertIn("REL-NEW", adj.states)

    # R7 未批准迁移拒入且状态不变
    def test_r7_unapproved_migration_rejected(self):
        before = self.adj.state_hashes()
        t = ResetTicket("TX", "BK", 1, "BK-G", approved=False, kind="migration")
        v = self.adj.process(Event(1, "acct", "BK", "reset", ticket=t))
        self.assertEqual(v.code, VerdictCode.REJECT_UNAUTHORIZED_MIGRATION)
        self.assertEqual(before, self.adj.state_hashes())

    # R8 隔离条目不进状态，仅进审计台账
    def test_r8_quarantine_ledger_append_only(self):
        self.adj.process(assertion(1, "REL", 10, "c1", 1))
        self.adj.process(assertion(2, "REL", 8, "c2", 2))
        self.assertEqual(len(self.adj.quarantine), 1)
        self.assertEqual(self.adj.quarantine[0].code,
                         VerdictCode.QUARANTINE_CLONE_REVERSED)
        self.assertEqual(self.adj.states["REL"].last_counter, 10)


if __name__ == "__main__":
    unittest.main(verbosity=2)
