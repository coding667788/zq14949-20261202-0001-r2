# -*- coding: utf-8 -*-
"""
主用例：5 凭据、24 事件（事件上限 24，恰好打满）。

凭据清单：
  CR-01  reliable        可靠计数设备：严格前进、克隆隔离、重读确认、合法重置、禁止降级
  CR-02  reliable        可靠计数设备：两条有效断言接收反序，按可信挑战号重建
  CR-03  never_count     永不计数设备：只接受零，出现正值即矛盾隔离
  CR-04  reliable        可靠计数设备：无可信顺序的配对断言无法区分先后 -> 冻结；另有未前进隔离
  CR-05  backup_optional 备份型非强制计数：批准跨设备转换换桶、桶内下降仅复核、未批准迁移拒入

底层签名验证由 sig_ok 以真值给出。
"""
from engine import DeviceClass, Event, ResetTicket

CREDENTIALS = {
    "CR-01": DeviceClass.RELIABLE,
    "CR-02": DeviceClass.RELIABLE,
    "CR-03": DeviceClass.NEVER_COUNT,
    "CR-04": DeviceClass.RELIABLE,
    "CR-05": DeviceClass.BACKUP_OPTIONAL,
}

EVENTS: list[Event] = [
    # ---------------- CR-01（7 事件）：可靠、克隆、重读、重置、禁止降级 ----------------
    Event(1, "acct-A", "CR-01", "assertion", counter=100,
          challenge_id="ch-0101", challenge_seq=1, sig_ok=True,
          note="首次登记观察，正值"),
    Event(2, "acct-A", "CR-01", "assertion", counter=135,
          challenge_id="ch-0102", challenge_seq=2, sig_ok=True,
          note="正常严格前进"),
    Event(3, "acct-A", "CR-01", "assertion", counter=135,
          challenge_id="ch-0102", challenge_seq=2, sig_ok=True,
          note="同一挑战重读：只能确认原裁决"),
    Event(4, "acct-A", "CR-01", "assertion", counter=90,
          challenge_id="ch-0103", challenge_seq=3, sig_ok=True,
          note="计数倒退：克隆疑点，隔离且状态不变"),
    Event(5, "acct-A", "CR-01", "assertion", counter=160,
          challenge_id="ch-0104", challenge_seq=4, sig_ok=True,
          note="隔离后新断言仍可被评估，合法前进"),
    Event(6, "acct-A", "CR-01", "reset",
          ticket=ResetTicket("T-01", "CR-01", 1, "CR-01-R1",
                             approved=True, kind="reset"),
          note="精确绑定的重置票：旧凭据/代次1/新登记"),
    Event(7, "acct-A", "CR-01-R1", "policy",
          requested_class=DeviceClass.NEVER_COUNT,
          note="重置后新代次仍继承克隆疑点，禁止反向降成 never_count 掩盖冲突"),

    # ---------------- CR-02（2 事件）：反序接收，可信挑战号重建 ----------------
    # 接收顺序：先收到挑战号 2（计数 230），后收到挑战号 1（计数 205）
    Event(8, "acct-B", "CR-02", "assertion", counter=230,
          challenge_id="ch-0202", challenge_seq=2, sig_ok=True,
          pair_group="CR-02-G1", note="后发生的断言先到达服务端"),
    Event(9, "acct-B", "CR-02", "assertion", counter=205,
          challenge_id="ch-0201", challenge_seq=1, sig_ok=True,
          pair_group="CR-02-G1", note="先发生的断言后到达；基线由注册时预置为 180"),

    # ---------------- CR-03（3 事件）：永不计数 ----------------
    Event(10, "acct-C", "CR-03", "assertion", counter=0,
          challenge_id="ch-0301", challenge_seq=1, sig_ok=True,
          note="合法零"),
    Event(11, "acct-C", "CR-03", "assertion", counter=7,
          challenge_id="ch-0302", challenge_seq=2, sig_ok=True,
          note="永不计数设备出现正值：矛盾隔离"),
    Event(12, "acct-C", "CR-03", "assertion", counter=0,
          challenge_id="ch-0303", challenge_seq=3, sig_ok=True,
          note="后续合法零仍可评估，但冲突标记保留"),

    # ---------------- CR-04（4 事件）：冻结待复核 + 未前进隔离 ----------------
    Event(13, "acct-D", "CR-04", "assertion", counter=50,
          challenge_id="ch-0401", challenge_seq=1, sig_ok=True,
          note="首次观察"),
    Event(14, "acct-D", "CR-04", "assertion", counter=55,
          challenge_id="ch-0402", challenge_seq=None, sig_ok=True,
          note="无绑定挑战号的可信顺序：单条暂挂"),
    Event(15, "acct-D", "CR-04", "assertion", counter=60,
          challenge_id="ch-0403", challenge_seq=None, sig_ok=True,
          note="配对仍无可信顺序：无法区分先后，冻结待复核"),
    Event(16, "acct-D", "CR-04", "assertion", counter=50,
          challenge_id="ch-0404", challenge_seq=2, sig_ok=True,
          note="带可信序号但计数未前进：克隆疑点隔离，状态不变"),

    # ---------------- CR-05（8 事件）：备份型、换桶、桶内下降、拒迁移 ----------------
    Event(17, "acct-E", "CR-05", "assertion", counter=0,
          challenge_id="ch-0501", challenge_seq=1, sig_ok=True,
          note="备份设备允许零起步"),
    Event(18, "acct-E", "CR-05", "assertion", counter=12,
          challenge_id="ch-0502", challenge_seq=2, sig_ok=True,
          note="桶内前进"),
    Event(19, "acct-E", "CR-05", "reset",
          ticket=ResetTicket("T-05", "CR-05", 1, "CR-05-M1",
                             approved=True, kind="migration"),
          note="批准的跨设备转换：换观察桶，旧桶归档"),
    Event(20, "acct-E", "CR-05-M1", "assertion", counter=0,
          challenge_id="ch-0503", challenge_seq=1, sig_ok=True,
          note="新桶零起步，不与旧桶比较"),
    Event(21, "acct-E", "CR-05-M1", "assertion", counter=30,
          challenge_id="ch-0504", challenge_seq=2, sig_ok=True,
          note="新桶内前进"),
    Event(22, "acct-E", "CR-05-M1", "assertion", counter=25,
          challenge_id="ch-0505", challenge_seq=3, sig_ok=True,
          note="桶内下降：仅标记复核，不做克隆隔离"),
    Event(23, "acct-E", "CR-05-M1", "reset",
          ticket=ResetTicket("T-05-BAD", "CR-05-M1", 1, "CR-05-GHOST",
                             approved=False, kind="migration"),
          note="未批准迁移：拒入，状态不变"),
    Event(24, "acct-E", "CR-05-M1", "assertion", counter=33,
          challenge_id="ch-0506", challenge_seq=4, sig_ok=True,
          note="拒迁移后合法前进，证明状态未被污染"),
]

# CR-02 需要预置基线（设备此前已观察到 180），以演示在基线上的反序重建
CR02_BASELINE = 180
