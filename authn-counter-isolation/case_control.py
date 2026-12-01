# -*- coding: utf-8 -*-
"""
独立对照用例：2 凭据、逐事件、各 6 事件，使用两个互相隔离的裁决器实例。

  K-01  reliable     与主用例同规则：前进 -> 克隆倒退隔离 -> 同挑战重读确认原裁决
  K-02  never_count  合法零 -> 坏签名拒入（R1）-> 重读一个已确认的零挑战

独立性证明：
  1. 两个 Adjudicator 各自注册、各自维护状态，不共享任何容器；
  2. 每处理完 K-01 的一个事件，立即比对 K-02 状态哈希，必须逐拍不变；
  3. K-01 被隔离的断言前后哈希相同，证明“同条更新保持不变”。
"""
from engine import DeviceClass, Event

CONTROL_CREDENTIALS = {
    "K-01": DeviceClass.RELIABLE,
    "K-02": DeviceClass.NEVER_COUNT,
}

# 逐事件配对：同一轮各处理一条，便于逐拍交叉核对
CONTROL_ROUNDS: list[tuple[Event, Event]] = [
    (Event(1, "acct-X", "K-01", "assertion", counter=10,
           challenge_id="kc-101", challenge_seq=1, sig_ok=True,
           note="K-01 首次观察"),
     Event(1, "acct-Y", "K-02", "assertion", counter=0,
           challenge_id="kc-201", challenge_seq=1, sig_ok=True,
           note="K-02 合法零")),

    (Event(2, "acct-X", "K-01", "assertion", counter=14,
           challenge_id="kc-102", challenge_seq=2, sig_ok=True,
           note="K-01 正常前进"),
     Event(2, "acct-Y", "K-02", "assertion", counter=0,
           challenge_id="kc-202", challenge_seq=2, sig_ok=True,
           note="K-02 再次合法零")),

    (Event(3, "acct-X", "K-01", "assertion", counter=8,
           challenge_id="kc-103", challenge_seq=3, sig_ok=True,
           note="K-01 倒退：克隆隔离，状态不变"),
     Event(3, "acct-Y", "K-02", "assertion", counter=5,
           challenge_id="kc-203", challenge_seq=3, sig_ok=True,
           note="K-02 正值：永不计数矛盾隔离，状态不变")),

    (Event(4, "acct-X", "K-01", "assertion", counter=8,
           challenge_id="kc-103", challenge_seq=3, sig_ok=True,
           note="K-01 同挑战重读：只确认隔离裁决"),
     Event(4, "acct-Y", "K-02", "assertion", counter=0,
           challenge_id="kc-201", challenge_seq=1, sig_ok=True,
           note="K-02 重读已确认的零挑战：只确认 OK_ZERO")),

    (Event(5, "acct-X", "K-01", "assertion", counter=20,
           challenge_id="kc-104", challenge_seq=4, sig_ok=True,
           note="K-01 隔离后仍可评估，合法前进"),
     Event(5, "acct-Y", "K-02", "assertion", counter=0,
           challenge_id="kc-204", challenge_seq=4, sig_ok=False,
           note="K-02 坏签名：R1 真值拒入，不触碰状态")),

    (Event(6, "acct-X", "K-01", "assertion", counter=20,
           challenge_id="kc-105", challenge_seq=5, sig_ok=True,
           note="K-01 未前进（等值）：克隆疑点隔离"),
     Event(6, "acct-Y", "K-02", "assertion", counter=0,
           challenge_id="kc-205", challenge_seq=5, sig_ok=True,
           note="K-02 恢复合法零")),
]
