"""시연 준비용: 저장소 하나의 분석 기록과 알림 신청을 서비스 DB에서 지운다.

리허설로 분석을 돌리면 "최근 분석"이 남아, 시연 때 처음 분석하는 과정을 보여 주기 어렵다.
GitHub 저장소는 건드리지 않고 서비스 DB의 기록만 지운다. 로그인 정보(users)는 남긴다.

    python -m backend.reset 소유자/저장소
"""

import sys

from . import db


def reset(repo):
    db.init()
    with db.conn() as c:
        a = c.execute("DELETE FROM analyses WHERE repo = ?", (repo,)).rowcount
        s = c.execute("DELETE FROM subscriptions WHERE repo = ?", (repo,)).rowcount
    return a, s


if __name__ == "__main__":
    if len(sys.argv) != 2 or "/" not in sys.argv[1]:
        sys.exit("사용법: python -m backend.reset 소유자/저장소")
    a, s = reset(sys.argv[1])
    print(f"{sys.argv[1]}: 분석 기록 {a}건, 알림 신청 {s}건 삭제")
