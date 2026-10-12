"""정답 작성 현황 — eval/candidates.csv에서 채운 정답만 한 화면으로 보여준다. CSV는 읽기만 한다.

    python scripts/show_answers.py
"""

import csv
import re
import sys

from analyze_osv import CANDIDATES_PATH


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    with open(CANDIDATES_PATH, encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    done = [(i, r) for i, r in enumerate(rows, 1) if r["my_answer_function"].strip()]
    print(f"정답 작성 {len(done)}/{len(rows)}건\n")
    for i, r in done:
        # note 맨 앞의 "유형: ..."에서 유형 이름만 꺼낸다 (괄호·줄표 뒤 설명은 뺀다)
        kind = "-"
        if r["note"].startswith("유형:"):
            kind = re.split(r"[.(—]", r["note"][len("유형:"):])[0].strip()
        print(f"{i:02d} {r['package_name']:<10} [{kind}]")
        for name in r["my_answer_function"].split(";"):
            print(f"     · {name.strip()}")
    print("\n남은 번호:", ", ".join(str(i) for i, r in enumerate(rows, 1) if not r["my_answer_function"].strip()))


if __name__ == "__main__":
    main()
