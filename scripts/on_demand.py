"""DB 항목이 없는 취약점을 그때 만든다 — 사용자 검사 중 캐시 미적중(D-035의 실시간 호출).

    py scripts/on_demand.py <OSV ID> [<OSV ID> ...]   ID별로 DB 항목을 만들고 상태를 출력

- 기본은 꺼져 있다(비용 — 하루 갱신과 같은 처리). 켜려면 환경 변수 OWM_ON_DEMAND=1
- 하루 상한 OWM_ON_DEMAND_DAILY(기본 30묶음, D-035). 넘으면 "상한" — 다음 날 다시
- 순서는 하루 갱신과 같다: 최신 덤프에서 별칭 묶음 찾기 → 수정 커밋 소스로 재료 만들기 → LLM(실시간, 답이 이미 있으면 그대로 씀)
  → DB 항목 만들기. 재료·답은 하루 갱신과 같은 자리(daily)를 써서, 하루 갱신이 받은 답은 여기서, 여기서 받은 답은
  하루 갱신에서 다시 쓴다(취약점 1건당 1회 — D-002)
- LLM 입력은 공개 권고문·커밋뿐이다. 사용자 코드는 받지도 넘기지도 않는다(ID만 받는다)
- 오래 걸릴 수 있다(재료 만들기 대부분 수십 초, 큰 패키지는 몇~십여 분) — 서비스는 뒤에서 부르고, 끝나면 다시 검사한다

상태: 꺼짐 / 만듦(data/records/에 항목 생김) / 정보 없음(덤프에 없거나 GitHub 수정 커밋이 없음 — 계속 판단 불가)
      / 상한 / 실패(소스 받기 등, 다음에 다시)
"""

import datetime as dt
import functools
import json
import os
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import daily_update as du  # noqa: E402
import llm_entry_check as C  # noqa: E402
import llm_eval as E  # noqa: E402
import llm_materials as lm  # noqa: E402
import make_records as mr  # noqa: E402
from onlywhatmatters import llm, osvdb  # noqa: E402

DS = RND = du.DS                  # 하루 갱신과 같은 자리 — 재료·답을 서로 다시 쓴다
STATE = E.OUT / "ondemand" / "state.json"
_lock = threading.Lock()          # 한 번에 하나만(같은 묶음을 두 번 만들거나 상한을 넘지 않게)


def enabled():
    return os.environ.get("OWM_ON_DEMAND") == "1"


def daily_cap():
    return int(os.environ.get("OWM_ON_DEMAND_DAILY", "30"))


@functools.lru_cache(maxsize=1)
def _groups():
    """최신 덤프의 별칭 묶음(읽는 데 수십 초 — 한 번만)."""
    return lm.osv_groups(osvdb.CURRENT_ZIP if osvdb.CURRENT_ZIP.exists() else None)


def _today():
    return dt.datetime.now(du.KST).strftime("%Y-%m-%d")


def _load():
    return json.loads(STATE.read_text(encoding="utf-8")) if STATE.exists() else {"days": {}, "groups": {}}


def _save(st):
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(st, ensure_ascii=False, indent=1), encoding="utf-8")


def _build(rep, urls, pkg, adv, sib):
    """묶음 하나 → DB 항목. 재료 → (답 없을 때만) LLM 실시간 → 항목."""
    line = lm.run_one((DS, rep, rep, urls, pkg, None, "없음", adv, sib))
    mat, _ = E.load(DS, rep)
    if not mat["commits"]:
        return "실패", line
    for c in mat["commits"]:                       # 엔진이 바뀌어 LLM 입력이 달라진 답은 쓰지 않는다(다시 묻는다)
        f = E.answer_file(RND, DS, rep, c["sha"])
        if f.exists() and json.loads(f.read_text(encoding="utf-8")).get("key") != llm.material_key(E.mat_of(mat, c)):
            f.replace(f.with_suffix(".stale"))
    E.run_one(RND, DS, rep)                        # 답 파일이 이미 있는 커밋은 건너뛴다(비용 0)
    C.cached_source = du.fetch_on_miss
    return "만듦", "; ".join(mr.make(rep, DS, RND))


def fill(ids, log=print):
    """OSV ID 목록 → {ID: 상태}. 같은 묶음의 ID는 한 번만 만든다."""
    if not enabled():
        return {i: "꺼짐" for i in ids}
    with _lock:
        find, members, by_commit = _groups()
        st = _load()
        day = _today()
        out, done = {}, {}
        for i in ids:
            g = find(i)
            if g not in members or any(e["id"].startswith("MAL-") for e in members[g]):
                out[i] = "정보 없음"
                continue
            if g in done:
                out[i] = done[g]
                continue
            rep, urls, pkg, adv, sib = du.group_args(g, members[g], members, by_commit)
            if not urls or not pkg:
                out[i] = done[g] = "정보 없음"
                continue
            if st["days"].get(day, 0) >= daily_cap():
                out[i] = done[g] = "상한"
                continue
            st["days"][day] = st["days"].get(day, 0) + 1   # 실패해도 센다(같은 날 같은 실패를 되풀이해 상한을 우회하지 않게)
            _save(st)
            try:
                status, detail = _build(rep, urls, pkg, adv, sib)
            except Exception as ex:                    # 메시지에 소스가 섞이지 않게 종류만
                status, detail = "실패", type(ex).__name__
            st["groups"][rep] = {"status": status, "time": dt.datetime.now(du.KST).isoformat(timespec="seconds")}
            _save(st)
            log(f"{rep} {pkg}: {status} — {detail[:300]}")
            out[i] = done[g] = status
        return out


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ids = sys.argv[1:]
    if not ids:
        print(__doc__)
        return
    for i, s in fill(ids).items():
        print(i, s)


if __name__ == "__main__":
    main()
