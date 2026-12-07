"""하루 갱신 — OSV에서 바뀐 취약점을 골라 DB 항목(data/records/)까지 만든다(D-035). 하루 한 번 run, 15분마다 collect.

    py scripts/daily_update.py run [--days=7] [--jobs=6] [--no-download]
        최신 덤프 받기 → 지난번 이후 바뀐 항목 고르기 → 재료 만들기 → LLM Batch 제출 → (끝났으면) 항목 만들기
        --days: 기록이 없을 때(첫 실행) 며칠 전부터 바뀐 것을 볼지
    py scripts/daily_update.py collect   Batch가 끝났으면 답을 받고 DB 항목을 만든다(안 끝났으면 그대로 둠)
    py scripts/daily_update.py status    묶음별 상태 집계
    py scripts/daily_update.py remake [--jobs=6]   엔진이 바뀐 뒤 완료 묶음의 재료·DB 항목을 다시 만든다(LLM 안 부름)

- 대상: 별칭 묶음 중 항목의 수정 시각이 지난번 기록과 다른 것(새로 공개 + 이미 있던 항목에 커밋 링크가 붙는 등).
  철회는 OSV 묶기에서 빠지고, 악성(MAL-)은 LLM 없이 CLI가 경고한다. 덤프 항목 수가 지난번보다 10% 넘게 줄면 멈춘다
- 커밋 링크와 설명문이 지난번 처리 때와 같으면 다시 만들지 않는다. GitHub 수정 커밋이 없으면 항목 없음(CLI가 판단 불가로 알림)
- 하루 상한 150묶음(D-035). 넘으면 '대기'로 남겨 다음 날 이어 한다
- 소스 받기 실패: 영구(404·422)는 그 항목이 다시 바뀔 때만 다시 보고, 그 밖은 다음 실행에서 다시 한다
- LLM: 커밋마다 LLM에 물을 시작점이 2개 이상일 때만, Batch로. 잘림·거절·오류로 답이 없으면 코드 결과(전체 시작점
  즉시 출발)로 항목을 만든다 — 놓치는 쪽이 아니다(D-040)
- 상태: 대기 → 맡김 → 완료. 처리가 끝나야 항목의 수정 시각을 저장한다(중간에 멈춰도 다음 실행이 이어 한다)
- 덤프는 data/raw/PyPI_current.zip에 받고 CLI도 그것을 쓴다(osvdb). 10/08 기준 스냅샷은 덮어쓰지 않는다.
  OSV의 modified_id.csv로 바뀐 항목만 받는 방법도 있지만, CLI가 어차피 전체 덤프를 써서 1차는 전체를 받는다
- 자동 예약(GitHub Actions)은 비용 때문에 꺼 두었다 — .github/workflows/daily-update.yml (수동 실행만)
- 사용자 코드는 다루지 않는다. LLM 입력은 공개 권고문·커밋뿐이다
"""

import datetime as dt
import hashlib
import json
import re
import sys
import time
import zipfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import analyze_osv as ao  # noqa: E402
import llm_entry_check as C  # noqa: E402
import llm_eval as E  # noqa: E402
import llm_materials as lm  # noqa: E402
import make_records as mr  # noqa: E402
import measure_entrypoints as m  # noqa: E402
from onlywhatmatters import osvdb  # noqa: E402

DS = RND = "daily"
STATE = E.OUT / "daily" / "state.json"
DAILY_CAP = 150
KST = dt.timezone(dt.timedelta(hours=9))


def load_state():
    if STATE.exists():
        return json.loads(STATE.read_text(encoding="utf-8"))
    return {"entries": {}, "groups": {}}


def save_state(st):
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(st, ensure_ascii=False, indent=1), encoding="utf-8")


def download():
    """최신 덤프를 data/raw/PyPI_current.zip으로 받는다(있던 것은 바꾼다)."""
    for p in (osvdb.CURRENT_ZIP, osvdb.CURRENT_META):
        p.unlink(missing_ok=True)
    meta = ao.download(osvdb.CURRENT_ZIP, osvdb.CURRENT_META)
    print(f"덤프 받음: {meta['last_modified']}", flush=True)


def fix_commits(es):
    """묶음 항목들 → GitHub 수정 커밋 URL(참조 링크 + '고친 지점' 칸, 중복 없이)."""
    urls, seen = [], set()
    for e in es:
        cands = [r.get("url", "") for r in e.get("references") or []]
        for a in e.get("affected") or []:
            for rg in a.get("ranges") or []:
                repo = (rg.get("repo") or "").rstrip("/").removesuffix(".git")
                if rg.get("type") == "GIT" and "github.com/" in repo:
                    cands += [f"{repo}/commit/{ev['fixed']}" for ev in rg.get("events") or [] if ev.get("fixed")]
        for u in cands:
            mm = lm.COMMIT_KEY.search(u)
            if mm and lm.commit_key(*mm.groups()) not in seen:
                seen.add(lm.commit_key(*mm.groups()))
                urls.append(u)
    return urls


def fingerprint(urls, adv):
    """커밋 링크와 설명문이 같으면 다시 만들 필요가 없다."""
    keys = sorted("/".join(lm.commit_key(*lm.COMMIT_KEY.search(u).groups())) for u in urls)
    return hashlib.sha256(json.dumps([keys, adv["summary"], adv["details"]], ensure_ascii=False).encode()).hexdigest()[:16]


def group_args(g, es, members, by_commit):
    """별칭 묶음 하나 → (대표 ID, 커밋들, 패키지, 권고문, 같은 커밋을 쓰는 다른 권고문)."""
    adv = lm.advisory(es)
    rep = next((i for i in adv["ids"] if i.startswith("GHSA")), es[0]["id"])
    urls = fix_commits(es)
    pkg = next((a["package"]["name"] for e in es for a in e.get("affected") or []
                if a.get("package", {}).get("ecosystem") == "PyPI"), "")
    sib = {}
    for u in urls:
        k = lm.commit_key(*lm.COMMIT_KEY.search(u).groups())
        sib[k] = [lm.advisory(members[o]) for o in sorted(by_commit.get(k, set()) - {g})]
    return rep, urls, pkg, adv, sib


def changed_groups(st, since):
    """→ (할 일 [(대표 ID, 커밋들, 패키지, 권고문, 다른 권고문, 지문, {항목: 수정 시각})], 건너뛴 묶음의 {항목: 수정 시각})."""
    with zipfile.ZipFile(osvdb.CURRENT_ZIP) as zf:
        n_now = sum(1 for x in zf.namelist() if x.endswith(".json"))
    if st["entries"] and n_now < 0.9 * len(st["entries"]):
        raise SystemExit(f"덤프 항목이 {len(st['entries'])} → {n_now}개로 크게 줄었다. 사라진 항목을 쓰지 않으려고 멈춘다")
    find, members, by_commit = lm.osv_groups(osvdb.CURRENT_ZIP)
    first = not st["entries"]
    todo, skipped = [], {}
    for g, es in members.items():
        if any(e["id"].startswith("MAL-") for e in es):
            continue
        mods = {e["id"]: e.get("modified", "") for e in es}
        if first:
            if max(mods.values()) < since:
                # 기준 시각보다 오래된 묶음은 처음부터 대상이 아니다 — 지금 수정 시각을 기록해 둔다.
                # 기록하지 않으면 다음 실행이 이 묶음들을 전부 "바뀜"으로 본다(12/7 발견: 4,454묶음)
                skipped.update(mods)
                continue
        elif all(st["entries"].get(i) == v for i, v in mods.items()):
            continue
        rep, urls, pkg, adv, sib = group_args(g, es, members, by_commit)
        fp = fingerprint(urls, adv) if urls else None
        old = st["groups"].get(rep, {})
        if not urls or not pkg or (old.get("status") in ("완료", "영구 실패") and old.get("fingerprint") == fp):
            skipped.update(mods)
            continue
        todo.append((rep, urls, pkg, adv, sib, fp, mods))
    todo.sort(key=lambda t: max(t[6].values()))
    return todo, skipped


def cmd_run(since, jobs, fetch):
    if fetch or not osvdb.CURRENT_ZIP.exists():
        download()
    st = load_state()
    todo, skipped = changed_groups(st, since)
    st["entries"].update(skipped)                       # 다시 만들 필요 없는 묶음은 바로 기록
    waiting = [t for t in todo if st["groups"].get(t[0], {}).get("status") != "맡김"]
    today, later = waiting[:DAILY_CAP], waiting[DAILY_CAP:]
    print(f"바뀐 묶음 {len(todo)} (오늘 {len(today)} · 다음으로 미룸 {len(later)}) · 다시 만들 필요 없음 {len(skipped)}개 항목",
          flush=True)
    for rep, _, pkg, adv, _, fp, mods in waiting:        # 이미 맡긴 묶음은 Batch 결과를 기다린다
        st["groups"][rep] = {**st["groups"].get(rep, {}), "status": "대기", "package": pkg,
                             "published": adv["published"], "fingerprint": fp, "mods": mods}
    save_state(st)
    t0 = time.time()
    with ProcessPoolExecutor(max_workers=jobs) as ex:
        futs = {ex.submit(lm.run_one, (DS, rep, rep, urls, pkg, None, "없음", adv, sib)): rep
                for rep, urls, pkg, adv, sib, _, _ in today}
        for i, f in enumerate(as_completed(futs), 1):
            print(f"[{i}/{len(futs)}] {f.result()}", flush=True)
    print(f"재료 끝 {round((time.time() - t0) / 60, 1)}분", flush=True)
    for rep, *_ in today:
        d = json.loads((E.OUT / "materials" / DS / f"{re.sub(r'[^\w.-]', '_', rep)}.json").read_text(encoding="utf-8"))
        errs = " ".join(d.get("errors") or [])
        if not d["commits"] and errs:
            permanent = re.search(r"\b(404|422)\b", errs)
            st["groups"][rep].update(status="영구 실패" if permanent else "대기", error=errs[:200])
            if permanent:                               # 항목이 다시 바뀔 때만 다시 본다
                st["entries"].update(st["groups"][rep]["mods"])
        else:
            st["groups"][rep]["status"] = "맡김"
    save_state(st)
    E.batch(RND, [DS])                                  # 답이 없는 커밋만 제출(같은 재료면 건너뜀)
    cmd_collect()


def fetch_on_miss(owner, repo, sha):
    """항목 만들기용 소스 — 캐시에 없으면 받는다(Actions는 매번 빈 컴퓨터)."""
    return m.fetch_source(owner, repo, sha, ao.github_headers())


def cmd_collect():
    E.collect(RND)
    pending = [p for p in (E.OUT / "runs" / RND).glob("batch_*.json")
               if not json.loads(p.read_text(encoding="utf-8")).get("collected")]
    if pending:
        print(f"아직 처리 중인 Batch {len(pending)}개 — 15분 뒤 collect를 다시 실행")
        return
    C.cached_source = fetch_on_miss
    st = load_state()
    for rep, g in st["groups"].items():
        if g["status"] != "맡김":
            continue
        try:
            lines = mr.make(rep, DS, RND)
        except Exception as ex:                        # 소스 받기 실패 등 — 다음 실행에서 다시
            print(f"{rep}: 항목 못 만듦 {type(ex).__name__}: {str(ex)[:150]}")
            continue
        g.update(status="완료", records=len(lines), done=dt.datetime.now(KST).isoformat(timespec="seconds"))
        st["entries"].update(g["mods"])                 # 처리가 끝나야 수정 시각을 저장한다
        for line in lines:
            print(line)
        save_state(st)
    cmd_status()


def cmd_remake(jobs):
    """엔진(추적 규칙)이 바뀐 뒤: 완료된 묶음의 재료를 다시 만들고 DB 항목을 새로 만든다. LLM은 부르지 않는다 —
    LLM 입력(재료 해시)이 저장된 답과 같은 묶음만 만들고, 다른 묶음은 알리기만 한다(그 답은 새로 물어야 함)."""
    from onlywhatmatters import llm
    st = load_state()
    done = {r for r, g in st["groups"].items() if g["status"] == "완료"}
    _, members, by_commit = lm.osv_groups(osvdb.CURRENT_ZIP)
    todo = []
    for g, es in members.items():
        if any(e["id"].startswith("MAL-") for e in es):
            continue
        rep, urls, pkg, adv, sib = group_args(g, es, members, by_commit)
        if rep in done:
            todo.append((DS, rep, rep, urls, pkg, None, "없음", adv, sib))
    print(f"다시 만들 묶음 {len(todo)} / 완료 {len(done)}", flush=True)
    with ProcessPoolExecutor(max_workers=jobs) as ex:
        for i, line in enumerate(ex.map(lm.run_one, todo), 1):
            print(f"[{i}/{len(todo)}] {line}", flush=True)
    C.cached_source = fetch_on_miss
    stale = []
    for _, rep, *_ in todo:
        mat, _ = E.load(DS, rep)
        if not mat["commits"] and mat.get("errors"):     # 소스 받기 실패 등 — 지난 항목을 그대로 둔다
            stale.append(f"{rep}(재료 실패)")
            continue
        keys =[(E.answer_file(RND, DS, mat["id"], cm["sha"]), E.mat_of(mat, cm)) for cm in mat["commits"]]
        if any(f.exists() and json.loads(f.read_text(encoding="utf-8")).get("key") != llm.material_key(mt) for f, mt in keys):
            stale.append(rep)
            continue
        lines = mr.make(rep, DS, RND)
        st["groups"][rep].update(records=len(lines), done=dt.datetime.now(KST).isoformat(timespec="seconds"))
        for line in lines:
            print(line)
    save_state(st)
    print(f"만들지 않은 묶음(LLM 입력이 바뀜·재료 실패) {len(stale)}: {stale}")
    cmd_status()


def cmd_status():
    st = load_state()
    gs = st["groups"].values()
    print("상태:", dict(Counter(g["status"] for g in gs)), f"· DB 항목 {sum(g.get('records', 0) for g in gs)}개",
          f"· 기록한 OSV 항목 {len(st['entries'])}개")


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    opt = dict(a[2:].split("=", 1) if "=" in a else (a[2:], "1") for a in sys.argv[1:] if a.startswith("--"))
    cmd = args[0] if args else ""
    if cmd == "run":
        since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=int(opt.get("days", 7)))).strftime("%Y-%m-%dT%H:%M:%S")
        cmd_run(since, int(opt.get("jobs", 6)), "no-download" not in opt)
    elif cmd == "collect":
        cmd_collect()
    elif cmd == "remake":
        cmd_remake(int(opt.get("jobs", 6)))
    elif cmd == "status":
        cmd_status()
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
