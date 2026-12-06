"""LLM 단계 다듬기 채점 — 저장한 재료(llm_materials.py)로 실시간 호출하고 지표를 낸다(D-036).

    py scripts/llm_eval.py run <회차> pairs|자료... [--only=사례ID,...] [--jobs=N]   호출(서비스 캐시를 쓰지 않음)
    py scripts/llm_eval.py report <회차> [--mat=backup_v2]                         직접 비교 채점(짝 사례 69건)
    py scripts/llm_eval.py spent                                                 지금까지 쓴 돈
    py scripts/llm_eval.py overlap                                               다듬기용과 최종용의 겹침 → 다듬기에서 뺄 목록
    py scripts/llm_eval.py batch <회차> 자료...                                    Batch로 제출(정답 없어도 부름 — 최종 채점용)
    py scripts/llm_eval.py collect <회차>                                         끝난 Batch 결과를 회차 답 파일로 저장
    py scripts/llm_eval.py report final --final                                 최종 채점 시험 A(ghsa_b 짝 사례 직접 비교)

- 대상: LLM에 물을 시작점(형식만 바뀐 것은 뺌)이 2개 이상인 커밋만 부른다(하나면 나눌 것이 없다).
  pairs = 짝 사례: 큐레이터 기록·PatchEval 정답 함수가 시작점에 있고 그 커밋의 시작점이 2개 이상인 사례(69건)
- 비용: 모든 호출을 장부(work/llm/ledger.jsonl)에 적고, 합계가 BUDGET을 넘을 것 같으면 새 호출을 하지 않는다.
- 채점은 직접 비교다(D-038): 정답 함수인 시작점이 즉시 출발했는가(대상 취약점에 '취약'·'모름'·간접·코드 결과).
  추적은 하지 않는다 — LLM이 할 일은 시작점에서 취약 함수를 고르는 것까지이고, 공개 이름까지 잇는 것은 코드 몫이다.
  정답 판정 목록(eval/llm_truth_judgement.csv, 사람이 확인)에서 '정답 아님'인 함수는 '취약'이 아니면 맞은 것으로 센다.
- --mat=backup_v2: 1·2차 답은 그때 재료(형식만 표시 전)의 S번호로 적혀 있으므로 그 재료로 채점한다.
"""

import gzip
import json
import pickle
import re
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from external_data import EXT  # noqa: E402
from onlywhatmatters import llm  # noqa: E402
from onlywhatmatters.llm_tags import commit_mismatch, split_seeds  # noqa: E402

OUT = EXT / "work" / "llm"
LEDGER = OUT / "ledger.jsonl"
BUDGET = 100.0                    # 다듬기 실시간 호출 합계 상한(달러) — 사용자와 정함(12/5 $30→$100)
EST_PER_CALL = 1.0                # 호출 전 여유분(달러). 실측 뒤 고친다
CUTOFF = "2026-06"                # 모델 학습 시점 — 그 뒤 공개된 권고문은 답을 외웠을 수 없다
DEV = ("ours", "ghsa_a", "patcheval")
FINAL = ("ghsa_b", "newcve_b")    # 최종 채점용(본시험 몫) — 정답이 없는 newcve_b도 공개 이름 확인(시험 B)을 위해 부른다
NO_TRUTH = FINAL + ("daily",)     # 정답 없이도 부르는 자료(daily = 하루 갱신이 모은 새 취약점)
# LLM에 물을 시작점이 이보다 많은 커밋(릴리스 묶음 등)은 부르지 않는다 — 답이 출력 한도를 넘어 잘리고 돈만 든다.
# 그 커밋은 DB 항목을 만들 때 전부 판단 불가 출발 + 정보 부족 표시(make_records). 지금까지 정상 커밋 최대 86개, 넘은 것은 1,108개 하나
LLM_SEED_CAP = 200
lock = threading.Lock()


def spent():
    if not LEDGER.exists():
        return 0.0
    return sum(json.loads(x).get("cost", 0) for x in LEDGER.read_text(encoding="utf-8").splitlines() if x.strip())


def load(ds, cid, base=None):
    base = base or OUT
    safe = re.sub(r"[^\w.-]", "_", cid)
    d = json.loads((base / "materials" / ds / f"{safe}.json").read_text(encoding="utf-8"))
    with gzip.open(base / "reach" / ds / f"{safe}.pkl.gz", "rb") as f:
        reach = pickle.load(f)
    return d, reach


def llm_seeds(c):
    """LLM에 물을 시작점 — 형식만 바뀐 것은 코드가 이미 판단 불가로 보냈으므로 뺀다."""
    return [s for s in c["seeds"] if not s.get("format_only")]


def truth_defs(d):
    out = set()
    for _, q in d.get("truth") or []:
        out |= set(q) if isinstance(q, list) else ({q} if q else set())
    return out


def pair_cases(base=None, datasets=("ghsa_a", "patcheval")):
    """짝 사례: 큐레이터 기록·PatchEval 정답 함수가 시작점에 있고, 그 커밋의 시작점이 2개 이상(형식만 포함)."""
    base = base or OUT
    skip = excluded()
    for ds in datasets:
        for p in sorted((base / "materials" / ds).glob("*.json")):
            d = json.loads(p.read_text(encoding="utf-8"))
            if f"{ds}/{d['id']}" in skip or not d.get("truth") or not d.get("advisory"):
                continue
            tq = truth_defs(d)
            if any(len(c["seeds"]) >= 2 and tq & {s["name"] for s in c["seeds"]} for c in d["commits"]):
                yield ds, d["id"]


def excluded():
    p = OUT / "dev_exclude.json"
    return set(json.loads(p.read_text(encoding="utf-8"))) if p.exists() else set()


def cases(names, only=None):
    skip = excluded()
    for ds in names:
        for p in sorted((OUT / "materials" / ds).glob("*.json")):
            d = json.loads(p.read_text(encoding="utf-8"))
            if only and d["id"] not in only:
                continue
            if f"{ds}/{d['id']}" in skip:              # 최종용과 같은 취약점·같은 커밋 → 다듬기에서 뺀다
                continue
            if not d.get("truth") and ds not in NO_TRUTH:   # 정답이 소스에 안 맞은 사례는 채점할 수 없다(최종용·하루 갱신은 부른다)
                continue
            if not d.get("advisory"):                    # 철회된 권고문(중복 등) — 실제 서비스도 다루지 않는다
                continue
            if not any(len(llm_seeds(c)) >= 2 for c in d["commits"]):
                continue
            yield ds, d["id"]


def mat_of(d, c):
    return llm.build_material([d["advisory"]] + c["siblings"], c["message"], c["diffs"], c["seeds"], c["non_py"])


def run_one(rnd, ds, cid):
    d, _ = load(ds, cid)
    out = []
    for c in d["commits"]:
        if not 2 <= len(llm_seeds(c)) <= LLM_SEED_CAP:
            continue
        path = OUT / "runs" / rnd / ds / f"{re.sub(r'[^\w.-]', '_', cid)}__{c['sha'][:7]}.json"
        if path.exists():
            out.append(f"{c['sha'][:7]} 이미 있음")
            continue
        with lock:
            if spent() + EST_PER_CALL > BUDGET:
                out.append(f"{c['sha'][:7]} 예산 상한으로 건너뜀")
                continue
        mat = mat_of(d, c)
        res = llm.call(mat)
        res["key"] = llm.material_key(mat)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
        with lock:
            with LEDGER.open("a", encoding="utf-8") as f:
                f.write(json.dumps({"round": rnd, "case": f"{ds}/{cid}", "sha": c["sha"][:7], "status": res["status"],
                                    "cost": res.get("cost", 0), "usage": res.get("usage"), "seconds": res.get("seconds"),
                                    "time": time.strftime("%Y-%m-%d %H:%M:%S")}, ensure_ascii=False) + "\n")
        u = res.get("usage") or {}
        out.append(f"{c['sha'][:7]} {res['status']} 입력 {u.get('input_tokens')} 출력 {u.get('output_tokens')} "
                   f"${res.get('cost', 0)} {res.get('seconds')}초")
    return f"{ds}/{cid}: " + "; ".join(out)


def run(rnd, names, only, jobs):
    if names == ["pairs"]:
        todo = [(ds, cid) for ds, cid in pair_cases() if not only or cid in only]
    else:
        todo = list(cases(names, only))
    print(f"회차 {rnd}: 사례 {len(todo)}개, 지금까지 ${spent():.2f} / 상한 ${BUDGET}", flush=True)
    (OUT / "runs" / rnd).mkdir(parents=True, exist_ok=True)
    (OUT / "runs" / rnd / "prompt.txt").write_text(llm.PROMPT_VERSION + "\n" + llm.SYSTEM, encoding="utf-8")   # 회차별 프롬프트 기록
    with ThreadPoolExecutor(max_workers=jobs) as ex:
        for line in ex.map(lambda a: run_one(rnd, *a), todo):
            print(line, flush=True)
    print(f"끝: 합계 ${spent():.2f}", flush=True)


# ── Batch (D-035: 채점은 Batch) ─────────────────────────

def answer_file(rnd, ds, cid, sha):
    return OUT / "runs" / rnd / ds / f"{re.sub(r'[^\w.-]', '_', cid)}__{sha[:7]}.json"


def batch(rnd, names):
    """답이 없는 커밋(LLM에 물을 시작점 2개 이상)을 모아 Batch 하나로 제출. 제출 목록은 runs/<회차>/batch_<ID>.json."""
    mats, items = {}, {}
    for ds, cid in cases(names, None):
        d, _ = load(ds, cid)
        for c in d["commits"]:
            if not 2 <= len(llm_seeds(c)) <= LLM_SEED_CAP or answer_file(rnd, ds, cid, c["sha"]).exists():
                continue
            mat = mat_of(d, c)
            key = llm.material_key(mat)[:60]
            if key in mats:                      # 같은 재료(같은 커밋을 두 권고가 공유하지 않는 한 없음)는 한 번만
                items[key].append([ds, cid, c["sha"]])
                continue
            mats[key], items[key] = mat, [[ds, cid, c["sha"]]]
    if not mats:
        print("제출할 커밋 없음")
        return
    est = len(mats) * EST_PER_CALL / 2           # Batch는 절반
    if spent() + est > BUDGET:
        print(f"예산 상한: 지금 ${spent():.2f} + 여유분 ${est:.2f} > ${BUDGET}")
        return
    (OUT / "runs" / rnd).mkdir(parents=True, exist_ok=True)
    (OUT / "runs" / rnd / "prompt.txt").write_text(llm.PROMPT_VERSION + "\n" + llm.SYSTEM, encoding="utf-8")
    bid = llm.batch_submit(mats)
    (OUT / "runs" / rnd / f"batch_{bid}.json").write_text(json.dumps(
        {"batch_id": bid, "submitted": time.strftime("%Y-%m-%d %H:%M:%S"), "items": items}, ensure_ascii=False, indent=1),
        encoding="utf-8")
    print(f"제출 {bid}: 커밋 {len(mats)}개(사례 {len({(a, b) for v in items.values() for a, b, _ in v})}건)")


def collect(rnd):
    """끝난 Batch 결과 → 커밋별 답 파일 + 장부. 결과 내용은 출력하지 않는다(판정 확정 전 채점 금지)."""
    for p in sorted((OUT / "runs" / rnd).glob("batch_*.json")):
        info = json.loads(p.read_text(encoding="utf-8"))
        if info.get("collected"):
            continue
        res = llm.batch_collect(info["batch_id"])
        if res is None:
            print(f"{info['batch_id']}: 아직 처리 중")
            continue
        st = Counter()
        for key, targets in info["items"].items():
            r = res.get(key) or {"status": "오류", "answer": None, "detail": "결과 없음"}
            st[r["status"]] += 1
            for i, (ds, cid, sha) in enumerate(targets):
                d, _ = load(ds, cid)
                c = next(c for c in d["commits"] if c["sha"] == sha)
                r2 = dict(r, key=llm.material_key(mat_of(d, c)))      # 실시간 답 파일과 같은 형식(열쇠 = 전체 해시)
                if r["status"] == "완료":         # 거절·잘림·오류는 파일을 남기지 않아 다시 제출할 수 있게
                    f = answer_file(rnd, ds, cid, sha)
                    f.parent.mkdir(parents=True, exist_ok=True)
                    f.write_text(json.dumps(r2, ensure_ascii=False, indent=1), encoding="utf-8")
                with LEDGER.open("a", encoding="utf-8") as fl:
                    fl.write(json.dumps({"round": rnd, "case": f"{ds}/{cid}", "sha": sha[:7], "status": r["status"],
                                         "cost": r.get("cost", 0) if i == 0 else 0, "usage": r.get("usage"),
                                         "batch": info["batch_id"], "time": time.strftime("%Y-%m-%d %H:%M:%S")},
                                        ensure_ascii=False) + "\n")
        info["collected"] = time.strftime("%Y-%m-%d %H:%M:%S")
        info["status"] = dict(st)
        p.write_text(json.dumps(info, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"{info['batch_id']}: 받음 {dict(st)}, 합계 ${spent():.2f}")


def find_in_table(names):
    """색인 없이 이름표로 찾기(근사): 정의 이름 그대로, 또는 뒤쪽이 맞는 것."""
    def find(n):
        if n in names:
            return [n]
        return sorted(q for q in names if ("." + q).endswith("." + n))
    return find


# ── 채점: 직접 비교 ───────────────────────────────────

JUDGE = Path(__file__).resolve().parent.parent / "eval" / "llm_truth_judgement.csv"
MOCK = EXT / "work" / "mock"


def judgements():
    """사람이 확인한 정답 판정 목록 → {(자료, 사례, 함수): (판정, 규칙, 근거)}. 원래 정답 자료는 고치지 않고 이 목록으로 덮어 본다."""
    if not JUDGE.exists():
        return {}
    import csv
    with open(JUDGE, encoding="utf-8-sig") as f:
        return {(r["dataset"], r["case"], r["function"]): (r["judgement"], r["rule"], r["reason"]) for r in csv.DictReader(f)}


def groups():
    """짝 사례 묶음. 계획 = 모의고사 3회차에서 정답 말고도 시작점이 있던 사례(처음 계획한 30건) / 모두 정답 / 그 밖."""
    out = {}
    for ds in ("ghsa_a", "patcheval"):
        p = MOCK / f"round3_{ds}.json"
        old = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
        for cid, o in old.items():
            n = sum(1 for s in (o.get("curated") or {}).values() if s == "시작점")
            if n > 0 and len(o.get("seeds") or []) > n:
                out[(ds, cid)] = "계획"
    return out


def score_case(rnd, ds, cid, base, judge):
    """사례 하나 → 정답 함수(시작점인 것)마다 (판정, 꼬리표, 즉시 출발 여부)와 커밋별 통계."""
    d, reach = load(ds, cid, base)
    target = set(d["advisory"]["ids"])
    tq = truth_defs(d)
    items, stats = [], Counter()
    for c in d["commits"]:
        seeds = {s["name"] for s in c["seeds"]}
        if len(seeds) < 2 or not (tq & seeds):
            continue
        r = reach.get(c["sha"]) or {}
        mat = mat_of(d, c)
        res = None
        if len(mat["seeds"]) >= 2:
            p = OUT / "runs" / rnd / ds / f"{re.sub(r'[^\w.-]', '_', cid)}__{c['sha'][:7]}.json"
            res = json.loads(p.read_text(encoding="utf-8")) if p.exists() else None
            stats["호출"] += res is not None
            stats["재료 다름"] += bool(res) and res.get("key") != llm.material_key(mat)
            stats["비용"] += (res or {}).get("cost", 0)
        else:
            stats["LLM에 물을 시작점 2개 미만"] += 1
        mismatch = commit_mismatch(r.get("adv_hits") or {}, list(seeds), (r.get("all") or {}).get("reached", set()))
        plan = split_seeds(mat, res, target, find_in_table(r.get("names") or {}), mismatch)
        if res is not None:
            stats["시작점"] += len(seeds)
            stats["판단 불가 출발"] += len(plan.other)
            stats["형식만"] += sum(1 for s in c["seeds"] if s.get("format_only"))   # 언제나 판단 불가 출발(LLM에 안 물음)
            stats["코드 결과로 돌아감"] += plan.fallback
            stats["목록 밖 이름"] += len(plan.extra) + len(plan.extra_recorded)
            stats["목록 밖 이름 소스에 없음"] += sum(why == "소스에 없음" for _, why in plan.extra_recorded)
            for f in plan.flags:
                stats[f"표시 {f.split(':')[0]}"] += 1
        for q in sorted(tq & seeds):
            lab = plan.tags.get(q, ("?", [], ""))
            label = lab[0]
            if plan.fallback and label not in ("형식만",):
                label = f"코드 결과({label})" if res is not None else "코드 결과"
            elif label == "취약" and q not in plan.immediate:
                label = "다른 권고문의 취약"
            j = judge.get((ds, cid, q), ("정답", "", ""))
            items.append({"commit": c["sha"][:7], "def": q, "judge": j[0], "label": label, "now": q in plan.immediate,
                          "reason": lab[2]})
        # 정답 목록 밖 시작점에 '취약'(대상 권고) — 정답이 없어 점수에는 넣지 않고 사람이 볼 목록으로만 낸다(지나침 사각지대)
        if res is not None and not plan.fallback:
            for q in sorted(seeds - tq):
                lab = plan.tags.get(q, ("?", [], ""))
                if lab[0] == "취약" and q in plan.immediate:
                    items.append({"commit": c["sha"][:7], "def": q, "judge": "정답 밖", "label": "취약", "now": True,
                                  "reason": lab[2]})
    return items, stats


def report(rnd, base=None, datasets=("ghsa_a", "patcheval")):
    base = base or OUT
    judge, grp = judgements(), groups()
    rows = []
    for ds, cid in pair_cases(base, datasets):
        items, stats = score_case(rnd, ds, cid, base, judge)
        g = grp.get((ds, cid)) or ("모두 정답" if is_all_truth(ds, cid, base) else "그 밖")
        rows.append({"case": f"{ds}/{cid}", "group": g, "items": items, "stats": dict(stats)})
    st = Counter()
    for r in rows:
        st.update(r["stats"])
    print(f"회차 {rnd}: 짝 사례 {len(rows)}건, 이 회차 비용 ${st['비용']:.2f}, 전체 ${spent():.2f}")
    if st["재료 다름"]:
        print(f"  재료 해시가 답을 받을 때와 다른 커밋 {st['재료 다름']}개 (diff 한도를 올려 잘림이 풀린 커밋이면 정상 — 시작점 목록은 같다)")
    print(f"판정 목록: {len(judge)}개 ('정답 아님'은 '취약'이 아니면 맞음)\n")
    print(f"{'묶음':<8}{'사례':>5}{'정답':>6}{'놓침':>6}{'정답 아님':>9}{'취약 붙음':>9}")
    for g in ("계획", "그 밖", "모두 정답"):
        rs = [r for r in rows if r["group"] == g]
        it = [i for r in rs for i in r["items"]]
        t = [i for i in it if i["judge"] == "정답"]
        n = [i for i in it if i["judge"] == "정답 아님"]
        print(f"{g:<8}{len(rs):>5}{len(t):>6}{sum(not i['now'] for i in t):>6}{len(n):>9}{sum(i['label'] == '취약' for i in n):>9}")
    print("\n놓친 정답(즉시 출발하지 않음):")
    for r in rows:
        for i in r["items"]:
            if i["judge"] == "정답" and not i["now"]:
                print(f"  [{r['group']}] {r['case']} {i['commit']} {i['def']} — {i['label']}: {i['reason'][:120]}")
    print("\n'정답 아님'인데 '취약'이 붙은 것(지나침):")
    for r in rows:
        for i in r["items"]:
            if i["judge"] == "정답 아님" and i["label"] == "취약":
                print(f"  {r['case']} {i['commit']} {i['def']}")
    outside = [(r["case"], i) for r in rows for i in r["items"] if i["judge"] == "정답 밖"]
    print("")
    print(f"정답 목록 밖 시작점에 '취약'(점수 밖, 사람이 볼 목록) {len(outside)}개, 사례 {len({c for c, _ in outside})}건:")
    for case, i in outside:
        print(f"  {case} {i['commit']} {i['def']} — {i['reason'][:120]}")
    lt = Counter(i["label"] for r in rows for i in r["items"] if i["judge"] == "정답")
    print(f"\n정답에 붙은 꼬리표: {dict(lt)}")
    print(f"호출한 커밋 {st['호출']}개, LLM에 물을 시작점이 2개 미만이라 부르지 않은 커밋 {st['LLM에 물을 시작점 2개 미만']}개")
    if st["시작점"]:
        print(f"걸러낸 비율(판단 불가 출발 / 호출한 커밋의 시작점): {st['판단 불가 출발']}/{st['시작점']} = "
              f"{st['판단 불가 출발'] / st['시작점']:.0%}")
        a, b = st["판단 불가 출발"] - st["형식만"], st["시작점"] - st["형식만"]
        if b:
            print(f"  형식만 뺀 걸러낸 비율(최종 합격선 30% 이상): {a}/{b} = {a / b:.0%}")
    if st["호출"]:
        print(f"코드 결과로 돌아간 비율: {st['코드 결과로 돌아감']}/{st['호출']} = {st['코드 결과로 돌아감'] / st['호출']:.0%}"
              f"  {({k[3:]: v for k, v in st.items() if k.startswith('표시 ')})}")
    if st["목록 밖 이름"]:
        print(f"목록 밖 이름 중 소스에 없는 것(환각 의심): {st['목록 밖 이름 소스에 없음']}/{st['목록 밖 이름']}")
    (OUT / "runs" / rnd).mkdir(parents=True, exist_ok=True)
    (OUT / "runs" / rnd / "report.json").write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")


def is_all_truth(ds, cid, base):
    """짝 커밋의 시작점이 모두 정답 함수인가."""
    d, _ = load(ds, cid, base)
    tq = truth_defs(d)
    seeds = {s["name"] for c in d["commits"] if len(c["seeds"]) >= 2 and tq & {s["name"] for s in c["seeds"]}
             for s in c["seeds"]}
    return seeds <= tq


def overlap():
    """다듬기용(우리 정답·큐레이터 ghsa_a·PatchEval)과 최종용(ghsa_b·newcve_b)이 같은 취약점(별칭 묶음)이나
    같은 수정 커밋을 가리키면 다듬기에서 뺀다. 최종용 파일에서는 ID와 커밋만 읽는다(정답 칸은 보지 않는다)."""
    import llm_materials as lm
    import mock_exam as mx
    find, members, _ = lm.osv_groups()
    osv = mx.osv_entries()
    sealed = Path.home() / "owm-external" / "sealed" / "sealed"

    def keys(i, urls):
        ks = {("g", find(i))} | ({("g", find(osv[i]["id"]))} if i in osv else set())
        for u in urls:
            m = lm.COMMIT_KEY.search(u)
            if m:
                ks.add(("c",) + lm.commit_key(*m.groups()))
        return ks
    final = set()
    for x in json.loads((sealed / "ghsa_b.json").read_text(encoding="utf-8")):
        final |= keys(x["id"], mx.commits_of(osv.get(x["id"], {})))
    for x in json.loads((sealed / "newcve_b.json").read_text(encoding="utf-8")):
        final |= keys(x["id"], x["commits"])
    out = []
    for ds in DEV:
        for cid, adv_id, urls, *_ in lm.cases(ds, osv):
            ks = keys(adv_id, urls)
            if ks & final:
                out.append(f"{ds}/{cid}")
                print("겹침:", f"{ds}/{cid}", sorted({"같은 취약점" if k[0] == "g" else "같은 커밋" for k in ks & final}))
    (OUT / "dev_exclude.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"다듬기에서 뺄 사례 {len(out)}개")


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = sys.argv[1:]
    jobs = next((int(a.split("=", 1)[1]) for a in args if a.startswith("--jobs=")), 3)
    only = next((set(a.split("=", 1)[1].split(",")) for a in args if a.startswith("--only=")), None)
    args = [a for a in args if not a.startswith("--")]
    if args[:1] == ["run"] and len(args) >= 2:
        run(args[1], args[2:] or list(DEV), only, jobs)
    elif args[:1] == ["report"] and len(args) == 2:
        mat = next((a.split("=", 1)[1] for a in sys.argv[1:] if a.startswith("--mat=")), None)
        report(args[1], OUT / mat if mat else None, ("ghsa_b",) if "--final" in sys.argv else ("ghsa_a", "patcheval"))
    elif args[:1] == ["batch"] and len(args) >= 3:
        batch(args[1], args[2:])
    elif args[:1] == ["collect"] and len(args) == 2:
        collect(args[1])
    elif args[:1] == ["overlap"]:
        overlap()
    elif args[:1] == ["spent"]:
        print(f"${spent():.2f}")
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
