"""LLM 답 확인과 출발점 나누기 — 판단은 여기(코드)서 한다(D-034).

LLM 꼬리표는 시작점을 지우지 않는다. 출발 위치만 나눈다.
  즉시 출발: 대상 취약점에 '취약' / '모름' / 답에 빠진 시작점 / 간접 시작점 중 몸통이 안 바뀐 것 / 소스에 하나로 맞는 목록 밖 이름
  판단 불가 출발: 나머지('보조 변경'·'다른 취약점'·'무관' 포함), 코드가 형식만 바뀌었다고 본 시작점(LLM에 묻지 않음)
  diff가 한도를 넘어 잘린 시작점은 LLM이 '취약 아님'으로 답해도 코드가 '모름'으로 바꾼다
추적을 두 번 해서, 즉시 출발점에서 강하게 닿는 이름 = 즉시 조치, 전체에서 닿는데 거기 없는 이름 = 판단 불가.
그래서 LLM이 무엇이라 답하든 '여유 있음'이 새로 생기지 않는다 — 전체 시작점에서 안 닿는 이름만 여유 있음이 되는데,
그 집합은 LLM 전과 같다.

LLM 답을 버리고 코드 결과(모든 시작점이 즉시 출발)로 돌아가는 경우:
  - LLM 호출 실패·거절·잘림·형식 오류, 하루 상한 초과            → 'LLM 정리 전'
  - 대상 취약점에 '취약'이 하나도 없음                            → '정보 부족'
  - 커밋이 권고문과 어긋남(LLM이 '아니오' 또는 코드 대조)          → '정보 부족'
"""

import re
from dataclasses import dataclass, field

from .entrypoints import default_enabled, trace

INDIRECT_ALWAYS = {"이름 다시 묶임", "덮어쓴 부모"}   # 몸통이 그대로인 간접 시작점 — LLM이 몸통을 보고 판단할 근거가 없다
FLAG_PENDING = "LLM 정리 전"
FLAG_NO_VULN = "정보 부족: 권고문의 취약 지점을 커밋에서 못 찾음"
FLAG_MISMATCH_LLM = "정보 부족: 커밋이 권고문과 어긋나 보임(LLM)"
FLAG_MISMATCH_CODE = "정보 부족: 권고문에 나온 이름이 커밋과 이어지지 않음(코드 대조)"


@dataclass
class Plan:
    immediate: set                     # 즉시 출발 시작점
    other: set                         # 판단 불가 출발 시작점
    extra: set = field(default_factory=set)           # 즉시 출발에 더할 목록 밖 이름(소스에 하나로 맞음)
    extra_recorded: list = field(default_factory=list)  # 기록만: (이름, 이유)
    flags: list = field(default_factory=list)
    fallback: bool = False             # 코드 결과 그대로
    tags: dict = field(default_factory=dict)          # 시작점 → (꼬리표, 권고문 번호들, 이유)


# ── 이름 찾기 ────────────────────────────────────────

FILE_EXT = re.compile(r"\.(py|pyi|js|ts|html?|css|json|ya?ml|toml|cfg|ini|txt|md|rst|com|org|net|io|dev|sh|c|h)$", re.I)


def advisory_names(texts):
    """권고문 글 → 코드 이름처럼 보이는 것. 소스에 있는지는 lookup이 거른다.
    - `백틱` 안의 이름, 이름( 처럼 부르는 꼴, a.b.c 처럼 점으로 이은 이름
    - 파일 이름·도메인(utils.py, github.com)은 뺀다"""
    out = set()
    for t in texts:
        if not t:
            continue
        for x in re.findall(r"`([A-Za-z_][\w.]*)(?:\(\))?`", t):
            out.add(x)
        for x in re.findall(r"\b([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\(", t):   # 이름( — 공백이 끼면 영어 문장일 수 있어 뺀다
            out.add(x)
        for x in re.findall(r"\b([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+)\b", t):
            out.add(x)
    return {x.strip(".") for x in out if x and not FILE_EXT.search(x) and len(x) >= 3}


def lookup(idx, name):
    """이름 → 소스의 정의 후보 목록. 하나면 '있음', 0이면 '없음'(환각일 수 있음), 둘 이상이면 '여러 곳'.
    1) 그대로 풀기(재노출·별칭 따라감) 2) 앞쪽(배포 이름 등)을 떼며 풀기 3) 짧은 이름 — 점 이름이면 뒤 두 마디가 맞는 것만"""
    q = idx.resolve(name)
    if q:
        return [q]
    parts = name.split(".")
    for i in range(1, len(parts) - 1):
        q = idx.resolve(".".join(parts[i:]))
        if q:
            return [q]
    cands = [q for q in idx.by_short.get(parts[-1], []) if idx.defs[q].kind != "variable"]
    if len(parts) > 1:
        tail = "." + ".".join(parts[-2:])
        cands = [q for q in cands if ("." + q).endswith(tail)]
    return sorted(set(cands))


def commit_mismatch(adv_hits, seeds, reached):
    """코드 대조(LLM과 상관없이 모든 취약점에): 권고문에 나온 이름 중 소스에 하나로 맞는 것이 있는데,
    그 어느 것도 시작점이 아니고 시작점에서 거슬러 올라간 추적 결과에도 없으면 엉뚱한 커밋으로 의심한다.
    adv_hits: {권고문 이름: [정의 후보]} (lookup 결과)"""
    found = {hs[0] for hs in adv_hits.values() if len(hs) == 1}
    return bool(found) and not (found & (set(seeds) | set(reached)))


# ── 출발점 나누기 ─────────────────────────────────────

def split_seeds(mat, res, target_ids, find=None, mismatch=False):
    """mat: llm.build_material 결과, res: llm.call 결과(또는 저장된 답을 {'status':'완료','answer':…}로 감싼 것, 없으면 None)
    target_ids: 대상 취약점의 ID·별칭, find: 이름 → 정의 후보(lookup), mismatch: commit_mismatch 결과
    코드가 미리 정한 것은 LLM 답보다 앞선다(재료에 있을 때만):
      mat["format_only"]: 형식만 바뀐 시작점 → 언제나 판단 불가 출발(LLM에 묻지 않았다). 코드 결과로 돌아가도 같다
      mat["cut"]:         diff가 잘려 바뀐 줄을 LLM이 못 봤을 수 있는 시작점 → LLM 답과 상관없이 '모름'(즉시 출발)"""
    seeds = [s["name"] for s in mat["seeds"]]
    why = {s["name"]: s.get("why", "직접") for s in mat["seeds"]}
    fmt = set(mat.get("format_only") or [])
    cut = set(mat.get("cut") or [])
    fmt_tags = {q: ("형식만", [], "코드: 고치기 전과 고친 뒤의 구문 트리가 같음") for q in fmt}
    everything = Plan(immediate=set(seeds), other=set(fmt), fallback=True, tags=dict(fmt_tags))
    if mismatch:
        everything.flags.append(FLAG_MISMATCH_CODE)
    if not res or res.get("status") != "완료" or not isinstance(res.get("answer"), dict):
        everything.flags.append(FLAG_PENDING)
        return everything
    ans = res["answer"]
    tgt = {f"A{i}" for i, a in enumerate(mat["advisories"], 1) if set(a["ids"]) & set(target_ids)}

    def for_target(advs):
        # 번호를 안 적었거나 대상 권고문을 못 찾았으면 대상 것으로 본다(위험을 놓치지 않는 쪽)
        return not advs or not tgt or bool(tgt & set(advs))

    by_id = {}
    for e in ans.get("seeds") or []:
        sid = e.get("id", "")
        if sid in by_id and by_id[sid]["label"] != e.get("label"):
            by_id[sid] = {"label": "모름", "advisories": [], "reason": "같은 시작점에 다른 답이 둘"}
        else:
            by_id[sid] = e
    plan = Plan(immediate=set(), other=set(fmt), tags=dict(fmt_tags))
    vuln = False
    for i, q in enumerate(seeds, 1):
        e = by_id.get(f"S{i}") or {"label": "모름", "advisories": [], "reason": "답에 빠짐"}
        label = e.get("label") if e.get("label") in ("취약", "보조 변경", "다른 취약점", "무관", "모름") else "모름"
        if q in cut and label not in ("취약", "모름"):   # 못 본 줄로 내린 '취약 아님'은 쓰지 않는다('취약'은 어차피 즉시 출발)
            e = {"label": "모름", "advisories": [], "reason": f"코드: diff가 잘려 바뀐 줄을 못 봄(LLM 답: {label})"}
            label = "모름"
        advs = e.get("advisories") or []
        plan.tags[q] = (label, advs, e.get("reason", ""))
        hit = label == "취약" and for_target(advs)
        vuln |= hit
        if hit or label == "모름" or why[q] in INDIRECT_ALWAYS:
            plan.immediate.add(q)
        else:
            plan.other.add(q)
    for e in ans.get("extra_names") or []:
        name, advs = e.get("name", ""), e.get("advisories") or []
        hs = find(name) if (find and name) else []
        if not for_target(advs):
            plan.extra_recorded.append((name, "다른 권고문"))
        elif len(hs) == 1:
            if hs[0] not in plan.immediate:
                plan.extra.add(hs[0])
            vuln = True
        else:
            plan.extra_recorded.append((name, "소스에 없음" if not hs else f"여러 곳({len(hs)})"))
    if mismatch or ans.get("diff_matches_advisory") == "아니오" or not vuln:
        everything.tags, everything.extra_recorded = plan.tags, plan.extra_recorded + [(n, "코드 결과로 돌아감") for n in plan.extra]
        if ans.get("diff_matches_advisory") == "아니오":
            everything.flags.append(FLAG_MISMATCH_LLM)
        if not vuln:
            everything.flags.append(FLAG_NO_VULN)
        return everything
    return plan


def two_traces(idx, plan, all_seeds):
    """추적 두 번 → (즉시 조치 이름, 판단 불가 이름, 즉시 기본 활성, 판단 불가 기본 활성).
    1) 즉시 출발점(+목록 밖 이름)에서 강하게 닿는 이름 = 즉시 조치
    2) 전체 시작점(+목록 밖 이름)에서 닿는데 1)에 없는 이름 = 판단 불가
    기본 활성(설정 문자열로 켜지는 기능)도 두 번 본다 — 두 번째에만 걸리면 판단 불가"""
    start1 = set(plan.immediate) | plan.extra
    start2 = set(all_seeds) | plan.extra
    t1 = trace(idx, start1)
    t2 = t1 if start2 == start1 else trace(idx, start2)
    now = set(t1.strong)
    unsure = (set(t2.reached) | set(t2.strong)) - now
    de1 = set(default_enabled(idx, t1, start1))
    de2 = set(default_enabled(idx, t2, start2)) - de1
    return now, unsure, de1, de2
