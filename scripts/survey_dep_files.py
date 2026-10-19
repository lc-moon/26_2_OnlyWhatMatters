"""의존성 파일 형식 실측 — 실제 GitHub 파이썬 저장소는 어떤 의존성 파일을 쓰고, 버전을 얼마나 고정하는가.

    python scripts/survey_dep_files.py                  저장된 결과를 다시 집계 (없으면 수집)
    python scripts/survey_dep_files.py --refresh        두 묶음 모두 다시 수집 (GitHub API 약 300회, 토큰 필요)
    python scripts/survey_dep_files.py --refresh-general  일반 묶음만 다시 수집

엔진이 어떤 형식을 우선 지원할지, "버전 미확정"이 얼마나 흔한지 판단하는 근거다.
표본은 두 묶음으로 나눠 인기 저장소 쏠림을 줄인다.
- 인기: 스타 1,000개 이상을 스타 순으로 상위 100개 = 사실상 파이썬 저장소 스타 순위 1~100위 (주로 유명 라이브러리)
- 일반: 스타 50~500개, 최근 1년 안에 푸시된 저장소에서 무작위 100개.
  스타 구간(50~100 / 101~200 / 201~500)의 저장소 수에 비례해 배분하고, 구간 안에서는 무작위 스타 값 10개를 골라
  그 스타 값의 저장소 중 무작위로 뽑는다(시드 고정). GitHub 검색은 한 번에 1,000개까지만 돌려주므로 스타 값별로 나눠 찾는다.
  (10/19 처음 수집 때는 스타 순 상위 100개를 뽑아 전부 약 500스타였다 — 범위를 대표하지 못해 다시 뽑음)
저장소 최상위 폴더만 본다(하위 폴더의 의존성 파일은 세지 않음 — 한계).
결과는 data/survey/에 저장한다(git 제외).
"""

import datetime as dt
import json
import random
import sys
import time
from collections import Counter
from pathlib import Path

import requests
from packaging.requirements import InvalidRequirement, Requirement

from analyze_osv import ROOT, github_headers

OUT = ROOT / "data" / "survey" / "dep_files.json"
KINDS = ["requirements*.txt", "pyproject.toml", "setup.py", "setup.cfg", "uv.lock", "poetry.lock",
         "Pipfile.lock", "Pipfile", "pylock*.toml", "pdm.lock"]


def classify(name):
    n = name.lower()
    if n.startswith("requirements") and n.endswith(".txt"):
        return "requirements*.txt"
    if n.startswith("pylock") and n.endswith(".toml"):
        return "pylock*.toml"
    return name if name in KINDS else None


GENERAL = "일반(스타 50~500 무작위, 최근 1년 푸시)"
POPULAR = "인기(스타 1000+)"
SEED = 20261019


def search(query, headers, page=1, sort="stars"):
    """검색 결과 (전체 개수, 이 쪽의 저장소 이름). 검색 API는 분당 30회라 호출 사이에 쉰다."""
    time.sleep(2.2)
    r = requests.get("https://api.github.com/search/repositories",
                     params={"q": query, "sort": sort, "order": "desc", "per_page": 100, "page": page},
                     headers=headers, timeout=60)
    r.raise_for_status()
    body = r.json()
    return body["total_count"], [x["full_name"] for x in body["items"]]


def sample_general(headers, n=100):
    """스타 구간별 저장소 수에 비례해 배분하고, 구간 안에서는 무작위 스타 값의 저장소를 무작위로 뽑는다."""
    rng = random.Random(SEED)
    year_ago = (dt.date.today() - dt.timedelta(days=365)).isoformat()
    base = f"language:python pushed:>{year_ago}"
    bands = [(50, 100), (101, 200), (201, 500)]
    sizes = [search(f"{base} stars:{lo}..{hi}", headers)[0] for lo, hi in bands]
    quota = [round(n * s / sum(sizes)) for s in sizes]
    quota[0] += n - sum(quota)
    picked = []
    for (lo, hi), q in zip(bands, quota):
        stars = rng.sample(range(lo, hi + 1), 10)
        per = [q // 10 + (i < q % 10) for i in range(10)]
        for star, k in zip(stars, per):
            total, names = search(f"{base} stars:{star}", headers, sort="updated")
            pages = max(1, min(10, -(-total // 100)))
            page = rng.randint(1, pages)
            if page != 1:
                names = search(f"{base} stars:{star}", headers, page=page, sort="updated")[1]
            picked += rng.sample([x for x in names if x not in picked], min(k, len(names)))
    print(f"일반 묶음: 구간 저장소 수 {sizes} → 배분 {quota}", file=sys.stderr)
    return picked


def pinned_ratio(text):
    """requirements.txt 한 파일에서 `==`로 고정된 줄의 비율 (주석·옵션 줄 제외)."""
    total = pinned = 0
    for raw in text.splitlines():
        line = raw.split(" #")[0].strip()
        if not line or line.startswith(("#", "-")):
            continue
        try:
            req = Requirement(line)
        except InvalidRequirement:
            continue
        total += 1
        specs = list(req.specifier)
        pinned += len(specs) == 1 and specs[0].operator in ("==", "===") and "*" not in specs[0].version
    return pinned, total


def collect(only_general=False):
    headers = github_headers()
    groups = {GENERAL: sample_general(headers)}
    rows = []
    if only_general:
        rows = [r for r in json.loads(OUT.read_text(encoding="utf-8"))["rows"] if r["group"] == POPULAR]
    else:
        groups = {POPULAR: search("language:python stars:>1000", headers)[1], **groups}
    for group, repos in groups.items():
        for i, repo in enumerate(repos, 1):
            print(f"\r{group} {i}/{len(repos)}", end="", file=sys.stderr, flush=True)
            r = requests.get(f"https://api.github.com/repos/{repo}/contents/", headers=headers, timeout=60)
            if r.status_code != 200:
                continue
            files = [x for x in r.json() if x["type"] == "file"]
            kinds = sorted({k for x in files if (k := classify(x["name"]))})
            req = next((x for x in files if x["name"].lower() == "requirements.txt"), None)
            pin = pinned_ratio(requests.get(req["download_url"], timeout=60).text) if req else None
            rows.append({"group": group, "repo": repo, "kinds": kinds, "requirements_pinned": pin})
        print(file=sys.stderr)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({"collected_at": dt.datetime.now().isoformat(timespec="seconds"), "rows": rows},
                              ensure_ascii=False, indent=1), encoding="utf-8")
    return rows


def report(rows, collected_at):
    print(f"의존성 파일 형식 실측 · 수집 {collected_at} · 저장소 최상위 폴더 기준\n")
    for group in dict.fromkeys(r["group"] for r in rows):
        g = [r for r in rows if r["group"] == group]
        n = len(g)
        c = Counter(k for r in g for k in r["kinds"])
        none = sum(not r["kinds"] for r in g)
        locks = sum(any(k in ("uv.lock", "poetry.lock", "Pipfile.lock", "pylock*.toml", "pdm.lock") for k in r["kinds"]) for r in g)
        print(f"[{group}] {n}개")
        for k in KINDS:
            if c[k]:
                print(f"  {k:<18} {c[k]:>4}  {c[k] / n * 100:5.1f}%")
        print(f"  {'lock 파일 1종 이상':<16} {locks:>4}  {locks / n * 100:5.1f}%")
        print(f"  {'의존성 파일 없음':<16} {none:>4}  {none / n * 100:5.1f}%")
        pins = [r["requirements_pinned"] for r in g if r["requirements_pinned"] and r["requirements_pinned"][1]]
        if pins:
            full = sum(p == t for p, t in pins)
            zero = sum(p == 0 for p, t in pins)
            lines_p, lines_t = sum(p for p, _ in pins), sum(t for _, t in pins)
            print(f"  requirements.txt {len(pins)}개 중 전부 고정 {full}개 · 하나도 고정 안 함 {zero}개 · 줄 기준 고정 {lines_p / lines_t * 100:.1f}%")
        print()


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    if OUT.exists() and not {"--refresh", "--refresh-general"} & set(sys.argv):
        data = json.loads(OUT.read_text(encoding="utf-8"))
        report(data["rows"], data["collected_at"])
    else:
        rows = collect(only_general="--refresh-general" in sys.argv and OUT.exists())
        report(rows, json.loads(OUT.read_text(encoding="utf-8"))["collected_at"])


if __name__ == "__main__":
    main()
