"""의존성 파일 형식 실측 — 실제 GitHub 파이썬 저장소는 어떤 의존성 파일을 쓰고, 버전을 얼마나 고정하는가.

    python scripts/survey_dep_files.py            표본 수집 + 집계 (GitHub API 약 210회, 토큰 필요)

엔진이 어떤 형식을 우선 지원할지, "버전 미확정"이 얼마나 흔한지 판단하는 근거다.
표본은 두 묶음으로 나눠 인기 저장소 쏠림을 줄인다.
- 인기: 스타 1,000개 이상 상위 100개 (주로 유명 라이브러리)
- 일반: 스타 50~500개, 최근 1년 안에 푸시된 저장소 100개
저장소 최상위 폴더만 본다(하위 폴더의 의존성 파일은 세지 않음 — 한계).
결과는 data/survey/에 저장한다(git 제외).
"""

import datetime as dt
import json
import sys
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


def search(query, headers):
    r = requests.get("https://api.github.com/search/repositories",
                     params={"q": query, "sort": "stars", "order": "desc", "per_page": 100}, headers=headers, timeout=60)
    r.raise_for_status()
    return [x["full_name"] for x in r.json()["items"]]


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


def collect():
    headers = github_headers()
    year_ago = (dt.date.today() - dt.timedelta(days=365)).isoformat()
    groups = {
        "인기(스타 1000+)": search("language:python stars:>1000", headers),
        "일반(스타 50~500, 최근 1년 푸시)": search(f"language:python stars:50..500 pushed:>{year_ago}", headers),
    }
    rows = []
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
    if OUT.exists() and "--refresh" not in sys.argv:
        data = json.loads(OUT.read_text(encoding="utf-8"))
        report(data["rows"], data["collected_at"])
    else:
        rows = collect()
        report(rows, json.loads(OUT.read_text(encoding="utf-8"))["collected_at"])


if __name__ == "__main__":
    main()
