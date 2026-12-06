"""OSV PyPI 덤프 사전 검증.

LLM이 취약 함수를 뽑으려면 근거 문서(수정 커밋 diff, details 설명문)가 있어야 한다.
PyPI 취약점 중 그런 근거가 실제로 얼마나 붙어 있는지를 공식 덤프로 센다.

    python scripts/analyze_osv.py --peek 3      덤프 내려받기 + JSON 3개 출력 (스키마 확인용)
    python scripts/analyze_osv.py               요약 표 (전체 / 최근 2년)
    python scripts/analyze_osv.py --keys        ecosystem_specific / database_specific 키 분포
    python scripts/analyze_osv.py --candidates  eval/candidates.csv 생성 + diff 실수신 10건 확인
    python scripts/analyze_osv.py --web-check   WEB 타입 커밋이 실제 수정 커밋인지 대조 (D-003 근거)
    python scripts/analyze_osv.py --leftover    후보에 못 든 최근 2년 취약점을 링크 종류별로 집계 (D-043)
    python scripts/analyze_osv.py --reach       최근 2년 취약점을 고친 코드까지의 거리(①~④)로 집계
    python scripts/analyze_osv.py --reach-pr | --reach-nofix | --reach-pypi | --reach-new   ②·④·③④ 두 버전·최신 덤프 확인 (네트워크)

덤프 형식: https://google.github.io/osv.dev/data/
스키마:    https://ossf.github.io/osv-schema/ (v1.9.1)
"""

import argparse
import csv
import datetime as dt
import json
import os
import random
import re
import sys
import unicodedata
import zipfile
from collections import Counter
from email.utils import parsedate_to_datetime
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = ROOT / "data" / "raw"
ZIP_PATH = RAW_DIR / "PyPI_all.zip"
META_PATH = RAW_DIR / "PyPI_all.meta.json"
CANDIDATES_PATH = ROOT / "eval" / "candidates.csv"
DUMP_URL = "https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip"

KST = dt.timezone(dt.timedelta(hours=9))
DETAILS_MIN = 200      # "details 충분"의 기준 (docs/현황.md 판정 기준)
RECENT_DAYS = 730      # 최근 2년
SEED = 20261008        # 후보 추출 시드. 바꾸면 다른 20건이 뽑힌다
N_CANDIDATES = 20
N_DIFF_CHECK = 10      # 비인증 GitHub API 한도(시간당 60회) 안에서
ENV_PATH = ROOT / ".env"

# GitHub 커밋 URL: github.com/{owner}/{repo}/commit/{sha}
GH_COMMIT_RE = re.compile(r"https?://github\.com/([^/\s]+)/([^/\s]+)/commit/([0-9a-fA-F]{7,40})")
GH_PR_RE = re.compile(r"https?://github\.com/[^/\s]+/[^/\s]+/pull/\d+")
GH_REPO_RE = re.compile(r"https?://(?:www\.)?github\.com/([^/\s]+)/([^/\s#?]+?)(?:\.git)?/?$")
# details 안의 "점으로 이어진 이름 + 여는 괄호" (예: sqlparse.format( ). 대략적인 감을 잡는 용도
CALL_RE = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+\(")


# ---------------------------------------------------------------- 내려받기

def download(zip_path=ZIP_PATH, meta_path=META_PATH):
    """덤프를 data/raw/에 캐시한다. 이미 있으면 다시 받지 않는다.

    기본 경로는 2026-10-08 스냅샷이다. 새 스냅샷은 다른 경로로 받아 기존 것을 덮어쓰지 않는다(--reach-new).
    """
    if zip_path.exists() and meta_path.exists():
        return json.loads(meta_path.read_text(encoding="utf-8"))

    RAW_DIR.mkdir(parents=True, exist_ok=True)
    part = zip_path.with_suffix(".part")
    with requests.get(DUMP_URL, stream=True, timeout=60) as r:
        r.raise_for_status()
        total = int(r.headers.get("Content-Length", 0))
        done = 0
        with open(part, "wb") as f:
            for chunk in r.iter_content(1 << 20):
                f.write(chunk)
                done += len(chunk)
                if total:
                    print(f"\r내려받는 중 {done / 1e6:5.1f} / {total / 1e6:.1f} MB", end="", flush=True)
        print()
        meta = {
            "url": DUMP_URL,
            "downloaded_at": dt.datetime.now(KST).isoformat(timespec="seconds"),
            # OSV는 계속 갱신되므로 객체의 Last-Modified를 스냅샷 시각으로 쓴다
            "last_modified": r.headers.get("Last-Modified"),
            "bytes": done,
        }
    part.replace(zip_path)
    meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    return meta


def snapshot_time(meta):
    return parsedate_to_datetime(meta["last_modified"]).astimezone(KST)


def iter_records(zf):
    """zip 안의 JSON을 하나씩 읽는다. 전체를 메모리에 펼치지 않는다."""
    names = [n for n in zf.namelist() if n.endswith(".json")]
    for i, name in enumerate(names, 1):
        if i % 1000 == 0 or i == len(names):
            print(f"\r읽는 중 {i:,} / {len(names):,}", end="", file=sys.stderr, flush=True)
        yield json.loads(zf.read(name))
    print(file=sys.stderr)


# ---------------------------------------------------------------- 항목 하나 해석

def parse_time(s):
    if not s:
        return None
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


def gh_commit_url(owner, repo, sha):
    return f"https://github.com/{owner}/{repo.removesuffix('.git')}/commit/{sha.lower()}"


def extract(rec):
    """판정에 필요한 값만 뽑는다."""
    fix_refs = [x["url"] for x in rec.get("references", []) if x.get("type") == "FIX"]
    # 실제 데이터에서는 수정 커밋이 WEB 등 다른 타입으로 붙는다(GHSA는 전부 WEB).
    # 측정 전 기준에는 없던 출처라 따로 세고, 근거로 인정하는 것은 D-003 결정에 따른다
    other_gh_commits = [gh_commit_url(*GH_COMMIT_RE.match(x["url"]).groups())
                        for x in rec.get("references", [])
                        if x.get("type") != "FIX" and GH_COMMIT_RE.match(x["url"])]
    fix_gh_commits, fix_gh_pr, fix_other = [], 0, 0
    for url in fix_refs:
        m = GH_COMMIT_RE.match(url)
        if m:
            fix_gh_commits.append(gh_commit_url(*m.groups()))
        elif GH_PR_RE.match(url):
            fix_gh_pr += 1
        else:
            fix_other += 1

    # GIT range의 fixed 이벤트는 커밋 해시다. repo가 GitHub이면 커밋 URL을 만들 수 있다
    git_fixed, git_gh_commits = 0, []
    packages = {}
    for aff in rec.get("affected", []):
        pkg = aff.get("package", {})
        if pkg.get("ecosystem") == "PyPI" and pkg.get("name"):
            packages.setdefault(normalize_pkg(pkg["name"]), []).extend(
                r for r in aff.get("ranges", []) if r.get("type") == "ECOSYSTEM")
        for rng in aff.get("ranges", []):
            if rng.get("type") != "GIT":
                continue
            for ev in rng.get("events", []):
                if "fixed" in ev:
                    git_fixed += 1
                    m = GH_REPO_RE.match(rng.get("repo", ""))
                    if m:
                        git_gh_commits.append(gh_commit_url(m.group(1), m.group(2), ev["fixed"]))

    details = rec.get("details") or ""
    return {
        "id": rec["id"],
        "aliases": rec.get("aliases", []),
        "withdrawn": "withdrawn" in rec,
        "published": parse_time(rec.get("published")),
        "details": details,
        "fix_ref": bool(fix_refs),
        "fix_gh_commits": fix_gh_commits,
        "fix_gh_pr": fix_gh_pr > 0,
        "fix_other": fix_other > 0,
        "git_fixed": git_fixed > 0,
        "git_gh_commits": git_gh_commits,
        "other_gh_commits": other_gh_commits,
        "packages": packages,
        # --leftover가 후보에 못 든 취약점의 링크 종류를 나눌 때 쓴다
        "ref_urls": [x["url"] for x in rec.get("references", [])],
    }


def normalize_pkg(name):
    # PyPI 패키지명은 대소문자와 - _ . 를 구분하지 않는다 (PEP 503)
    return re.sub(r"[-_.]+", "-", name).lower()


# ---------------------------------------------------------------- 중복 묶기

class UnionFind:
    """같은 취약점의 여러 ID(PYSEC-, GHSA-, CVE-)를 하나로 묶는다.

    스키마상 aliases는 "같은 취약점"이고 대칭·추이적이다. A↔B, B↔C면 A·B·C가 한 취약점이므로
    연결된 ID 덩어리를 찾는 문제가 된다. 덤프에 없는 CVE ID도 다리 역할을 하므로 노드로 넣는다.
    """

    def __init__(self):
        self.parent = {}

    def find(self, x):
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a, b):
        self.parent[self.find(a)] = self.find(b)


def load(meta, zip_path=ZIP_PATH):
    """덤프를 읽어 (항목 통계, 고유 취약점 묶음 목록)을 돌려준다."""
    prefix = Counter()
    withdrawn = mal = 0
    entries = []
    with zipfile.ZipFile(zip_path) as zf:
        for rec in iter_records(zf):
            prefix[rec["id"].split("-")[0]] += 1
            if "withdrawn" in rec:
                withdrawn += 1      # 철회된 항목은 분석에서 뺀다
            elif rec["id"].startswith("MAL-"):
                mal += 1            # 악성 패키지는 "취약 함수"가 없는 다른 종류의 데이터다
            else:
                entries.append(extract(rec))

    uf = UnionFind()
    for e in entries:
        uf.find(e["id"])
        for a in e["aliases"]:
            uf.union(e["id"], a)
    groups = {}
    for e in entries:
        groups.setdefault(uf.find(e["id"]), []).append(e)

    # 일반 항목이지만 aliases로 MAL과 이어진 묶음도 악성 패키지로 보고 뺀다
    mal_linked = 0
    vulns = []
    for members in groups.values():
        if any(a.startswith("MAL-") for m in members for a in m["aliases"]):
            mal_linked += 1
            continue
        vulns.append(summarize(members))

    stats = {"total": sum(prefix.values()), "prefix": prefix, "withdrawn": withdrawn,
             "mal": mal, "mal_linked": mal_linked, "entries": len(entries)}
    return stats, vulns


def summarize(members):
    """묶음 하나를 고유 취약점 한 건으로 요약한다. 한 항목이라도 근거가 있으면 '있음'."""
    gh_commits = sorted({u for m in members for u in m["fix_gh_commits"] + m["git_gh_commits"]})
    details = max((m["details"] for m in members), key=len)
    pubs = [m["published"] for m in members if m["published"]]
    ids = {m["id"] for m in members} | {a for m in members for a in m["aliases"]}
    packages = {}
    for m in members:
        for name, ranges in m["packages"].items():
            packages.setdefault(name, []).extend(ranges)
    return {
        "members": members,
        "ids": ids,
        "published": min(pubs) if pubs else None,
        "fix_ref": any(m["fix_ref"] for m in members),
        "fix_gh_commit": any(m["fix_gh_commits"] for m in members),
        "fix_gh_pr": any(m["fix_gh_pr"] for m in members),
        "fix_other": any(m["fix_other"] for m in members),
        "git_fixed": any(m["git_fixed"] for m in members),
        "gh_commits": gh_commits,
        "details": details,
        "call_pattern": any(CALL_RE.search(m["details"]) for m in members),
        "packages": packages,
        "other_gh_commit": any(m["other_gh_commits"] for m in members),
        "candidate": bool(gh_commits) and len(details.strip()) >= DETAILS_MIN,
        # 출처를 붙인 커밋 목록 (우선순위 FIX > GIT > WEB, 같은 커밋은 한 번만)
        "labeled_commits": labeled_commits(members),
    }


def labeled_commits(members):
    seen, out = set(), []
    for label, key in (("FIX", "fix_gh_commits"), ("GIT", "git_gh_commits"), ("WEB", "other_gh_commits")):
        for url in sorted({u for m in members for u in m[key]}):
            owner, repo, sha = GH_COMMIT_RE.match(url).groups()
            k = (owner.lower(), repo.lower(), sha[:7])
            if k not in seen:
                seen.add(k)
                out.append((label, url))
    return out


# ---------------------------------------------------------------- 출력

def width(s):
    # 한글은 콘솔에서 두 칸을 차지하므로 정렬할 때 따로 센다
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in s)


def ljust(s, n):
    return s + " " * max(0, n - width(s))


def rjust(s, n):
    return " " * max(0, n - width(s)) + s


def pct(n, d):
    return f"{n:>6,} {n / d * 100:5.1f}%" if d else f"{n:>6,}     -"


def split_recent(vulns, snap):
    cutoff = snap - dt.timedelta(days=RECENT_DAYS)
    return [v for v in vulns if v["published"] and v["published"] >= cutoff], cutoff


def print_summary(meta, stats, vulns):
    snap = snapshot_time(meta)
    recent, cutoff = split_recent(vulns, snap)
    cols = [vulns, recent]

    print(f"OSV PyPI 사전 검증 · 스냅샷 {snap:%Y-%m-%d %H:%M} KST (덤프 Last-Modified)")
    p = stats["prefix"]
    others = stats["total"] - p["PYSEC"] - p["GHSA"] - p["MAL"]
    print(f"항목 {stats['total']:,} = PYSEC {p['PYSEC']:,} · GHSA {p['GHSA']:,} · MAL {p['MAL']:,} · 기타 {others:,}")
    print(f"제외: withdrawn {stats['withdrawn']:,} · MAL {stats['mal']:,} · MAL과 alias로 이어진 묶음 {stats['mal_linked']:,}")
    print(f"분석 대상 항목 {stats['entries']:,} → aliases로 묶은 고유 취약점 {len(vulns):,}")
    print()

    L = 30
    print(ljust("", L) + rjust("전체", 14) + rjust("최근 2년", 14))
    print(ljust("", L) + rjust("", 14) + rjust(f"({cutoff:%Y-%m-%d}~)", 14))
    print(ljust("고유 취약점", L) + "".join(f"{len(c):>14,}" for c in cols))

    def row(label, key):
        print(ljust(label, L) + "".join(f"{pct(sum(1 for v in c if key(v)), len(c)):>14}" for c in cols))

    print("[수정 커밋]")
    row("  references FIX 있음", lambda v: v["fix_ref"])
    row("    └ GitHub 커밋 URL", lambda v: v["fix_gh_commit"])
    row("    └ GitHub PR URL", lambda v: v["fix_gh_pr"])
    row("    └ 기타 URL", lambda v: v["fix_other"])
    row("  ranges GIT fixed 있음", lambda v: v["git_fixed"])
    row("  둘 중 하나라도", lambda v: v["fix_ref"] or v["git_fixed"])
    row("  GitHub 커밋 diff 확보 가능", lambda v: bool(v["gh_commits"]))
    row("  (참고) WEB 등 타입의 GH 커밋", lambda v: v["other_gh_commit"])
    print("[details 길이]")
    row("  없음", lambda v: not v["details"].strip())
    row(f"  1~{DETAILS_MIN - 1}자", lambda v: 0 < len(v["details"].strip()) < DETAILS_MIN)
    row(f"  {DETAILS_MIN}~999자", lambda v: DETAILS_MIN <= len(v["details"].strip()) < 1000)
    row("  1000자 이상", lambda v: len(v["details"].strip()) >= 1000)
    row("  xxx.yyy( 패턴 등장", lambda v: v["call_pattern"])
    print("[판정]")
    row("  분석 가능 후보", lambda v: v["candidate"])
    row("  (참고) WEB 등 포함 시 후보", with_web)

    rate = sum(v["candidate"] for v in recent) / len(recent) * 100 if recent else 0
    web = sum(with_web(v) for v in recent) / len(recent) * 100 if recent else 0
    print(f"\n판정 대상(최근 2년) 후보 비율 {rate:.1f}% → {verdict(rate)}  (diff 실수신 보정 전)")
    print(f"  참고: WEB 등 포함 시 {web:.1f}% → {verdict(web)}")
    print_monthly(recent, snap)


def with_web(v):
    return (bool(v["gh_commits"]) or v["other_gh_commit"]) and len(v["details"].strip()) >= DETAILS_MIN


def verdict(rate):
    if rate >= 50:
        return "계획대로"
    if rate >= 25:
        return "계획 유지 + 판단 불가 비율 별도 보고"
    return "범위 조정"


def print_monthly(recent, snap):
    """최근 24개 '완결된' 달의 신규 고유 취약점 수. 이번 달은 진행 중이라 뺀다."""
    end = snap.replace(day=1)
    months = []
    y, m = end.year, end.month
    for _ in range(24):
        y, m = (y, m - 1) if m > 1 else (y - 1, 12)
        months.append((y, m))
    months.reverse()
    cnt = Counter((v["published"].year, v["published"].month) for v in recent)
    vals = [cnt[k] for k in months]
    print(f"\n월별 신규 고유 취약점 ({months[0][0]}-{months[0][1]:02d} ~ {months[-1][0]}-{months[-1][1]:02d})")
    for i in range(0, 24, 8):
        print("  " + "  ".join(f"{y % 100:02d}-{m:02d} {cnt[(y, m)]:>3}" for y, m in months[i:i + 8]))
    avg = sum(vals) / len(vals)
    print(f"  월평균 {avg:.1f}건 (최소 {min(vals)}, 최대 {max(vals)}) · 일평균 {avg / 30.4:.1f}건")


def print_keys():
    """함수 정보가 구조화된 필드로 있는지 — 자유 필드의 키 분포를 본다."""
    where = {"affected[].ecosystem_specific": Counter(), "affected[].database_specific": Counter(),
             "affected[].ranges[].database_specific": Counter(), "database_specific (최상위)": Counter()}
    example = {}

    def add(loc, obj):
        for k, val in (obj or {}).items():
            where[loc][k] += 1
            example.setdefault((loc, k), json.dumps(val, ensure_ascii=False)[:60])

    with zipfile.ZipFile(ZIP_PATH) as zf:
        for rec in iter_records(zf):
            add("database_specific (최상위)", rec.get("database_specific"))
            for aff in rec.get("affected", []):
                add("affected[].ecosystem_specific", aff.get("ecosystem_specific"))
                add("affected[].database_specific", aff.get("database_specific"))
                for rng in aff.get("ranges", []):
                    add("affected[].ranges[].database_specific", rng.get("database_specific"))

    for loc, c in where.items():
        print(f"\n{loc} — 키 {len(c)}종")
        for k, n in c.most_common(12):
            print(f"  {n:>7,}  {k:<28} 예: {example[(loc, k)]}")


def web_check(vulns, meta):
    """WEB 타입 GitHub 커밋을 수정 커밋 근거로 써도 되는가 (docs/decisions.md D-003)."""
    # 1) 출처(ID 접두어)별로 GitHub 커밋 링크가 어떤 references 타입으로 붙는가
    types = Counter()
    for v in vulns:
        for m in v["members"]:
            src = m["id"].split("-")[0]
            types[(src, "FIX")] += len(m["fix_gh_commits"])
            types[(src, "그 외(WEB 등)")] += len(m["other_gh_commits"])
    print("GitHub 커밋 링크의 references 타입 (출처별)")
    for (src, t), n in sorted(types.items()):
        if n:
            print(f"  {src:<6} {ljust(t, 14)} {n:>6,}")

    # 2) FIX·GIT 커밋과 WEB 커밋이 함께 있는 묶음에서 둘이 같은 커밋인가
    def key(url):
        o, r, s = GH_COMMIT_RE.match(url).groups()
        return o.lower(), r.lower(), s[:7]
    both = any_match = all_match = 0
    for v in vulns:
        fix = {key(u) for m in v["members"] for u in m["fix_gh_commits"] + m["git_gh_commits"]}
        web = {key(u) for m in v["members"] for u in m["other_gh_commits"]}
        if fix and web:
            both += 1
            any_match += bool(web & fix)
            all_match += web <= fix
    print(f"\nFIX·GIT 커밋과 WEB 커밋이 함께 있는 묶음 {both:,}")
    print(f"  WEB 커밋 중 하나 이상이 수정 커밋과 일치  {pct(any_match, both)}")
    print(f"  WEB 커밋 전부가 수정 커밋 목록에 있음     {pct(all_match, both)}")

    # 3) PYSEC 재수입으로 published가 늦게 찍힌 묶음이 최근 2년 집계를 부풀리는가
    recent, _ = split_recent(vulns, snapshot_time(meta))
    old = sum(1 for v in recent
              if (ys := [int(i.split("-")[1]) for i in v["ids"] if re.match(r"CVE-\d{4}-", i)])
              and max(ys) <= 2023)
    print(f"\n최근 2년 묶음 중 CVE 연도가 모두 2023 이하  {pct(old, len(recent))}")


# 후보에 못 든 취약점을 "고친 코드에 가장 가까운 링크 하나"로 나눈다. 위에서부터 처음 맞는 종류 하나.
# 예: PR 링크와 NVD 링크가 함께 있으면 PR로 센다
GH_PREFIX = r"https?://(?:www\.)?github\.com/[^/\s]+/[^/\s]+/"
GH_PR_COMPARE_RE = re.compile(GH_PREFIX + r"(?:pull/\d+|compare/)")
GH_RELEASE_RE = re.compile(GH_PREFIX + r"(?:releases|tags)\b")
GH_ISSUE_RE = re.compile(GH_PREFIX + r"issues/\d+")
# GitHub 밖 저장소: GitLab류 /-/commit/·/-/merge_requests/, Gitea·opendev류 /commit/<해시>, Gerrit 리뷰 /c/…/+/<번호>
OTHER_FIX_RE = re.compile(r"/-/(?:commit/[0-9a-fA-F]{7,40}|merge_requests/\d+)|/commits?/[0-9a-fA-F]{7,40}|/c/.+/\+/\d+")

LEFTOVER_KINDS = [
    # (이름, 판정, 발표용 묶음)
    ("GitHub 커밋 있음, 설명 200자 미만", lambda v, us: bool(v["gh_commits"]) or v["other_gh_commit"], "커밋 단서"),
    ("GitHub PR·compare 링크", lambda v, us: any(GH_PR_COMPARE_RE.match(u) for u in us), "커밋 단서"),
    ("GitHub 밖 저장소의 커밋·MR·리뷰", lambda v, us: any(
        OTHER_FIX_RE.search(u) and "github.com" not in u.lower() for u in us), "커밋 단서"),
    ("GitHub 릴리스·태그 링크만", lambda v, us: any(GH_RELEASE_RE.match(u) for u in us), None),
    ("GitHub 이슈 링크만", lambda v, us: any(GH_ISSUE_RE.match(u) for u in us), None),
    ("그 외(권고문·NVD·블로그·저장소 첫 화면 등)만", lambda v, us: True, None),
]


def has_fixed_version(v):
    """OSV ECOSYSTEM 범위에 수정 버전(fixed)이 적혀 있는가. 두 버전 비교가 가능한 상한."""
    return any("fixed" in ev for ranges in v["packages"].values() for r in ranges for ev in r.get("events", []))


def leftover(vulns, meta):
    """최근 2년 고유 취약점 중 분석 가능 후보(WEB 포함, D-003)에 못 든 것을 링크 종류별로 센다 (D-043)."""
    recent, cutoff = split_recent(vulns, snapshot_time(meta))
    rest = [v for v in recent if not with_web(v)]
    rows = {name: [] for name, _, _ in LEFTOVER_KINDS}
    for v in rest:
        urls = [u for m in v["members"] for u in m["ref_urls"]]
        for name, test, _ in LEFTOVER_KINDS:
            if test(v, urls):
                rows[name].append(v)
                break

    n_all, n_rest = len(recent), len(rest)
    print(f"최근 2년({cutoff:%Y-%m-%d}~) 고유 취약점 {n_all:,} · 분석 가능 후보 {n_all - n_rest:,} "
          f"· 후보 아님 {n_rest:,} ({n_rest / n_all * 100:.1f}%)")
    print(f"  references가 하나도 없는 취약점 {sum(1 for v in rest if not any(m['ref_urls'] for m in v['members'])):,}")

    L = 44
    print("\n[보고서용] 후보 아님을 고친 코드에 가장 가까운 링크 하나로 나눔")
    print(ljust("종류", L) + rjust("건수", 8) + rjust("후보아님 중", 12) + rjust("전체 중", 10)
          + rjust("수정버전 있음", 15) + rjust("설명 200자+", 14))
    for name, _, _ in LEFTOVER_KINDS:
        vs = rows[name]
        fx = sum(has_fixed_version(v) for v in vs)
        dl = sum(len(v["details"].strip()) >= DETAILS_MIN for v in vs)
        print(ljust(name, L) + f"{len(vs):>8,}" + f"{len(vs) / n_rest * 100:>11.1f}%" + f"{len(vs) / n_all * 100:>9.1f}%"
              + rjust(pct(fx, len(vs)), 15) + rjust(pct(dl, len(vs)), 14))
    fx_all = sum(has_fixed_version(v) for v in rest)
    dl_all = sum(len(v["details"].strip()) >= DETAILS_MIN for v in rest)
    print(ljust("합계", L) + f"{n_rest:>8,}" + f"{100:>11.1f}%" + f"{n_rest / n_all * 100:>9.1f}%"
          + rjust(pct(fx_all, n_rest), 15) + rjust(pct(dl_all, n_rest), 14))

    # 발표용: 같은 분류를 줄이는 방법 기준 세 묶음으로 합친다 (숫자가 보고서용과 어긋나지 않게)
    groups = {"고친 커밋 단서 있음 (커밋 찾기)": [], "커밋 단서 없음, 수정 버전은 있음 (두 버전 비교)": [],
              "둘 다 없음 (설명으로 추출, 등급은 올리기만)": []}
    keys = list(groups)
    for name, _, group in LEFTOVER_KINDS:
        for v in rows[name]:
            groups[keys[0] if group else keys[1] if has_fixed_version(v) else keys[2]].append(v)
    print("\n[발표용] 세 묶음")
    for k, vs in groups.items():
        print(ljust(k, L + 8) + f"{len(vs):>8,}" + f"{len(vs) / n_rest * 100:>11.1f}%" + f"{len(vs) / n_all * 100:>9.1f}%")

    # 점검: 분류 규칙이 놓친 GitHub 커밋 모양이 '그 외'에 숨어 있지 않은가
    gh_commits_re = re.compile(GH_PREFIX + r"commits?/[0-9a-fA-F]{7,40}")
    hidden = sum(1 for v in rows[LEFTOVER_KINDS[-1][0]]
                 if any(gh_commits_re.match(u) for m in v["members"] for u in m["ref_urls"]))
    print(f"\n점검: '그 외'에 GitHub 커밋 모양 링크가 있는 취약점 {hidden:,}")
    print("종류별 예시 ID (정렬 앞 2건)")
    for name, _, _ in LEFTOVER_KINDS:
        # 덤프에 실제로 있는 항목 ID 중 GHSA → PYSEC 순으로 고른다 (BIT- 같은 별칭보다 찾아보기 쉽다)
        ids = sorted(next((m["id"] for p in ("GHSA-", "PYSEC-") for m in v["members"] if m["id"].startswith(p)),
                          v["members"][0]["id"]) for v in rows[name])[:2]
        print(f"  {ljust(name, L)} {', '.join(ids)}")


# ---------------------------------------------------------------- 고친 코드까지의 거리 (서비스 규칙 정하기용)

# ① 바로 있음: OSV 기록 어디든 커밋 하나를 가리키는 것이 있다 (설명 길이는 보지 않는다)
GH_COMMIT_ANY_RE = re.compile(r"github\.com/[^/\s]+/[^/\s]+/(?:commit|pull/\d+/commits)/[0-9a-fA-F]{7,40}")
OTHER_COMMIT_RE = re.compile(r"/-/commit/[0-9a-fA-F]{7,40}|/commits?/[0-9a-fA-F]{7,40}")
# ② 한 다리: 열어 보면 커밋이 나올 수 있는 것 (PR·compare, GitHub 밖 MR·Gerrit 리뷰)
HOP_RE = re.compile(GH_PREFIX + r"(?:pull/\d+|compare/)|/-/merge_requests/\d+|/c/.+/\+/\d+")
GH_PR_API_RE = re.compile(r"https?://(?:www\.)?github\.com/([^/\s]+)/([^/\s]+)/(pull|compare)/([^\s#?]+)")
STAGES = ["① 바로 있음 (OSV 기록에 커밋)", "② 한 다리 (PR·compare·MR·리뷰)",
          "③ 커밋 단서 없음, 고친 버전은 있음", "④ 고친 버전 없음"]
N_PR_CHECK = 20


def all_urls(v):
    return [u for m in v["members"] for u in m["ref_urls"]]


def direct_commit_kind(v):
    """① 안의 세부: 커밋이 어디에 적혀 있나. 없으면 None."""
    urls = all_urls(v)
    if any(GH_COMMIT_ANY_RE.search(u) for u in urls):
        return "GitHub 커밋 링크"
    if v["gh_commits"]:
        return "'고친 지점'(GIT 범위) 칸에만"
    if any(OTHER_COMMIT_RE.search(u) and "github.com" not in u.lower() for u in urls):
        return "GitHub 밖 저장소 커밋 링크"
    return None


def reach_stage(v):
    if direct_commit_kind(v):
        return 0
    if any(HOP_RE.search(u) for u in all_urls(v)):
        return 1
    return 2 if has_fixed_version(v) else 3


def print_reach(recent, title):
    n = len(recent)
    stages = Counter(reach_stage(v) for v in recent)
    print(f"{title} — 고유 취약점 {n:,}")
    for i, name in enumerate(STAGES):
        print(f"  {ljust(name, 40)} {pct(stages[i], n)}")
        if i == 0:
            for k, c in Counter(direct_commit_kind(v) for v in recent if reach_stage(v) == 0).most_common():
                print(f"    └ {ljust(k, 36)} {pct(c, n)}")
    return stages


def reach(vulns, meta):
    snap = snapshot_time(meta)
    recent, cutoff = split_recent(vulns, snap)
    print_reach(recent, f"스냅샷 {snap:%Y-%m-%d} · 최근 2년({cutoff:%Y-%m-%d}~)")
    nofix = [v for v in recent if reach_stage(v) == 3]
    age = Counter()
    for v in nofix:
        d = (snap - v["published"]).days
        age["7일 이내" if d <= 7 else "8~30일" if d <= 30 else "31~90일" if d <= 90
            else "91일~1년" if d <= 365 else "1년 넘음"] += 1
    print("\n④ 고친 버전 없음 — 등록 뒤 지난 기간")
    for k in ("7일 이내", "8~30일", "31~90일", "91일~1년", "1년 넘음"):
        print(f"  {ljust(k, 12)} {pct(age[k], len(nofix))}")
    shape = Counter(range_shape(v) for v in nofix)
    print("④ 범위 모양: " + " · ".join(f"{k} {c:,}" for k, c in shape.most_common()))


def range_shape(v):
    keys = [k for rs in v["packages"].values() for r in rs for ev in r.get("events", []) for k in ev]
    return "last_affected(이 버전까지 취약)" if "last_affected" in keys else "introduced만(모든 버전 취약)" if keys else "범위 없음"


def reach_pr(vulns, meta):
    """② 한 다리: 표본 PR·compare를 GitHub API로 열어 실제로 고친 코드(병합된 .py 변경)가 나오는지 본다."""
    recent, _ = split_recent(vulns, snapshot_time(meta))
    hop = sorted((v for v in recent if reach_stage(v) == 1), key=lambda v: min(m["id"] for m in v["members"]))
    gh = [v for v in hop if any(GH_PR_API_RE.match(u) for u in all_urls(v))]
    print(f"② 한 다리 {len(hop):,}건 중 GitHub PR·compare 링크가 있는 것 {len(gh):,} (나머지는 GitHub 밖 MR·리뷰, 표본에서 뺌)")
    sample = random.Random(SEED).sample(gh, min(N_PR_CHECK, len(gh)))
    headers = github_headers()
    result = Counter()
    for v in sample:
        vid = next((m["id"] for m in v["members"] if m["id"].startswith("GHSA-")), v["members"][0]["id"])
        links = list(dict.fromkeys(u for u in all_urls(v) if GH_PR_API_RE.match(u)))[:3]   # 한 취약점에 PR 최대 3개
        best, notes = "받기 실패", []
        for u in links:
            owner, repo, kind, rest = GH_PR_API_RE.match(u).groups()
            if kind == "pull":
                num = rest.split("/")[0]
                r = requests.get(f"https://api.github.com/repos/{owner}/{repo}/pulls/{num}", headers=headers, timeout=30)
                if r.status_code != 200:
                    notes.append(f"pull/{num} {r.status_code}")
                    continue
                pr = r.json()
                files = requests.get(f"https://api.github.com/repos/{owner}/{repo}/pulls/{num}/files?per_page=100",
                                     headers=headers, timeout=30).json()
                py = sum(f["filename"].endswith(".py") for f in files) if isinstance(files, list) else 0
                merged = bool(pr.get("merged_at"))
                notes.append(f"pull/{num} {'병합' if merged else pr.get('state')} 커밋 {pr.get('commits')} .py {py}")
                state = ("병합됨 + .py 변경" if merged and py else "병합됨, .py 변경 없음" if merged
                         else "병합 안 됨(열림·닫힘)")
            else:
                r = requests.get(f"https://api.github.com/repos/{owner}/{repo}/compare/{rest}", headers=headers, timeout=30)
                if r.status_code != 200:
                    notes.append(f"compare {r.status_code}")
                    continue
                py = sum(f["filename"].endswith(".py") for f in r.json().get("files", []))
                notes.append(f"compare 커밋 {r.json().get('total_commits')} .py {py}")
                state = "병합됨 + .py 변경" if py else "병합됨, .py 변경 없음"
            order = ["받기 실패", "병합 안 됨(열림·닫힘)", "병합됨, .py 변경 없음", "병합됨 + .py 변경"]
            best = max(best, state, key=order.index)
        result[best] += 1
        print(f"  {vid:<22} {best:<20} {' | '.join(notes)}")
    print(f"\n표본 {len(sample)}건 결과")
    for k in ("병합됨 + .py 변경", "병합됨, .py 변경 없음", "병합 안 됨(열림·닫힘)", "받기 실패"):
        print(f"  {ljust(k, 24)} {pct(result[k], len(sample))}")
    print(f"  API 잔여 한도 {r.headers.get('X-RateLimit-Remaining')}")


def parse_ver(x):
    """OSV 범위의 버전 글자 → Version. Bitnami 등은 '2.6.0-NA'·'2.6.0-cu124'처럼 꼬리를 붙인다 → 앞의 숫자 버전만 쓴다.
    날짜형('2024-09-25') 등 해석할 수 없으면 None."""
    from packaging.version import InvalidVersion, Version
    for cand in (x, (re.match(r"\d+(?:\.\d+)+", x) or [""])[0]):
        try:
            return Version(cand)
        except InvalidVersion:
            pass
    return None


def pypi_releases(name):
    """PyPI 공개 릴리스 → (이름, {Version: {"time": 처음 올라온 시각, "sdist": 소스 묶음 있음}}). 소스는 받지 않는다.
    철회(yanked) 파일만 있는 릴리스는 뺀다. 패키지가 없으면 (이름, None)."""
    from packaging.version import InvalidVersion, Version
    r = requests.get(f"https://pypi.org/pypi/{name}/json", timeout=60)
    if r.status_code != 200:
        return name, None
    out = {}
    for ver, files in r.json().get("releases", {}).items():
        files = [f for f in files if not f.get("yanked")]
        if not files:
            continue
        try:
            out[Version(ver)] = {"time": min(parse_time(f["upload_time_iso_8601"]) for f in files),
                                 "sdist": any(f.get("packagetype") == "sdist" for f in files)}
        except InvalidVersion:
            pass
    return name, out


def fetch_releases(pkgs):
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(4) as ex:   # PyPI에 부담을 주지 않게 동시 4개만
        return dict(ex.map(pypi_releases, sorted(pkgs)))


def nofix_state(v, rel):
    """④ 한 건: PyPI에 '이 버전까지 취약'보다 새 버전이 나왔는가. (상태, 마지막 취약 버전, 그 다음 새 버전)"""
    state = None
    for name, ranges in v["packages"].items():
        lasts = [ev["last_affected"] for r in ranges for ev in r.get("events", []) if "last_affected" in ev]
        parsed = [p for p in map(parse_ver, lasts) if p]
        if rel.get(name) is None:
            s = ("PyPI에 패키지 없음(조회 실패)", None, None)
        elif not lasts:
            s = ("범위가 '모든 버전 취약'이라 비교 불가", None, None)
        elif not parsed:
            s = ("범위 버전 해석 실패 (날짜형 등)", None, None)
        else:
            last = max(parsed)
            newer = sorted(ver for ver in rel[name] if ver > last and not ver.is_prerelease)
            if not newer:
                s = ("새 버전 없음 (고친 릴리스가 아직 없음)", last, None)
            # 등록 전/뒤는 '새 버전 중 가장 먼저 올라온 것' 기준(옛 가지 백포트가 늦게 올라오는 경우가 있다). 짝은 바로 다음 버전
            elif min(rel[name][ver]["time"] for ver in newer) > v["published"]:
                s = ("등록 뒤 새 버전 나옴 (고쳤는지 모름, OSV 미갱신 후보)", last, newer[0])
            else:
                s = ("등록 전에 이미 새 버전 있음 (기록상 새 버전은 취약 범위 밖)", last, newer[0])
        state = state or (name,) + s   # 패키지가 여럿이면 첫 패키지 기준 (④ 대부분은 패키지 하나)
    return state


def reach_nofix(vulns, meta):
    """④ 고친 버전 없음: PyPI에 '이 버전까지 취약'보다 새 버전이 나왔는지 본다. 소스는 받지 않는다."""
    recent, _ = split_recent(vulns, snapshot_time(meta))
    nofix = [v for v in recent if reach_stage(v) == 3]
    pkgs = {p for v in nofix for p in v["packages"]}
    print(f"④ 고친 버전 없음 {len(nofix):,}건 · 패키지 {len(pkgs):,}개 PyPI 조회 (동시 4개)")
    rel = fetch_releases(pkgs)
    result, examples = Counter(), {}
    for v in nofix:
        state = nofix_state(v, rel)[1]
        result[state] += 1
        examples.setdefault(state, vuln_id(v))
    for k, c in result.most_common():
        print(f"  {ljust(k, 56)} {pct(c, len(nofix))}  예: {examples[k]}")
    print(f"  (참고) 패키지가 둘 이상인 취약점 {sum(len(v['packages']) > 1 for v in nofix):,}")


def vuln_id(v):
    return next((m["id"] for m in v["members"] if m["id"].startswith("GHSA-")), v["members"][0]["id"])


PAIR_ORDER = ["PyPI에 패키지 없음", "버전 해석 실패", "고친 버전이 PyPI에 없음", "고치기 전 릴리스가 PyPI에 없음",
              "두 버전 있음 (한쪽 이상 wheel만)", "두 버전 있음 (둘 다 sdist)"]


def pair_state(rel, before_max, after):
    """'after 바로 앞 릴리스(before_max 이하)'와 after가 PyPI에 있는가."""
    if rel is None:
        return PAIR_ORDER[0]
    if after is None:
        return PAIR_ORDER[1]
    if after not in rel:
        return PAIR_ORDER[2]
    before = [ver for ver in rel if ver < after and (before_max is None or ver <= before_max)]
    if not before:
        return PAIR_ORDER[3]
    b = max(before)
    return PAIR_ORDER[5] if rel[b]["sdist"] and rel[after]["sdist"] else PAIR_ORDER[4]


def reach_pypi(vulns, meta):
    """③(고친 버전 있음)과 ④ 중 새 버전이 나온 것: 고치기 전·후 두 버전이 PyPI에 실제로 올라와 있는가.
    두 버전 소스 비교를 서비스에 넣을 때의 실제 적용 범위. 소스는 받지 않고 릴리스 목록만 본다."""
    recent, _ = split_recent(vulns, snapshot_time(meta))
    s3 = [v for v in recent if reach_stage(v) == 2]
    s4 = [v for v in recent if reach_stage(v) == 3]
    pkgs = {p for v in s3 + s4 for p in v["packages"]}
    print(f"③ {len(s3):,}건 + ④ {len(s4):,}건 · 패키지 {len(pkgs):,}개 PyPI 조회 (동시 4개)")
    rel = fetch_releases(pkgs)

    res3, ex3 = Counter(), {}
    for v in s3:
        best = PAIR_ORDER[0]
        for name, ranges in v["packages"].items():
            for r in ranges:
                for ev in r.get("events", []):
                    if "fixed" in ev:   # 고친 버전마다 '바로 앞 릴리스 → 고친 버전' 한 쌍. 하나라도 되면 된다
                        st = pair_state(rel.get(name), None, parse_ver(ev["fixed"]))
                        best = max(best, st, key=PAIR_ORDER.index)
        res3[best] += 1
        ex3.setdefault(best, vuln_id(v))
    print(f"\n③ 커밋 단서 없음, 고친 버전 있음 {len(s3):,}건 — '고친 버전'과 '그 바로 앞 릴리스'")
    for k in reversed(PAIR_ORDER):
        print(f"  {ljust(k, 36)} {pct(res3[k], len(s3))}  예: {ex3.get(k, '-')}")

    res4, ex4, n4 = Counter(), {}, 0
    for v in s4:
        name, state, last, nxt = nofix_state(v, rel)
        if nxt is None:
            continue
        n4 += 1
        st = pair_state(rel.get(name), last, nxt)
        res4[("등록 전" if "등록 전" in state else "등록 뒤", st)] += 1
        ex4.setdefault(st, vuln_id(v))
    print(f"\n④ 중 새 버전이 나온 {n4:,}건 — '마지막 취약 버전(이하 최신 릴리스)'과 '그 다음 새 버전'")
    for k in reversed(PAIR_ORDER):
        tot = sum(c for (_, st), c in res4.items() if st == k)
        detail = " · ".join(f"{s} {c}" for (s, st), c in sorted(res4.items()) if st == k)
        print(f"  {ljust(k, 36)} {pct(tot, n4)}  ({detail})  예: {ex4.get(k, '-')}")


def reach_new(vulns, meta):
    """10/08 최근 2년 취약점이 최신 덤프에서는 어느 단계인가. 새 덤프는 날짜를 붙인 다른 파일로 받는다."""
    today = dt.datetime.now(KST).strftime("%Y%m%d")
    new_zip, new_meta = RAW_DIR / f"PyPI_all_{today}.zip", RAW_DIR / f"PyPI_all_{today}.meta.json"
    meta2 = download(new_zip, new_meta)
    snap2 = snapshot_time(meta2)
    print(f"새 스냅샷 {snap2:%Y-%m-%d %H:%M} KST ({new_zip.name})")
    _, vulns2 = load(meta2, new_zip)
    by_id = {i: v for v in vulns2 for i in v["ids"]}

    recent, _ = split_recent(vulns, snapshot_time(meta))
    moves = Counter()
    for v in recent:
        v2 = next((by_id[i] for i in v["ids"] if i in by_id), None)
        moves[(reach_stage(v), reach_stage(v2) if v2 else None)] += 1
    print(f"\n10/08 최근 2년 {len(recent):,}건이 새 스냅샷에서 어느 단계인가 (행: 10/08, 열: 새 스냅샷)")
    heads = ["①", "②", "③", "④", "빠짐"]
    print(ljust("", 10) + "".join(rjust(h, 8) for h in heads))
    for i in range(4):
        row = [moves[(i, j)] for j in range(4)] + [moves[(i, None)]]
        print(ljust(STAGES[i][:1], 10) + "".join(f"{c:>8,}" for c in row))
    print("  (빠짐: 새 덤프에서 철회됐거나 악성으로 바뀌어 분석 대상에서 빠진 것)")
    recent2, cutoff2 = split_recent(vulns2, snap2)
    print()
    print_reach(recent2, f"(참고) 새 스냅샷 기준 최근 2년({cutoff2:%Y-%m-%d}~)")


def peek(n):
    """본 집계 전에 원본 JSON을 몇 개 그대로 본다. PYSEC·GHSA·MAL에서 하나씩."""
    with zipfile.ZipFile(ZIP_PATH) as zf:
        names = [x for x in zf.namelist() if x.endswith(".json")]
        print(f"zip 안 JSON 파일 {len(names):,}개 · 접두어 {dict(Counter(x.split('-')[0] for x in names))}")
        picks = []
        for pre in ("PYSEC-", "GHSA-", "MAL-"):
            hit = next((x for x in sorted(names, reverse=True) if x.startswith(pre)), None)
            if hit:
                picks.append(hit)
        for name in picks[:n]:
            rec = json.loads(zf.read(name))
            if len(rec.get("details", "")) > 300:
                rec["details"] = rec["details"][:300] + " …(생략)"
            for aff in rec.get("affected", []):
                # 버전 나열은 수백 줄이 되므로 개수만 보인다
                if "versions" in aff:
                    aff["versions"] = f"…({len(aff['versions'])}개 생략)"
            print(f"\n===== {name}")
            print(json.dumps(rec, ensure_ascii=False, indent=2))


# ---------------------------------------------------------------- 정답 후보

def ranges_text(ranges):
    """ECOSYSTEM range 이벤트를 '>=1.0, <1.2' 형태로 읽기 좋게 바꾼다."""
    parts = []
    for rng in ranges:
        lo, segs = None, []
        for ev in rng.get("events", []):
            if "introduced" in ev:
                lo = ev["introduced"]
            elif "fixed" in ev or "last_affected" in ev:
                hi = f"<{ev['fixed']}" if "fixed" in ev else f"<={ev['last_affected']}"
                segs.append(hi if lo in (None, "0") else f">={lo}, {hi}")
                lo = None
        if lo is not None:
            segs.append("전체" if lo == "0" else f">={lo}")
        parts.extend(segs)
    return " | ".join(dict.fromkeys(parts))


def pick_candidates(vulns, meta):
    """최근 2년 분석 가능 후보에서 패키지가 겹치지 않게 20건. 시드 고정.

    WEB 타입 GitHub 커밋도 근거로 인정한 풀에서 뽑는다(docs/decisions.md D-003).
    평가 세트가 서비스가 실제로 받을 입력과 같아야 정확도 수치가 의미를 가진다.
    """
    recent, _ = split_recent(vulns, snapshot_time(meta))
    pool = sorted((v for v in recent if with_web(v) and len(v["packages"]) == 1),
                  key=lambda v: min(v["ids"]))
    random.Random(SEED).shuffle(pool)
    picked, used = [], set()
    for v in pool:
        pkg = next(iter(v["packages"]))
        if pkg not in used:
            used.add(pkg)
            picked.append(v)
        if len(picked) == N_CANDIDATES:
            break
    return picked


def candidate_row(v):
    ids = sorted(m["id"] for m in v["members"])
    osv_id = next((i for i in ids if i.startswith("PYSEC-")), None) or \
        next((i for i in ids if i.startswith("GHSA-")), ids[0])
    pkg, ranges = next(iter(v["packages"].items()))
    return {
        "osv_id": osv_id,
        "cve_alias": ";".join(sorted(i for i in v["ids"] if i.startswith("CVE-"))),
        "package_name": pkg,
        "affected_range": ranges_text(ranges),
        # "출처 URL; 출처 URL" — 출처는 FIX / GIT / WEB
        "fix_commit_url": "; ".join(f"{label} {url}" for label, url in v["labeled_commits"]),
        "details_summary": " ".join(v["details"].split())[:200],
        # 아래 세 칸은 사람이 채운다. 스크립트가 추측해 채우면 정답으로서 의미가 없다
        "my_answer_function": "",
        "my_answer_condition": "",
        "note": "",
    }


def write_candidates(rows):
    if CANDIDATES_PATH.exists():
        print(f"{CANDIDATES_PATH.relative_to(ROOT)} 가 이미 있어 덮어쓰지 않는다 (사람이 채운 정답 보호)")
        return
    CANDIDATES_PATH.parent.mkdir(exist_ok=True)
    # utf-8-sig: 엑셀에서 열어 한글을 채워도 깨지지 않게
    with open(CANDIDATES_PATH, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(f"{CANDIDATES_PATH.relative_to(ROOT)} 생성 — {len(rows)}건, 정답 칸은 비어 있음")


def github_headers():
    """GITHUB_TOKEN이 있으면 인증 헤더를 붙인다. 한도가 시간당 60회 → 5,000회로 늘어난다.

    토큰은 환경변수 또는 저장소 루트의 .env(git 제외)에서 읽는다.
    공개 저장소의 커밋만 읽으므로 권한 없는 읽기 전용 토큰이면 충분하다.
    토큰 값은 어디에도 출력하지 않는다.
    """
    token = os.environ.get("GITHUB_TOKEN")
    if not token and ENV_PATH.exists():
        for line in ENV_PATH.read_text(encoding="utf-8").splitlines():
            key, _, value = line.partition("=")
            if key.strip() == "GITHUB_TOKEN":
                token = value.strip().strip('"').strip("'")
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def check_diffs(rows):
    """커밋 URL 형태만으로는 부족하다. 실제로 diff를 받을 수 있는지 GitHub API로 확인한다."""
    headers = github_headers()
    auth = "인증" if "Authorization" in headers else "비인증"
    print(f"\ndiff 실수신 확인 (후보 앞 {N_DIFF_CHECK}건, {auth} GitHub API)")
    ok = 0
    for row in rows[:N_DIFF_CHECK]:
        label, url = row["fix_commit_url"].split("; ")[0].split(" ", 1)
        owner, repo, sha = GH_COMMIT_RE.match(url).groups()
        api = f"https://api.github.com/repos/{owner}/{repo}/commits/{sha}"
        r = requests.get(api, headers=headers, timeout=30)
        moved = " (이동됨)" if r.history else ""
        if r.status_code == 200:
            files = r.json().get("files", [])
            py = sum(f["filename"].endswith(".py") for f in files)
            ok += 1
            result = f"200{moved}  파일 {len(files):>3}개 중 .py {py:>3}개"
        else:
            result = f"{r.status_code}{moved}  받지 못함"
        print(f"  {row['osv_id']:<20} {row['package_name'][:16]:<16} {label}  {result}")
    left = r.headers.get("X-RateLimit-Remaining")
    print(f"  성공 {ok}/{N_DIFF_CHECK} · API 잔여 한도 {left}")
    return ok


# ----------------------------------------------------------------

def main():
    # 콘솔이 cp949여도 출력이 깨지지 않게
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--peek", type=int, metavar="N", help="원본 JSON N개 출력 (스키마 확인)")
    ap.add_argument("--keys", action="store_true", help="자유 필드 키 분포")
    ap.add_argument("--candidates", action="store_true", help="eval/candidates.csv 생성 + diff 확인")
    ap.add_argument("--web-check", action="store_true", help="WEB 타입 커밋이 수정 커밋인지 대조")
    ap.add_argument("--leftover", action="store_true", help="후보에 못 든 최근 2년 취약점의 링크 종류별 집계")
    ap.add_argument("--reach", action="store_true", help="최근 2년 취약점을 고친 코드까지의 거리(①~④)로 집계")
    ap.add_argument("--reach-pr", action="store_true", help="② 표본 PR·compare를 GitHub API로 확인 (네트워크)")
    ap.add_argument("--reach-nofix", action="store_true", help="④를 PyPI 최신 버전과 비교 (네트워크)")
    ap.add_argument("--reach-pypi", action="store_true", help="③·④ 고치기 전·후 두 버전이 PyPI에 있는지 (네트워크)")
    ap.add_argument("--reach-new", action="store_true", help="최신 덤프를 따로 받아 10/08 이후 단계 변화 비교 (네트워크)")
    args = ap.parse_args()

    meta = download()
    if args.peek:
        peek(args.peek)
    elif args.keys:
        print_keys()
    else:
        stats, vulns = load(meta)
        if args.web_check:
            web_check(vulns, meta)
        elif args.leftover:
            leftover(vulns, meta)
        elif args.reach:
            reach(vulns, meta)
        elif args.reach_pr:
            reach_pr(vulns, meta)
        elif args.reach_nofix:
            reach_nofix(vulns, meta)
        elif args.reach_pypi:
            reach_pypi(vulns, meta)
        elif args.reach_new:
            reach_new(vulns, meta)
        elif args.candidates:
            rows = [candidate_row(v) for v in pick_candidates(vulns, meta)]
            write_candidates(rows)
            ok = check_diffs(rows)
            recent, _ = split_recent(vulns, snapshot_time(meta))
            # 성공 8건 미만이면 후보 비율 × 성공률로 판정한다 (docs/현황.md 판정 기준)
            factor = ok / N_DIFF_CHECK if ok < 8 else 1.0
            note = "보정 적용" if ok < 8 else f"보정 불필요 (성공 {ok}/{N_DIFF_CHECK} ≥ 8)"
            for label, key in (("FIX+GIT(원래 기준)", lambda v: v["candidate"]), ("WEB 포함(D-003)", with_web)):
                rate = sum(key(v) for v in recent) / len(recent) * 100 * factor
                print(f"{note} · {label} 후보 비율 {rate:.1f}% → {verdict(rate)}")
        else:
            print_summary(meta, stats, vulns)


if __name__ == "__main__":
    main()
