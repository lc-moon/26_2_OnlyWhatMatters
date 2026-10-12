"""정답 작성 도우미 — 후보마다 details 전문과 수정 커밋의 diff(문서 파일 제외)를 한 파일로 모은다.

    py scripts/review_candidates.py          eval/candidates.csv 20건 전부
    py scripts/review_candidates.py 1 3 5    1·3·5번만 (CSV 행 순서, 1부터)

결과: data/review/NN_패키지.md (git 제외, 언제든 다시 만들 수 있다)
정답은 사람이 이 파일을 읽고 eval/candidates.csv에 직접 채운다. 이 스크립트는 CSV를 읽기만 한다.
"""

import csv
import json
import sys
import zipfile

import requests

from analyze_osv import CANDIDATES_PATH, GH_COMMIT_RE, ROOT, ZIP_PATH, github_headers

REVIEW_DIR = ROOT / "data" / "review"
MAX_COMMITS = 3        # 한 후보에 커밋이 많아도 앞의 3개만 (API 한도 보호)
MAX_PATCH_LINES = 300  # 파일 하나의 diff가 너무 길면 자른다
# 문서 파일만 요약 한 줄로 줄인다. 수정 본체가 .py 밖(템플릿 .html, Cython .pyx, C 확장 등)에 있는 경우가 있어
# 나머지는 모두 보여준다 — memray(14번)는 실제 수정이 HTML 템플릿 한 줄이었다
DOC_SUFFIXES = (".md", ".mdx", ".rst", ".txt")


def details_of(osv_id):
    """덤프에서 details 전문을 꺼낸다. CSV에는 앞 200자만 있다."""
    with zipfile.ZipFile(ZIP_PATH) as zf:
        rec = json.loads(zf.read(f"{osv_id}.json"))
    return rec.get("summary", ""), rec.get("details", "")


def commit_diff(url, headers):
    owner, repo, sha = GH_COMMIT_RE.match(url).groups()
    r = requests.get(f"https://api.github.com/repos/{owner}/{repo}/commits/{sha}", headers=headers, timeout=30)
    if r.status_code != 200:
        return f"_받지 못함: HTTP {r.status_code}_\n"
    data = r.json()
    out = [f"커밋 메시지:\n```\n{data['commit']['message'].strip()}\n```\n"]
    for f in data.get("files", []):
        # 문서(변경 내역·설명)만 생략한다. 테스트 파일도 취약 조건을 보여주므로 남긴다
        if f["filename"].lower().endswith(DOC_SUFFIXES):
            out.append(f"- (문서, 생략) `{f['filename']}` +{f['additions']} -{f['deletions']}\n")
            continue
        patch = (f.get("patch") or "(diff 없음 — 바이너리이거나 너무 큼)").splitlines()
        if len(patch) > MAX_PATCH_LINES:
            patch = patch[:MAX_PATCH_LINES] + [f"... ({len(patch) - MAX_PATCH_LINES}줄 생략)"]
        mark = "" if f["filename"].endswith(".py") else " ⚠ .py 아님"
        out.append(f"#### `{f['filename']}` +{f['additions']} -{f['deletions']}{mark}\n```diff\n" + "\n".join(patch) + "\n```\n")
    return "\n".join(out)


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    with open(CANDIDATES_PATH, encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    picks = [int(a) for a in sys.argv[1:]] or range(1, len(rows) + 1)
    headers = github_headers()
    REVIEW_DIR.mkdir(parents=True, exist_ok=True)

    for n in picks:
        row = rows[n - 1]
        summary, details = details_of(row["osv_id"])
        commits = [c.split(" ", 1) for c in row["fix_commit_url"].split("; ")][:MAX_COMMITS]
        parts = [
            f"# {n:02d}. {row['package_name']} — {row['osv_id']} ({row['cve_alias'] or 'CVE 없음'})\n",
            f"- 영향 버전: `{row['affected_range']}`",
            f"- 요약: {summary}\n",
            "## details 전문\n", details.strip() + "\n",
            "## 수정 커밋\n",
        ]
        for label, url in commits:
            parts.append(f"### [{label}] {url}\n")
            parts.append(commit_diff(url, headers))
        path = REVIEW_DIR / f"{n:02d}_{row['package_name']}.md"
        path.write_text("\n".join(parts), encoding="utf-8")
        print(f"{n:02d} {row['package_name']:<24} 커밋 {len(commits)}개 → {path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
