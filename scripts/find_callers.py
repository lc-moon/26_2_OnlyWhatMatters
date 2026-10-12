"""정답 작성 5단계 도우미 — 수정 커밋 시점의 패키지 소스 전체에서 이름이 쓰인 곳을 찾는다.

    py scripts/find_callers.py 저장소 커밋 패키지폴더 이름1 [이름2 ...]
    예) py scripts/find_callers.py pallets/werkzeug 8d77320 src/werkzeug safe_join send_from_directory

힌트(details·테스트)만 따라가면 진입점을 놓친다. 그래서 패키지 폴더 아래 .py를 전부 받아
이름이 나오는 줄(호출·등록·상속·import)을 모두 보여준다. 테스트 폴더와 주석 줄은 뺀다.
판단은 사람이 한다 — 이 스크립트는 후보 위치만 찾는다.
"""

import re
import sys

import requests

from analyze_osv import github_headers


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if len(sys.argv) < 5:
        sys.exit(__doc__)
    repo, sha, pkgdir, *names = sys.argv[1:]
    headers = github_headers()

    # 커밋 시점의 파일 목록 (API 1회)
    r = requests.get(f"https://api.github.com/repos/{repo}/git/trees/{sha}?recursive=1", headers=headers, timeout=60)
    r.raise_for_status()
    files = [t["path"] for t in r.json()["tree"]
             if t["path"].startswith(pkgdir + "/") and t["path"].endswith(".py") and "/test" not in t["path"]]
    print(f"[{repo}@{sha[:7]}] {pkgdir}/ 아래 .py {len(files)}개에서 검색: {', '.join(names)}")

    # 이름이 단어 단위로 나오는 줄 (safe_join은 찾되 safe_join_x는 안 찾음)
    pattern = re.compile(r"\b(" + "|".join(map(re.escape, names)) + r")\b")
    for path in files:
        src = requests.get(f"https://raw.githubusercontent.com/{repo}/{sha}/{path}", timeout=60).text
        for i, line in enumerate(src.splitlines(), 1):
            if pattern.search(line) and not line.lstrip().startswith("#"):
                print(f"  {path[len(pkgdir) + 1:]}:{i}: {line.strip()[:110]}")


if __name__ == "__main__":
    main()
