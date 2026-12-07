"""분석 엔진 연결 — CLI(`onlywhatmatters/__main__.py`)의 analyze·judge_code를 그대로 불러 쓴다.

새로 짜는 것은 없다. 엔진이 읽는 데이터 위치만 설정의 폴더로 돌리고, 결과를 화면용 JSON으로 옮겨 담는다.
JSON에는 판정·파일 경로·줄 번호·라이브러리 이름·공개 권고문 요약만 담는다(사용자 소스 줄은 담지 않는다).
"""

import hashlib
import json

from onlywhatmatters import __main__ as cli
from onlywhatmatters import osvdb, usercode

from . import config

# 엔진이 읽는 OSV 덤프 위치를 설정 폴더로 돌린다(osvdb.load는 부를 때 이 값을 읽는다)
osvdb.CURRENT_ZIP = config.DATA_DIR / "raw" / "PyPI_current.zip"
osvdb.CURRENT_META = config.DATA_DIR / "raw" / "PyPI_current.meta.json"
osvdb.DEFAULT_ZIP = config.DATA_DIR / "raw" / "PyPI_all.zip"
osvdb.DEFAULT_META = config.DATA_DIR / "raw" / "PyPI_all.meta.json"

PENDING = "분석 중"   # 버전 대조만 끝나고 함수 분석을 기다리는 상태


def data_fingerprint():
    """새 취약점이 들어왔는지 알아보는 지문: 쓰는 OSV 덤프의 시각 + DB 항목 파일 목록."""
    h = hashlib.sha256()
    meta = osvdb.CURRENT_META if osvdb.CURRENT_ZIP.exists() else osvdb.DEFAULT_META
    if meta.exists():
        h.update(meta.read_bytes())
    if config.RECORDS_DIR.is_dir():
        for p in sorted(config.RECORDS_DIR.glob("*.json.gz")):
            h.update(f"{p.name}:{p.stat().st_size}:{p.stat().st_mtime_ns}".encode())
    return h.hexdigest()[:16]


def version_stage(root):
    """1단계: 의존성 읽기 → OSV 대조(버전만). 함수 분석 전이라 등급은 '분석 중'."""
    dependencies, files, malicious, vulnerable, unknown, snapshot, upgrade, ranged, clear = cli.analyze(root)
    by_pkg = {}
    for d, rep, ids, fix in vulnerable:
        pkg = by_pkg.setdefault(d.name, {"name": d.name, "version": d.version, "source": d.source,
                                         "upgrade": str(upgrade[d.name]) if d.name in upgrade else None,
                                         "vulns": []})
        summary = (rep.get("summary") or rep.get("details", "")).strip().splitlines()
        pkg["vulns"].append({
            "id": rep["id"], "ids": sorted(ids),
            "cve": next((i for i in ids if i.startswith("CVE-")), ""),
            "summary": summary[0][:200] if summary else "",
            "fix": str(fix) if fix else None,
            "grade": PENDING, "hits": [], "floors": [], "condition": "",
        })
    result = {
        "snapshot": snapshot,
        "files": files,
        "package_count": len(dependencies),
        # 확인한 라이브러리 전체(이름·버전·어느 파일) — 문제가 없는 저장소도 "무엇을 검사했는지" 보여 주려고
        "deps": sorted(({"name": d.name, "version": d.version, "source": d.source}
                        for d in {d.name: d for d in dependencies}.values()), key=lambda x: x["name"]),
        "pinned_count": sum(d.version is not None for d in dependencies),
        "packages": list(by_pkg.values()),
        "malicious": [{"name": d.name, "version": d.version, "id": rec["id"], "exact": exact, "source": d.source}
                      for d, rec, exact in malicious],
        "ranged": [{"name": d.name, "specifier": d.specifier, "hit": hit, "unsure": unsure,
                    "hint": cli.floor_hint(d, floor), "source": d.source} for d, hit, unsure, floor in ranged],
        "clear": [{"name": d.name, "specifier": d.specifier, "source": d.source} for d in clear],
        "unknown": [{"name": d.name, "count": n, "note": d.note, "source": d.source} for d, n in unknown],
        "lock_needed": False,
        "lock_help": cli.LOCK_HELP,
    }
    return result, (dependencies, vulnerable)


def code_stage(root, result, state):
    """2단계: 사용자 코드 판정(ast) — CLI의 judge_code를 그대로 부르고 결과를 채운다."""
    dependencies, vulnerable = state
    verdicts = cli.judge_code(root, vulnerable, dependencies, records_dir=config.RECORDS_DIR)
    for pkg in result["packages"]:
        for v in pkg["vulns"]:
            r = verdicts[(pkg["name"], v["id"])]
            v["grade"] = r.grade
            v["hits"] = [{"path": h.path, "line": h.line, "grade": h.grade, "reason": h.reason} for h in r.hits]
            v["floors"] = list(r.floors)
            v["missing"] = any(f.startswith("DB 항목 없음") for f in r.floors)   # 취약 함수 정보가 아직 없는 취약점
            v["condition"] = r.condition if r.grade != usercode.SAFE else ""
    result["lock_needed"] = cli.needs_lock(verdicts)
    return result


def now_keys(result):
    """즉시 조치인 (패키지, 취약점 ID) 목록 — 지난 결과와 비교해 새로 즉시 조치가 된 것만 알린다."""
    return sorted(f"{p['name']}|{v['id']}" for p in result.get("packages", []) for v in p["vulns"]
                  if v["grade"] == usercode.NOW)


def dumps(result):
    return json.dumps(result, ensure_ascii=False)
