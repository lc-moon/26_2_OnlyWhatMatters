"""OSV PyPI 덤프를 패키지 이름별로 정리한다.

덤프는 `python scripts/analyze_osv.py`가 data/raw/에 받아 둔 것을 쓴다(오프라인, 같은 스냅샷이면 항상 같은 결과).
- 일반 취약점: 이름 → 항목 목록. 철회(withdrawn)는 뺀다
- 악성 패키지(MAL-): 이름 → 항목 목록. 함수 분석 대상이 아니라 "즉시 제거" 경고용으로 따로 둔다
"""

import json
import zipfile
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
from pathlib import Path

from .deps import normalize

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ZIP = ROOT / "data" / "raw" / "PyPI_all.zip"            # 10/08 기준 스냅샷(현황 수치의 근거, 덮어쓰지 않음)
DEFAULT_META = ROOT / "data" / "raw" / "PyPI_all.meta.json"
CURRENT_ZIP = ROOT / "data" / "raw" / "PyPI_current.zip"        # 하루 갱신(scripts/daily_update.py)이 받은 최신 덤프
CURRENT_META = ROOT / "data" / "raw" / "PyPI_current.meta.json"


@dataclass
class OsvDB:
    vulns: dict = field(default_factory=dict)      # 이름 → [항목]
    malicious: dict = field(default_factory=dict)  # 이름 → [MAL 항목]
    snapshot: str = "알 수 없음"


def load(zip_path=None, meta_path=None, only=None):
    """덤프를 읽는다. only(이름 집합)를 주면 그 패키지 항목만 남겨 메모리를 아낀다.
    경로를 안 주면 하루 갱신이 받은 최신 덤프를, 없으면 기준 스냅샷을 쓴다."""
    if zip_path is None:
        zip_path, meta_path = (CURRENT_ZIP, CURRENT_META) if CURRENT_ZIP.exists() else (DEFAULT_ZIP, DEFAULT_META)
    meta_path = meta_path or DEFAULT_META
    if not Path(zip_path).exists():
        raise FileNotFoundError(f"OSV 덤프가 없습니다: {zip_path}\n먼저 `python scripts/analyze_osv.py --peek 1`로 내려받으세요.")
    db = OsvDB()
    if Path(meta_path).exists():
        meta = json.loads(Path(meta_path).read_text(encoding="utf-8"))
        db.snapshot = parsedate_to_datetime(meta["last_modified"]).astimezone().strftime("%Y-%m-%d %H:%M")
    with zipfile.ZipFile(zip_path) as zf:
        for name in zf.namelist():
            if not name.endswith(".json"):
                continue
            rec = json.loads(zf.read(name))
            if "withdrawn" in rec:
                continue
            target = db.malicious if rec["id"].startswith("MAL-") else db.vulns
            for pkg in {normalize(a["package"]["name"]) for a in rec.get("affected", [])
                        if a.get("package", {}).get("ecosystem") == "PyPI"}:
                if only is None or pkg in only:
                    target.setdefault(pkg, []).append(rec)
    return db


def group_ids(entries):
    """같은 취약점의 여러 ID(PYSEC·GHSA·CVE)를 aliases로 묶는다. 묶음마다 대표 항목 하나를 남긴다.

    aliases는 "같은 취약점"이고 대칭·추이적이다(OSV 스키마). 연결된 ID 덩어리를 찾는 문제라 union-find로 푼다.
    """
    parent = {}

    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for e in entries:
        for a in e.get("aliases", []):
            parent[find(e["id"])] = find(a)
    groups = {}
    for e in entries:
        groups.setdefault(find(e["id"]), []).append(e)
    out = []
    for members in groups.values():
        ids = sorted({m["id"] for m in members} | {a for m in members for a in m.get("aliases", [])})
        # 대표 ID: GHSA → PYSEC → 그 외 순서 (GHSA가 사람이 읽기 좋은 요약을 주는 경우가 많다)
        rep = next((m for p in ("GHSA-", "PYSEC-") for m in members if m["id"].startswith(p)), members[0])
        out.append((rep, ids, members))
    return out
