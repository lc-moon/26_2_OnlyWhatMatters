"""모의고사 판정을 다른 회사 LLM(Google Gemini)으로 한 번 더 한다 — Claude 판정자와 독립인 두 번째 판정(평가용 도구).

판정자에게는 공개 오픈소스의 수정 커밋 diff·시험 코드·고치기 전 소스만 준다. Claude의 판정과 엔진의 결론은 주지 않는다.
판정자는 읽기 전용 도구(파일 읽기·검색)로 내려받아 둔 소스만 볼 수 있다. 어떤 코드도 실행하지 않는다.
봉인 자료는 쓰지 않는다(모의고사 판정 대상만).

  python scripts/judge_gemini.py items              # 판정 대상과 Claude 판정을 모아 보여 준다
  python scripts/judge_gemini.py run [항목번호…] [--model 이름]   # Gemini 판정(이미 한 항목은 건너뜀)
  python scripts/judge_gemini.py compare [--model 이름]            # Claude 판정과 비교, 갈린 것 목록

결과는 모델마다 따로 저장한다(judgments_모델이름.json) — 판정자가 섞이지 않게.

키는 환경 변수 GEMINI_API_KEY(없으면 Windows 사용자 환경 변수 저장소)에서 읽고 출력하지 않는다.
"""
import ast
import json
import os
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mock_exam as mx                       # noqa: E402
from analyze_osv import github_headers       # noqa: E402

WORK = mx.WORK
MODEL = "gemini-3.6-flash"   # 12/1 무료 등급에서 4-hydrogen·3.8-flash는 혼잡(503)으로 막혀 응답하는 것 중 가장 새 모델


def _out():
    """모델별 결과 파일"""
    return WORK / f"judgments_{MODEL}.json"
FILE_CAP = 60_000          # 처음 묶음에 넣는 파일 하나의 최대 글자 수(넘으면 관련 부분만)
PATCH_CAP = 20_000         # 파일 하나의 diff 최대 글자 수

NAME_PROMPT = """당신은 파이썬 보안·버그 분석 판정자입니다. 아래는 공개 오픈소스 프로젝트의 수정 커밋과, 그 수정과 함께 들어간 시험 코드입니다.

판정할 이름: `{name}`
이 이름은 {role}

질문: **고치기 전 버전에서 `{name}`을(를) 부르거나 사용하면, 이 커밋이 고친 코드(diff에서 지우거나 바꾼 줄이 있던 정의, 또는 줄이 추가된 정의)가 실행되는가?**
- 클래스면 객체를 만들 때(생성자·검증·특수 메서드), 함수면 호출할 때 실행되는 코드를 따라가 보세요. 부모 클래스·호출하는 함수를 따라가야 하면 도구로 소스를 읽으세요.
- 시험이 이 이름을 입력·기대값 만들기, 준비, 결과 확인(단언)에만 쓰고, 이 이름을 불러도 고친 코드가 실행되지 않으면 그것은 "정답 쪽 잡음"입니다.

분류(셋 중 하나):
- "진짜 누락": 이 이름을 쓰면 고친 코드가 실행된다(정적 분석 도구가 이 이름을 '영향 받음'으로 내야 한다)
- "정답 쪽 잡음": 이 이름을 써도 고친 코드는 실행되지 않는다
- "범위 밖": 파이썬 밖 코드(C·Cython)만 고쳤거나, 자료가 부족해 판단할 수 없다

반드시 소스에서 근거를 찾아 `파일:줄`로 적으세요(고치기 전 소스는 old, 고친 후 소스는 new). 추측이면 추측이라고 쓰세요.
마지막에 아래 JSON 하나만 출력하세요(코드 블록 없이):
{{"판정": "진짜 누락|정답 쪽 잡음|범위 밖", "이유": "한국어 2~4문장", "근거": ["old:경로:줄", "..."]}}

=== 프로젝트 {repo}, 수정 커밋 {sha} (고치기 전 = 부모 {parent}) ===
커밋 메시지:
{message}

=== 바뀐 파일 목록 ===
{files}

=== diff ===
{patches}

=== 시험 코드 ===
{tests}

=== `{name}`의 정의(고치기 전 소스) ===
{definition}
"""

NOSEED_PROMPT = """당신은 파이썬 정적 분석 도구의 결과를 검토하는 판정자입니다. 아래는 공개 오픈소스 프로젝트의 수정 커밋입니다.

도구는 이 수정 커밋에서 "고친 파이썬 정의(함수·클래스·메서드·모듈 변수)"를 하나도 찾지 못했습니다.
질문: **왜 찾지 못했는가?** 바뀐 파일과 diff를 보고 분류하세요. .py 파일이 고치기 전 버전에서 파이썬 3 문법으로 읽히는지 의심되면 도구로 소스를 읽어 확인하세요.

분류(넷 중 하나):
- "A": 실제 수정이 파이썬 밖(C·C++·Cython .pyx·설정·빌드 파일)이다. .py 쪽은 시험·문서뿐이거나 고치기 전에 없던 새 이름만 더했다
- "B": 라이브러리 .py를 고쳤지만 그 파일이 파이썬 2 문법 등이라 파이썬 3 파서로 읽을 수 없다
- "C": 자료 쪽 문제다(이 커밋이 시험·문서만 바꾸는 등, 취약점·버그 수정 커밋이 아니다)
- "D": 라이브러리 .py에서 기존 정의의 동작이 실제로 바뀌었는데 도구가 못 찾았다(도구 문제)

반드시 근거를 `파일:줄` 또는 파일 이름으로 적으세요. 마지막에 아래 JSON 하나만 출력하세요(코드 블록 없이):
{{"판정": "A|B|C|D", "이유": "한국어 2~4문장", "근거": ["..."]}}

=== 프로젝트 {repo}, 수정 커밋 {sha} (고치기 전 = 부모 {parent}) ===
커밋 메시지:
{message}

=== 바뀐 파일 목록 ===
{files}

=== diff ===
{patches}
"""


# ---------------------------------------------------------------- 판정 대상과 Claude 판정 모으기

def _claude_round1():
    """1회차 판정 문서 표: | `이름` | 판정 | … (이름 앞이 ...이면 끝부분)"""
    out = []
    for ln in (WORK / "round1_judgment.md").read_text(encoding="utf-8").splitlines():
        m = re.match(r"^\| (?:\([^)]*\) )?`([^`]+)` \| (\*\*)?(진짜 누락|정답 쪽 잡음|범위 밖)", ln)
        if m:
            out.append((m.group(1), m.group(3)))
    return out


def _claude_round2():
    out = []
    for ln in (WORK / "round2_judgment.md").read_text(encoding="utf-8").splitlines():
        m = re.match(r"^### `([^`]+)` → (진짜 누락|정답 쪽 잡음|범위 밖)", ln)
        if m:
            out.append((m.group(1), m.group(2)))
    return out


def _claude_hidden():
    out = []
    for ln in (WORK / "round2_hidden_judgment.md").read_text(encoding="utf-8").splitlines():
        m = re.match(r"^\| \d+ \| (\S+)(?: \([a-z_]+\))? \| `([^`]+)` \| (잡음|진짜 누락|범위 밖) \|", ln)
        if m:
            out.append((m.group(1), m.group(2), {"잡음": "정답 쪽 잡음"}.get(m.group(3), m.group(3))))
    return out


def _claude_noseed():
    out = {}
    for ln in (WORK / "round2_noseed_judgment.md").read_text(encoding="utf-8").splitlines():
        m = re.match(r"^\| \d+ \| [a-z_]+ \| (\S+)(?: \([^)]*\))? \| ([A-D]) \|", ln)
        if m:
            out[m.group(1)] = m.group(2)
    return out


def _match(name, judged):
    """판정 문서의 이름(…로 줄인 것 포함)과 자료의 전체 이름을 맞춘다."""
    for short, verdict in judged:
        s = short.lstrip(".")
        if name == short or (short.startswith("...") and name.endswith(s)):
            return verdict
    return None


def items():
    load = lambda f: json.loads((WORK / f).read_text(encoding="utf-8"))
    out = []
    r1 = _claude_round1()
    for c in load("round1_suspects.json"):
        names = [n for d in ("시험이 부르는 이름과 등급", "기록된 취약 함수와 등급") for n, g in (c.get(d) or {}).items() if g == "없음"]
        for n in names:
            role = "수정과 함께 들어간 시험 코드가 부르는 라이브러리 이름입니다." if n in (c.get("시험이 부르는 이름과 등급") or {}) \
                else "취약점 자료가 '취약한 함수'로 기록한 이름입니다."
            out.append({"종류": "이름", "출처": "1회차 의심", "사례": c["사례"], "패키지": c["패키지"], "수정 커밋": c["수정 커밋"],
                        "시험": c.get("자료가 지정한 실패 시험"), "이름": n, "역할": role, "Claude": _match(n, r1)})
    r2 = _claude_round2()
    for c in load("round2_suspects.json"):
        for n, g in (c.get("시험이 부르는 이름과 등급") or {}).items():
            if g == "없음":
                out.append({"종류": "이름", "출처": "2회차 의심", "사례": c["사례"], "패키지": c["패키지"], "수정 커밋": c["수정 커밋"],
                            "시험": c.get("자료가 지정한 실패 시험"), "이름": n,
                            "역할": "수정과 함께 들어간 시험 코드가 부르는 라이브러리 이름입니다.", "Claude": _match(n, r2)})
    hid = _claude_hidden()
    for c in load("round2_hidden_names.json"):
        for n in c["후보에 없는 이름"]:
            v = next((v for case, name, v in hid if name == n and case == c["사례"]), None)
            out.append({"종류": "이름", "출처": "2회차 통과 사례의 빠진 이름", "사례": c["사례"], "패키지": c["패키지"], "수정 커밋": c["수정 커밋"],
                        "시험": c.get("자료가 지정한 실패 시험"), "이름": n,
                        "역할": "수정과 함께 들어간 시험 코드가 부르는 라이브러리 이름입니다.", "Claude": v})
    ns = _claude_noseed()
    for c in load("round2_noseed.json"):
        out.append({"종류": "시작점 없음", "출처": "2회차 시작점 없음", "사례": c["사례"], "패키지": c["패키지"],
                    "수정 커밋": c["수정 커밋"], "Claude": ns.get(c["사례"])})
    for i, it in enumerate(out, 1):
        it["번호"] = i
    return out


# ---------------------------------------------------------------- 판정 자료 묶기

def _locate(qname, files):
    """qname(a.b.C.m) → (경로, 시작 줄, 끝 줄). 모듈 경로를 앞에서부터 줄여 가며 찾고, 그 파일 안에서 정의를 찾는다."""
    parts = qname.split(".")
    for i in range(len(parts), 0, -1):
        mod = "/".join(parts[:i])
        for pre in ("", "src/", "lib/"):
            for cand in (f"{pre}{mod}.py", f"{pre}{mod}/__init__.py"):
                if cand not in files:
                    continue
                rest = parts[i:]
                if not rest:
                    return cand, 1, min(40, files[cand].count("\n") + 1)
                try:
                    tree = ast.parse(files[cand])
                except (SyntaxError, ValueError, RecursionError):
                    return cand, None, None
                body = tree.body
                node = None
                for nm in rest:
                    node = next((n for n in body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name == nm), None) \
                        or next((n for n in body if isinstance(n, (ast.Assign, ast.AnnAssign)) and nm in
                                 [t.id for t in (n.targets if isinstance(n, ast.Assign) else [n.target]) if isinstance(t, ast.Name)]), None) \
                        or next((n for n in body if isinstance(n, (ast.Import, ast.ImportFrom)) and
                                 nm in [(a.asname or a.name).split(".")[0] for a in n.names]), None)
                    if node is None:
                        break
                    body = getattr(node, "body", [])
                if node is not None:
                    start = min([d.lineno for d in getattr(node, "decorator_list", [])] + [node.lineno])
                    return cand, start, node.end_lineno
    return None, None, None


def _numbered(src, start=1, end=None):
    lines = src.splitlines()
    end = min(end or len(lines), len(lines))
    return "\n".join(f"{i:5d}| {lines[i - 1]}" for i in range(max(start, 1), end + 1))


def _file_block(label, path, src, focus=None):
    """파일 하나를 줄 번호와 함께. 크면 focus 줄 주변만."""
    if len(src) <= FILE_CAP:
        return f"--- {label}:{path} (전체) ---\n{_numbered(src)}"
    if focus:
        a, b = focus
        return f"--- {label}:{path} ({a - 60}~{b + 60}줄, 파일이 커서 일부. 나머지는 도구로 읽으세요) ---\n{_numbered(src, a - 60, b + 60)}"
    return f"--- {label}:{path} (처음 300줄, 파일이 커서 일부) ---\n{_numbered(src, 1, 300)}"


def _commit_bundle(url, H):
    owner, repo, sha = mx.COMMIT_RE.search(url).groups()
    meta = mx.commit_meta(owner, repo, sha, H)
    parent = meta["parents"][0]["sha"]
    old = mx.m.fetch_source(owner, repo, parent, H)
    new = mx.m.fetch_source(owner, repo, meta["sha"], H)
    files = meta.get("files", [])
    flist = "\n".join(f"- {f['filename']} ({f['status']}, +{f.get('additions', 0)} -{f.get('deletions', 0)})" for f in files)
    patches = "\n\n".join(f"--- {f['filename']} ---\n{(f.get('patch') or '(diff 없음: 이진 파일이거나 너무 큼)')[:PATCH_CAP]}" for f in files)
    return {"repo": f"{owner}/{repo}", "sha": meta["sha"][:12], "parent": parent[:12], "message": meta["commit"]["message"][:3000],
            "files": flist, "patches": patches, "meta": meta, "old": old, "new": new}


def _tests_block(bundles, tests):
    out = []
    for b in bundles:
        for f in b["meta"].get("files", []):
            fn = f["filename"]
            if not (fn.endswith(".py") and mx.is_test(fn)) or fn not in b["new"]:
                continue
            src = b["new"][fn]
            want = [t for p, t in (tests or []) if p == fn]
            if want:
                funcs, _ = mx.test_funcs(src)
                for t in want:
                    node = funcs.get(t) or funcs.get(t.split(".")[-1])
                    if node is not None:
                        out.append(f"--- new:{fn} — 자료가 지정한 실패 시험 {t} ---\n{_numbered(src, node.lineno, node.end_lineno)}")
            out.append(_file_block("new", fn, src))
    return "\n\n".join(out) or "(바뀐 시험 파일 없음 — diff를 보세요)"


def _tools(bundles):
    """판정자가 쓰는 읽기 전용 도구. 내려받아 둔 소스 사전(dict)에서만 읽는다."""
    snap = {"old": {}, "new": {}}
    for b in bundles:
        snap["old"].update(b["old"])
        snap["new"].update(b["new"])

    def read_file(version: str, path: str, start_line: int, end_line: int) -> str:
        """저장소 파일의 일부를 줄 번호와 함께 읽는다. version은 "old"(고치기 전) 또는 "new"(고친 후). 한 번에 400줄까지."""
        src = snap.get(version, {}).get(path)
        if src is None:
            return f"없는 파일: {version}:{path}"
        end_line = min(end_line, start_line + 399)
        return _numbered(src, start_line, end_line)

    def search(version: str, pattern: str, path_prefix: str = "") -> str:
        """정규식으로 저장소 .py 파일을 검색한다. 결과는 "경로:줄: 내용" 최대 40개. path_prefix로 폴더를 좁힐 수 있다."""
        try:
            rx = re.compile(pattern)
        except re.error as e:
            return f"정규식 오류: {e}"
        hits = []
        for p, s in snap.get(version, {}).items():
            if not p.endswith(".py") or not p.startswith(path_prefix) or s == "\0":
                continue
            for i, ln in enumerate(s.splitlines(), 1):
                if rx.search(ln):
                    hits.append(f"{p}:{i}: {ln.strip()[:160]}")
                    if len(hits) >= 40:
                        return "\n".join(hits) + "\n(40개에서 자름)"
        return "\n".join(hits) or "결과 없음"

    def list_files(version: str, path_prefix: str) -> str:
        """저장소 파일 목록(path_prefix로 시작하는 것, 최대 200개)."""
        ps = sorted(p for p in snap.get(version, {}) if p.startswith(path_prefix))
        return "\n".join(ps[:200]) + ("\n(200개에서 자름)" if len(ps) > 200 else "")

    return [read_file, search, list_files]


def build(it, H):
    bundles = [_commit_bundle(u, H) for u in it["수정 커밋"]]
    b0 = bundles[0]
    joined = lambda k: "\n\n".join(b[k] for b in bundles)
    head = dict(repo=b0["repo"], sha=", ".join(b["sha"] for b in bundles), parent=", ".join(b["parent"] for b in bundles),
                message=joined("message"), files=joined("files"), patches=joined("patches"))
    if it["종류"] == "시작점 없음":
        return NOSEED_PROMPT.format(**head), _tools(bundles)
    defs = []
    for b in bundles:
        path, a, z = _locate(it["이름"], b["old"])
        if path and a:
            defs.append(_file_block("old", path, b["old"][path], (a, z)) if len(b["old"][path]) > FILE_CAP
                        else f"--- old:{path} {a}~{z}줄 ---\n{_numbered(b['old'][path], a, z)}")
        elif path:
            defs.append(f"(old:{path}에 있을 것으로 보이나 파이썬 3로 읽히지 않음 — 도구로 읽으세요)")
        if defs:
            break
    return NAME_PROMPT.format(name=it["이름"], role=it["역할"], tests=_tests_block(bundles, it.get("시험")),
                              definition="\n\n".join(defs) or "(자동으로 찾지 못함 — search 도구로 찾으세요)", **head), _tools(bundles)


# ---------------------------------------------------------------- Gemini 호출

def _client():
    from google import genai
    key = os.environ.get("GEMINI_API_KEY")
    if not key and sys.platform == "win32":
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as k:
            key = winreg.QueryValueEx(k, "GEMINI_API_KEY")[0]
    return genai.Client(api_key=key)


def _parse(text):
    for m in reversed(list(re.finditer(r"\{[^{}]*\"판정\"[^{}]*\}", text or "", re.S))):
        try:
            return json.loads(m.group(0))
        except json.JSONDecodeError:
            continue
    return None


def judge(client, prompt, tools):
    from google.genai import types
    cfg = types.GenerateContentConfig(
        temperature=0, tools=tools,
        automatic_function_calling=types.AutomaticFunctionCallingConfig(maximum_remote_calls=12))
    for attempt in range(6):
        try:
            r = client.models.generate_content(model=MODEL, contents=prompt, config=cfg)
            calls = sum(1 for h in (r.automatic_function_calling_history or []) for p in (h.parts or []) if p.function_call)
            u = r.usage_metadata
            return {"응답": r.text, "결과": _parse(r.text), "도구 호출": calls,
                    "입력 토큰": u.prompt_token_count if u else None, "출력 토큰": u.candidates_token_count if u else None}
        except Exception as e:                       # 429(한도)·503(혼잡)은 기다렸다 다시
            msg = str(e)
            if any(c in msg for c in ("429", "503", "RESOURCE_EXHAUSTED", "UNAVAILABLE")) and attempt < 5:
                wait = 30 * (attempt + 1)
                print(f"   한도·혼잡 — {wait}초 뒤 다시 ({msg[:80]})", flush=True)
                time.sleep(wait)
                continue
            return {"오류": f"{type(e).__name__}: {msg[:500]}"}


def run(only):
    H = github_headers()
    out = _out()
    done = json.loads(out.read_text(encoding="utf-8")) if out.exists() else {}
    client = _client()
    for it in items():
        k = str(it["번호"])
        if (only and it["번호"] not in only) or (k in done and "결과" in done[k] and done[k]["결과"]):
            continue
        t0 = time.time()
        try:
            prompt, tools = build(it, H)
        except Exception as e:
            done[k] = {**it, "오류": f"자료 묶기 실패 {type(e).__name__}: {e}"}
            print(f"{k:>3} {it['사례']} {it.get('이름', '')}: 자료 묶기 실패 {e}", flush=True)
            continue
        res = judge(client, prompt, tools)
        done[k] = {**it, "모델": MODEL, "자료 글자 수": len(prompt), "초": round(time.time() - t0, 1), **res}
        out.write_text(json.dumps(done, ensure_ascii=False, indent=1), encoding="utf-8")
        v = (res.get("결과") or {}).get("판정") or res.get("오류", "형식 오류")[:60]
        print(f"{k:>3} {it['사례']:24s} {it.get('이름', '')[:50]:50s} Gemini {v} / Claude {it['Claude']}"
              f"  (도구 {res.get('도구 호출')}, {done[k]['초']}초)", flush=True)
        time.sleep(4)


def compare():
    out = _out()
    done = json.loads(out.read_text(encoding="utf-8")) if out.exists() else {}
    agree = diff = miss = 0
    rows = []
    for k, d in sorted(done.items(), key=lambda x: int(x[0])):
        g = (d.get("결과") or {}).get("판정")
        if not g:
            miss += 1
            continue
        if g == d["Claude"]:
            agree += 1
        else:
            diff += 1
            rows.append(d)
    print(f"판정 {agree + diff}개: 같음 {agree}, 갈림 {diff}, 결과 없음(오류·형식) {miss}")
    for d in rows:
        r = d["결과"]
        print(f"\n[{d['번호']}] {d['출처']} {d['사례']} {d.get('이름', '')}\n  Claude: {d['Claude']}  /  Gemini: {r.get('판정')}")
        print(f"  Gemini 이유: {r.get('이유')}\n  Gemini 근거: {r.get('근거')}")


def main():
    global MODEL
    a = sys.argv[1:]
    if "--model" in a:
        MODEL = a[a.index("--model") + 1]
    if a and a[0] == "items":
        its = items()
        for it in its:
            print(f"{it['번호']:>3} [{it['출처']}] {it['사례']} {it.get('이름', '')}  Claude: {it['Claude']}")
        print(f"합계 {len(its)}, Claude 판정 못 맞춘 것 {sum(1 for it in its if it['Claude'] is None)}")
    elif a and a[0] == "run":
        run({int(x) for x in a[1:] if x.isdigit()})
    elif a and a[0] == "compare":
        compare()
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
