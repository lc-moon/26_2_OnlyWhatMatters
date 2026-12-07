import { useState } from "react";

// 분석 전 "의존성 파일 준비" 안내 — 우선순위대로(메인 세션 확인, 12/7).
// 공개 저장소 100개 측정에서 판단 불가가 많았던 큰 원인이 개발자 공용 환경을 통째로 적은 requirements였다.
// 인식하는 파일 이름(backend/github.py is_dep_file과 같은 기준)
const FILES = ["requirements*.txt", "uv.lock", "poetry.lock", "pyproject.toml", "pylock.toml"];

export default function LockGuide({ open: initial = true }) {
  const [open, setOpen] = useState(initial);
  const [os, setOs] = useState("win");
  return (
    <div className="lockguide" id="lockguide">
      <div className="lockguide-head">
        <div>
          <b>분석 전에 꼭: 프로젝트가 실제로 쓰는 라이브러리 전체 목록 파일을 저장소에 만들어 주세요</b>
          <div className="lock-files">
            이 중 하나가 있으면 분석할 수 있습니다{" "}
            {FILES.map((f) => (
              <span key={f} className="file-chip">
                {f}
              </span>
            ))}
          </div>
          <p>
            내가 설치한 라이브러리는 다른 라이브러리를 함께 설치합니다. 그것들까지 위험한 기능을 쓰는지 봐야{" "}
            <b className="g-safe">여유 있음</b>(안전)을 말할 수 있어서, 전체 목록이 없으면 결과가 <b className="g-unsure">판단 불가</b>로 많이
            나옵니다.
          </p>
        </div>
        <button className="btn" onClick={() => setOpen(!open)}>
          {open ? "만드는 법 접기" : "만드는 법 보기"}
        </button>
      </div>
      {open && (
        <ol className="lockguide-steps">
          <li>
            <b>uv나 poetry를 쓰면 — 가장 좋음</b>
            <span>
              <code>uv.lock</code> · <code>poetry.lock</code>을 그대로 커밋하세요. 함께 설치되는 라이브러리까지 모두 들어 있고, 내 PC에 뭐가
              깔려 있는지와 상관없이 정확합니다. 없으면 <code>uv lock</code> / <code>poetry lock</code>으로 만듭니다.
            </span>
          </li>
          <li>
            <b>pip만 쓰면 — 이 프로젝트 전용 설치 공간(가상환경)을 만들어 그 안에서 목록 만들기 (대부분 이 경우)</b>
            <span>
              <code>pip freeze</code>는 "지금 이 PC(또는 켜진 가상환경)에 설치된 것 전부"를 적습니다. 그냥 하면 다른 프로젝트 라이브러리까지
              섞이니, 이 프로젝트만 설치된 가상환경에서 해야 합니다. 아래 4줄을 프로젝트 폴더에서 순서대로 실행하세요.
            </span>
            <div className="tabs">
              {[
                ["win", "Windows PowerShell"],
                ["mac", "macOS·리눅스"],
              ].map(([k, label]) => (
                <button key={k} className={os === k ? "on" : ""} onClick={() => setOs(k)}>
                  {label}
                </button>
              ))}
            </div>
            {os === "win" ? (
              <pre className="cmd">
                {`python -m venv .venv
.venv\\Scripts\\Activate.ps1
pip install -r requirements.txt
pip freeze > requirements-freeze.txt`}
              </pre>
            ) : (
              <pre className="cmd">
                {`python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip freeze > requirements-freeze.txt`}
              </pre>
            )}
            <span className="muted small">
              {os === "win" && (
                <>
                  켜기가 실행 정책으로 막히면 먼저 <code>Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass</code>(이 창에서만).{" "}
                </>
              )}
              <code>.venv</code>는 <code>.gitignore</code>에 넣고, 생긴 requirements-freeze.txt를 커밋하세요. 기존 requirements.txt는 그대로 둡니다.
            </span>
          </li>
          <li className="avoid">
            <b>피할 것</b>
            <span>
              가상환경 없이 그냥 freeze하기(다른 프로젝트 라이브러리가 섞여 판단 불가가 늘어남), "이 버전 이상"(<code>&gt;=</code>)처럼
              범위로만 적은 파일.
            </span>
          </li>
        </ol>
      )}
    </div>
  );
}
