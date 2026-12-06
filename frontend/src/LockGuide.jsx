import { useState } from "react";

// 저장소를 맡기기 전에 lock·freeze 파일을 두라는 초보자용 단계별 안내(D-050: 없으면 여유 있음이 거의 나오지 않는다)
export default function LockGuide({ open: initial = false }) {
  const [open, setOpen] = useState(initial);
  const [os, setOs] = useState("win");
  return (
    <div className="guide">
      <button className="link" onClick={() => setOpen(!open)}>
        {open ? "▾" : "▸"} 분석 전에: 설치된 패키지 목록 파일(lock·freeze) 만들기 — 더 정확한 판정을 위해
      </button>
      {open && (
        <div className="guide-body">
          <p>
            requirements.txt에 내가 적은 패키지만 있으면, 그 패키지들이 따라 설치하는 다른 패키지의 버전을 알 수 없습니다.
            그러면 안전하다고 확신할 수 없어 <b>여유 있음</b> 대신 <b>판단 불가</b>가 많이 나옵니다. 실제로 설치된 패키지 전체를
            버전과 함께 적은 파일을 저장소에 두면 해결됩니다.
          </p>
          <div className="tabs">
            {[
              ["win", "Windows (pip)"],
              ["mac", "macOS·리눅스 (pip)"],
              ["uv", "uv"],
              ["poetry", "poetry"],
            ].map(([k, label]) => (
              <button key={k} className={os === k ? "on" : ""} onClick={() => setOs(k)}>
                {label}
              </button>
            ))}
          </div>
          {os === "win" && (
            <ol>
              <li>
                키보드에서 <kbd>Win</kbd> + <kbd>R</kbd>을 누르고 <code>cmd</code>를 입력한 뒤 Enter.
              </li>
              <li>
                프로젝트 폴더로 이동: <code>cd C:\내\프로젝트\폴더</code>
              </li>
              <li>
                앱이 실제로 도는 가상환경을 켭니다(쓰는 경우): <code>.venv\Scripts\activate</code> (폴더 이름이 venv면{" "}
                <code>venv\Scripts\activate</code>)
              </li>
              <li>
                <code>pip freeze &gt; requirements-freeze.txt</code>
              </li>
              <li>생긴 requirements-freeze.txt를 커밋해 GitHub에 올립니다.</li>
            </ol>
          )}
          {os === "mac" && (
            <ol>
              <li>터미널을 엽니다(macOS: Spotlight에서 "터미널").</li>
              <li>
                <code>cd ~/내/프로젝트/폴더</code>
              </li>
              <li>
                가상환경을 켭니다(쓰는 경우): <code>source .venv/bin/activate</code>
              </li>
              <li>
                <code>pip freeze &gt; requirements-freeze.txt</code>
              </li>
              <li>생긴 requirements-freeze.txt를 커밋해 GitHub에 올립니다.</li>
            </ol>
          )}
          {os === "uv" && (
            <ol>
              <li>
                프로젝트 폴더에서 <code>uv lock</code> — <code>uv.lock</code>이 생깁니다.
              </li>
              <li>uv.lock을 커밋해 올립니다.</li>
            </ol>
          )}
          {os === "poetry" && (
            <ol>
              <li>
                프로젝트 폴더에서 <code>poetry lock</code> — <code>poetry.lock</code>이 생깁니다.
              </li>
              <li>poetry.lock을 커밋해 올립니다.</li>
            </ol>
          )}
          <p className="muted small">기존 requirements.txt는 그대로 두세요(덮어쓰면 일부러 적어 둔 범위가 지워집니다).</p>
        </div>
      )}
    </div>
  );
}
