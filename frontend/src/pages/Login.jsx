import { useEffect, useRef, useState } from "react";

const ERRORS = {
  state: "로그인 요청이 만료되었거나 올바르지 않습니다. 다시 시도해 주세요.",
  token: "GitHub에서 로그인 정보를 받지 못했습니다. 다시 시도해 주세요.",
};

// GitHub 로고(옥토캣 마크)
export function GitHubMark({ size = 20 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
      <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z" />
    </svg>
  );
}

function Example({ children = "예시" }) {
  return <span className="example">{children}</span>;
}

// ── 첫 화면 그림: 라이브러리 목록 → 코드 읽기(스캔 선) → 걸러진 결과가 반복 재생된다(예시 데이터) ──
const PKGS = [
  ["requests", "2.31.0", "safe"],
  ["jinja2", "3.1.2", "unsure"],
  ["numexpr", "2.8.4", "now"],
  ["urllib3", "1.26.5", "safe"],
  ["pillow", "9.5.0", "safe"],
  ["pyyaml", "5.3", "unsure"],
  ["werkzeug", "3.1.8", "safe"],
];
// 코드 줄: [글, 스캔 선이 지나가면 붙는 등급]
const CODE = [
  ["import numexpr, yaml", ""],
  ["from werkzeug.utils import secure_filename", "safe"],
  ["", ""],
  ["def calculate(expr):", ""],
  ["    return numexpr.evaluate(expr)", "now"],
  ["", ""],
  ["def load(f, how):", ""],
  ["    return getattr(yaml, how)(f)", "unsure"],
];
const GRADE = { now: "즉시 조치", unsure: "판단 불가", safe: "여유 있음" };
const SCAN_MS = 2600; // 스캔 선이 위에서 아래까지 내려가는 시간

function Scanner() {
  // phase 0 비어 있음 → 1 버전만 보고 모두 경고 → 2 코드 읽기(스캔) → 3 판정 → 처음으로
  const [phase, setPhase] = useState(0);
  const [p, setP] = useState(0); // 스캔 진행 0~1: 선의 위치이자, 지나간 줄을 칠하는 기준
  useEffect(() => {
    let timers = [];
    let raf;
    const scan = () => {
      const t0 = performance.now();
      const step = (t) => {
        const k = Math.min(1, (t - t0) / SCAN_MS);
        setP(k);
        if (k < 1) raf = requestAnimationFrame(step);
        else setPhase(3);
      };
      raf = requestAnimationFrame(step);
    };
    const run = () => {
      setPhase(0);
      setP(0);
      timers = [
        setTimeout(() => setPhase(1), 500),
        setTimeout(() => {
          setPhase(2);
          scan();
        }, 1900),
        setTimeout(run, 1900 + SCAN_MS + 4200),
      ];
    };
    run();
    return () => {
      timers.forEach(clearTimeout);
      cancelAnimationFrame(raf);
    };
  }, []);
  // 줄 i는 스캔 선이 그 줄의 아래 끝을 지날 때 칠해진다
  const passed = (i) => phase >= 3 || (phase === 2 && p >= (i + 1) / CODE.length);
  const n = (g) => PKGS.filter((x) => x[2] === g).length;
  return (
    <div className="scanner" aria-label="예시: 경고 7건이 코드 읽기를 거쳐 즉시 조치 1건으로 걸러지는 장면">
      <div className="scanner-head">
        <Example>예시 화면 · 코드</Example>
        <span className="muted small">{["준비", "버전만 보면…", "내 코드를 읽는 중…", "결과"][phase]}</span>
      </div>
      <div className="scan-files">
        <div className="scan-file">
          <div className="scan-title">
            <span className="fname">requirements.txt</span>
            <span className="note-ko">{phase >= 1 ? `경고 ${PKGS.length}건` : ""}</span>
          </div>
          {PKGS.map(([name, ver, g], i) => (
            <div key={name} className="dep">
              <span className="dep-name">
                {name}
                <span className="dep-ver">=={ver}</span>
              </span>
              <span className={`dep-tag ${phase >= 3 ? g : phase >= 1 ? "warn" : ""}`} style={{ transitionDelay: `${i * (phase >= 3 ? 90 : 60)}ms` }}>
                {phase >= 3 ? GRADE[g] : phase >= 1 ? "위험한 버전" : ""}
              </span>
            </div>
          ))}
        </div>
        <div className="scan-code">
          <div className="scan-title dark">
            <span className="fname">app.py</span>
            <span className="note-ko">{phase === 2 ? "읽는 중 — 실행하지 않음" : phase >= 3 ? "실행·AI 전송 없이 읽음" : ""}</span>
          </div>
          <div className="code-body">
            {CODE.map(([line, g], i) => (
              <div key={i} className={`code-line ${g && passed(i) ? `hit-${g}` : ""}`}>
                <code>{line || " "}</code>
                {g && passed(i) && <em>{GRADE[g]}</em>}
              </div>
            ))}
            {phase === 2 && <span className="scan-bar" style={{ top: `${p * 100}%` }} />}
          </div>
        </div>
      </div>
      <div className={`scan-result ${phase >= 3 ? "show" : ""}`}>
        <b className="g-now">지금 고칠 것 {n("now")}건</b>
        <span>
          경고 {PKGS.length}건 중 · <span className="g-unsure">판단 불가 {n("unsure")}</span> · <span className="g-safe">여유 있음 {n("safe")}</span>
        </span>
      </div>
    </div>
  );
}

// 화면에 들어오면 한 번 차오르는 막대(버전만 보는 도구 vs OnlyWhatMatters)
function useSeen() {
  const ref = useRef(null);
  const [seen, setSeen] = useState(false);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const io = new IntersectionObserver(([e]) => e.isIntersecting && setSeen(true), { threshold: 0.4 });
    io.observe(el);
    return () => io.disconnect();
  }, []);
  return [ref, seen];
}

function Versus() {
  const [ref, seen] = useSeen();
  return (
    <div className="vs" ref={ref}>
      <div className="vs-caption">
        <Example /> 위 예시 프로젝트를 두 방식으로 검사하면
      </div>
      <div className="vs-row">
        <span>버전만 보는 도구</span>
        <div className="vs-bar">
          <span style={{ width: seen ? "100%" : "0%" }} />
        </div>
        <b>경고 7건</b>
      </div>
      <div className="vs-row ours">
        <span>OnlyWhatMatters</span>
        <div className="vs-bar">
          <span style={{ width: seen ? "14%" : "0%" }} />
        </div>
        <b className="g-now">지금 고칠 것 1건</b>
      </div>
      <p className="muted small">나머지 6건은 판단 불가 2건, 여유 있음 4건으로 나뉩니다.</p>
    </div>
  );
}

const HOW = [
  ["now", "즉시 조치", "위험한 버전이고, 내 코드가 그 위험한 기능을 실제로 씁니다.", "return numexpr.evaluate(expr)", "지금 고치세요. 몇 번째 줄인지, 어떤 경우에 위험한지, 몇 버전으로 올리면 되는지 알려 드립니다."],
  ["unsure", "판단 불가", "코드만 읽어서는 그 기능을 쓰는지 확실히 알 수 없습니다.", "getattr(yaml, how)(f)", "확실하지 않으면 절대 안전하다고 하지 않습니다. 업데이트를 권합니다."],
  ["safe", "여유 있음", "위험한 버전이지만, 그 위험한 기능은 쓰지 않습니다.", "from werkzeug.utils import secure_filename", "급하지 않습니다. 다음 업데이트 때 함께 올리면 됩니다."],
];

const PROMISES = [
  ["코드를 실행하지 않습니다", "글자로만 읽습니다.", "파이썬 ast 정적 분석"],
  ["코드를 AI에 보내지 않습니다", "AI는 공개된 보안 문서만 읽습니다.", "판정은 코드가, 설명만 AI가"],
  ["받은 코드는 바로 지웁니다", "분석이 끝나면 즉시 삭제합니다.", "남는 건 판정과 파일 이름·줄 번호뿐"],
  ["읽기 권한만 받습니다", "GitHub에서 코드 읽기만 허락받습니다.", "내가 관리하는 저장소만 분석"],
];

export default function Login({ conf, params }) {
  const error = ERRORS[params.get("error")];
  return (
    <section>
      <div className="hero">
        <div>
          <h1>
            모든 경고 말고,
            <br />
            <span className="hl">지금 고칠 것만</span>
          </h1>
          {/* 말 덩어리(.nb)는 끊지 않고, 덩어리 사이 줄바꿈은 브라우저가 줄 길이를 고르게 맞춘다(text-wrap: balance) */}
          <p className="lead">
            <span className="nb">내 프로젝트가 쓰는 라이브러리에</span> <span className="nb">보안 문제가 알려지면</span>{" "}
            <span className="nb">보통의 도구는 버전만 보고</span> <span className="nb">전부 경고합니다.</span>
          </p>
          <p className="lead">
            <span className="nb">OnlyWhatMatters는</span> <b className="nb">내 코드가 그 위험한 기능을</b>{" "}
            <span className="nb">
              <b>정말 쓰는지</b>까지 읽고
            </span>{" "}
            <span className="nb">세 가지로 나눠 드립니다.</span>
          </p>
          <div className="grade-row">
            <span className="badge now">즉시 조치</span>
            <span className="badge unsure">판단 불가</span>
            <span className="badge safe-solid">여유 있음</span>
          </div>
          {error && <p className="alert">{error}</p>}
          {!conf.ready && <p className="alert">서버 설정이 끝나지 않았습니다(backend/.env 확인).</p>}
          <a className="btn primary big gh" href="/api/auth/login">
            <GitHubMark /> GitHub로 시작하기
          </a>
          <p className="muted small" style={{ marginTop: 12 }}>
            공개·비공개 저장소 모두 됩니다. 코드 읽기 권한만 받습니다.
          </p>
        </div>
        <Scanner />
      </div>

      <div className="band">
        <h2 className="band-title">세 가지로 나눕니다</h2>
        <div className="how">
          {HOW.map(([cls, name, what, code, todo]) => (
            <div key={cls} className={`how-card ${cls}`}>
              <span className={`badge ${cls === "safe" ? "safe-solid" : cls}`}>{name}</span>
              <p className="how-what">{what}</p>
              <div className={`how-code hit-${cls}`}>
                <Example>예시 코드</Example>
                <code>{code}</code>
              </div>
              <p className="how-todo">{todo}</p>
            </div>
          ))}
        </div>
        <Versus />
      </div>

      <ul className="promises">
        {PROMISES.map(([title, body, tech]) => (
          <li key={title}>
            <b>{title}</b>
            <span>{body}</span>
            <small>{tech}</small>
          </li>
        ))}
      </ul>
    </section>
  );
}
