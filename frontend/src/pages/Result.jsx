import { useEffect, useState } from "react";
import { api, GRADE_CLASS, GRADE_ORDER, NOW, PENDING, SAFE, STATUS_TEXT, UNSURE, timeText } from "../api.js";
import LockGuide from "../LockGuide.jsx";
import { go } from "../App.jsx";

// 분석 4단계 — 서버 상태(status)와 같은 순서
const STEPS = [
  ["fetching", "저장소 받기", "라이브러리 목록·.py 파일만"],
  ["versions", "버전 확인", "알려진 보안 문제와 비교"],
  ["code", "코드 읽기", "위험한 기능을 쓰는지"],
  ["done", "판정", "세 가지로 나눔"],
];

function Grade({ g }) {
  return <span className={`badge ${GRADE_CLASS[g] || ""}`}>{g}</span>;
}

function Pipeline({ status }) {
  const at = status === "done" ? STEPS.length : STEPS.findIndex(([s]) => s === status);
  return (
    <ol className="pipeline" aria-label="분석 단계">
      {STEPS.map(([s, label, sub], i) => (
        <li key={s} className={i < at ? "done" : i === at || (at < 0 && i === 0) ? "now" : ""}>
          {label}
          <small>{sub}</small>
        </li>
      ))}
    </ol>
  );
}

// 결과 맨 위: 결론 숫자 + 취약점 칩(판정이 나오면 순서대로 색이 물든다) + 걸러 내기 막대 + 버전만 보는 방식과 비교
// 숫자가 0부터 올라간다(판정이 나오는 순간 한 번)
function useCount(target, on) {
  const [n, setN] = useState(0);
  useEffect(() => {
    if (!on) return setN(0);
    let raf, t0;
    const step = (t) => {
      t0 = t0 || t;
      const k = Math.min(1, (t - t0) / 700);
      setN(Math.round(target * (1 - (1 - k) ** 3)));
      if (k < 1) raf = requestAnimationFrame(step);
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [target, on]);
  return n;
}

function Verdict({ r, pending }) {
  const all = r.packages.flatMap((p) => p.vulns.map((v) => ({ ...v, pkg: p.name })));
  const count = (g) => all.filter((v) => v.grade === g).length;
  // 버전이 범위로만·아예 안 적혀 판정하지 못한 라이브러리도 판단 불가로, 악성 라이브러리는 즉시 조치로 센다
  const loose = r.ranged.length + r.unknown.length;
  const now = count(NOW) + r.malicious.length;
  const unsure = count(UNSURE) + loose;
  const safe = count(SAFE);
  const shown = useCount(now, !pending);
  const [grown, setGrown] = useState(false); // 막대는 0에서 차오른다
  useEffect(() => {
    const t = setTimeout(() => setGrown(true), 80);
    return () => clearTimeout(t);
  }, []);
  // 결론은 경우마다 문장·색이 다르다: 고칠 것 있음(빨강) / 확인 필요(주황) / 알려진 문제 없음(녹색)
  const kind = pending ? "" : now > 0 ? "now" : unsure > 0 ? "unsure" : "clean";
  const title = pending
    ? "코드를 읽는 중입니다"
    : kind === "now"
      ? `당장 고칠 것은 ${now}건입니다`
      : kind === "unsure"
        ? `당장 고칠 것은 없지만, 확인이 필요한 것이 ${unsure}건 있습니다`
        : all.length > 0
          ? "알려진 보안 문제는 있지만, 내 코드는 그 위험한 기능을 쓰지 않습니다"
          : "알려진 보안 문제가 없습니다";
  const rows = [
    ["쓰는 라이브러리", r.package_count],
    ["위험한 버전", r.packages.length + loose],
    ["알려진 보안 문제", all.length + loose],
    [NOW, pending ? null : now],
  ];
  const max = Math.max(1, r.package_count, all.length + loose);
  const vulnByPkg = Object.fromEntries(r.packages.map((p) => [p.name, p]));
  const looseNames = new Set([...r.ranged, ...r.unknown].map((d) => d.name));
  return (
    <>
      <div className={`verdict ${kind}`}>
        <div>
          <div className={`verdict-num ${kind}`}>{pending ? <span className="spin dark big" /> : kind === "unsure" ? unsure : shown}</div>
          <h2>{title}</h2>
          <p className="muted">
            {all.length + loose === 0
              ? `라이브러리 ${r.package_count}개를 모두 확인했습니다. 알려진 보안 문제가 등록된 버전이 없습니다.`
              : `알려진 보안 문제 ${all.length + loose}건 가운데, 내 코드가 그 위험한 기능을 실제로 쓰는 것만 ${NOW}입니다.`}
            {!pending && all.length + loose > 0 && ` ${UNSURE} ${unsure}건 · ${SAFE} ${safe}건.`}
          </p>
          {all.length > 0 && (
            <div className="chips">
              {all.map((v, i) => (
                <span key={v.pkg + v.id} className={`chip ${GRADE_CLASS[v.grade]}`} style={{ transitionDelay: `${i * 140}ms` }} title={`${v.pkg} ${v.id} — ${v.grade}`}>
                  {v.pkg}
                </span>
              ))}
            </div>
          )}
        </div>
        <div>
          <div className="funnel">
            {rows.map(([label, n], i) => (
              <div key={label} className={`funnel-row ${i === rows.length - 1 ? "final" : ""}`}>
                <span>{label}</span>
                <div className="funnel-bar">
                  <span style={{ width: n === null || !grown ? "0%" : `${Math.max(n ? 3 : 0, (n / max) * 100)}%` }} />
                </div>
                <b>{n === null ? "…" : n}</b>
              </div>
            ))}
          </div>
          <div className="versus">
            <div>
              버전만 보는 방식
              <strong>{all.length + loose}건</strong>
              <span className="muted small">위험한 버전이면 모두 경고</span>
            </div>
            <div className={`ours ${!pending && now === 0 ? "zero" : ""}`}>
              OnlyWhatMatters
              <strong>{pending ? "…" : `${now}건`}</strong>
              <span className="muted small">{NOW}만 지금 고치면 됨</span>
            </div>
          </div>
        </div>
      </div>
      {r.deps && r.deps.length > 0 && (
        <div className="checked">
          <h3>확인한 라이브러리 {r.deps.length}개</h3>
          <div className="checked-list">
            {r.deps.map((d) => {
              const p = vulnByPkg[d.name];
              const g = p ? p.vulns.reduce((a, v) => (GRADE_ORDER[v.grade] < GRADE_ORDER[a] ? v.grade : a), SAFE) : null;
              const cls = looseNames.has(d.name) ? "unsure" : p ? GRADE_CLASS[g] : "ok";
              const label = looseNames.has(d.name) ? "버전 모름" : p ? g : "문제 없음";
              return (
                <span key={d.name} className={`dep-pill ${cls}`} title={d.source}>
                  <span className="mono">
                    {d.name}
                    {d.version && <span className="dep-ver">=={d.version}</span>}
                  </span>
                  <em>{label}</em>
                </span>
              );
            })}
          </div>
        </div>
      )}
    </>
  );
}

// 결과 화면 맨 위: 이 저장소의 알림 상태와 [알림 받기] — 주요 기능이라 처음부터 크게 보인다
function AlertBox({ repo, done }) {
  const [sub, setSub] = useState(undefined); // undefined 불러오는 중 / null 없음 / 신청 정보
  useEffect(() => {
    api
      .subscriptions()
      .then((d) => setSub(d.subscriptions.find((s) => s.repo === repo) || null))
      .catch(() => setSub(null));
  }, [repo]);
  if (sub === undefined) return <div className="alertbox" />;
  const to = `#/subscribe?repo=${encodeURIComponent(repo)}`;
  if (sub && sub.confirmed)
    return (
      <div className="alertbox on">
        <span className="sub-pill on">알림 받는 중</span>
        <p>
          기준 {NOW} {sub.now_count}건. 새로 고칠 게 생기면 <b>{sub.email}</b>로 알려 드립니다.
        </p>
        <a className="btn" href={to}>
          알림 보기
        </a>
      </div>
    );
  if (sub)
    return (
      <div className="alertbox wait">
        <span className="sub-pill wait">메일 확인 대기</span>
        <p>
          <b>{sub.email}</b>로 보낸 확인 메일의 링크를 누르면 알림이 시작됩니다.
        </p>
        <a className="btn" href={to}>
          알림 보기
        </a>
      </div>
    );
  return (
    <div className="alertbox">
      <b className="alertbox-title">이 저장소 알림 받기</b>
      <p>새 커밋이나 새 보안 문제가 생기면 다시 검사해서, 새로 고칠 게 생겼을 때만 메일로 알려 드립니다.</p>
      {done ? (
        <a className="btn primary big" href={to}>
          알림 받기
        </a>
      ) : (
        <span className="muted small">분석이 끝나면 신청할 수 있습니다.</span>
      )}
    </div>
  );
}

// 근거 "사용: 패키지.모듈.함수" → 호출 경로 그림의 가운데 칸
const target = (reason) => (reason.startsWith("사용: ") ? reason.slice(4) : reason);

function PathDiagram({ hit, vulnId }) {
  return (
    <div className="path" aria-label="호출 경로">
      <div className="path-node mine">
        <small>내 코드의 이 줄이</small>
        <span className="mono">
          {hit.path}:{hit.line}
        </span>
      </div>
      <span className="path-link" />
      <div className="path-node">
        <small>이 위험한 기능을 씁니다</small>
        <span className="mono">{target(hit.reason)}</span>
      </div>
      <span className="path-link" />
      <div className="path-node vuln">
        <small>보안 문제 번호</small>
        <span className="mono">{vulnId}</span>
      </div>
    </div>
  );
}

// DB에 없는 취약점(취약 함수 정보가 아직 없음)의 준비 상태 → 카드 이름표
const FILL_TAG = {
  준비: ["prep", "분석 준비 중"],
  만듦: ["done", "정보 준비됨"],
  "정보 없음": ["none", "공개된 수정 정보 없음 — 계속 판단 불가"],
  상한: ["none", "오늘 준비 한도 초과 — 내일 다시"],
  실패: ["none", "준비 실패"],
  꺼짐: ["none", "준비 기능 꺼짐"],
};

function fillTag(v, fill) {
  if (!v.missing || !fill || !fill.enabled || !fill.ids || !fill.ids.includes(v.id)) return null;
  const busy = fill.state === "queued" || fill.state === "running";
  return FILL_TAG[busy ? "준비" : fill.statuses[v.id]] || null;
}

// 결과 위 띠: 취약 함수 정보를 준비 중인 보안 문제 — 준비되면 화면이 새 결과로 바뀐다
function FillBanner({ repo, fill }) {
  if (!fill || !fill.enabled || !fill.state) return null;
  const busy = fill.state === "queued" || fill.state === "running";
  const n = fill.ids.length;
  const vals = Object.values(fill.statuses || {});
  const made = vals.filter((s) => s === "만듦").length;
  const none = vals.length - made;
  if (!busy && made === 0) return null; // 끝났는데 만든 게 없으면 카드 이름표로만 알린다
  return (
    <div className={`fillbox ${busy ? "busy" : ""}`}>
      {busy && <span className="spin dark" />}
      <div>
        <b>{busy ? `취약 함수 정보를 준비 중인 보안 문제 ${n}건` : "취약 함수 정보를 새로 준비해 다시 분석한 결과입니다"}</b>
        <p>
          {busy
            ? "준비되면 이 화면이 새 결과로 바뀝니다(보통 수십 초, 큰 라이브러리는 몇 분). 나가도 괜찮아요 — 저장소 목록에 '새 분석 결과 있음'이 표시됩니다."
            : `정보를 준비한 것 ${made}건${none ? ` · 공개된 수정 정보가 없어 계속 판단 불가 ${none}건` : ""}`}
        </p>
      </div>
      {busy && (
        <a className="btn" href={`#/subscribe?repo=${encodeURIComponent(repo)}`}>
          끝나면 메일로 알려 드릴까요?
        </a>
      )}
    </div>
  );
}

function VulnCard({ v, fill }) {
  const tag = fillTag(v, fill);
  const [open, setOpen] = useState(v.grade === NOW);
  useEffect(() => {
    if (v.grade === NOW) setOpen(true); // 함수 추적이 끝나 즉시 조치가 되면 그때 펼친다
  }, [v.grade]);
  const nowHits = v.hits.filter((h) => h.grade === NOW && h.path);
  const otherHits = v.hits.filter((h) => !(h.grade === NOW && h.path));
  return (
    <div className={`card fade-in ${GRADE_CLASS[v.grade]}`}>
      <div className="card-head" onClick={() => setOpen(!open)}>
        <Grade g={v.grade} />
        <span className="card-title">
          {v.pkg} <span className="mono">{v.version}</span>
        </span>
        <span className="card-meta mono">{v.cve || v.id}</span>
        {tag && (
          <span className={`fill-tag ${tag[0]}`}>
            {tag[0] === "prep" && <span className="spin dark small-spin" />}
            {tag[1]}
          </span>
        )}
        <span className="card-upgrade">
          {v.upgrade ? (
            <>
              <b className="mono">{v.upgrade}</b>로 올리면 해결
            </>
          ) : (
            "수정 버전 확인 필요"
          )}{" "}
          <span className="muted">{open ? "▾" : "▸"}</span>
        </span>
      </div>
      {open && (
        <div className="card-body">
          <p className="card-summary">
            <span className="tag">공개 보안 공지 요약(영문)</span> {v.summary}
          </p>
          {v.condition && (
            <p className="condition">
              <b>이럴 때 위험합니다</b>
              {v.condition}
            </p>
          )}
          {nowHits.map((h, i) => (
            <PathDiagram key={i} hit={h} vulnId={v.id} />
          ))}
          {otherHits.length > 0 && (
            <ul className="reasons">
              {otherHits.map((h, i) => (
                <li key={i}>
                  <span className="mono">{h.path ? `${h.path}:${h.line}` : "(설정)"}</span>
                  <span className="why">{h.reason}</span>
                </li>
              ))}
            </ul>
          )}
          {v.grade !== NOW && v.floors.length > 0 && (
            <>
              <p className="small muted" style={{ marginTop: 12 }}>
                안전하다고({SAFE}) 하지 못한 이유
              </p>
              <ul className="reasons">
                {v.floors.map((f, i) => (
                  <li key={i}>
                    <span className="why">{f}</span>
                  </li>
                ))}
              </ul>
            </>
          )}
          {v.grade === PENDING && <p className="muted small">코드를 다 읽으면 결과가 나옵니다.</p>}
        </div>
      )}
    </div>
  );
}

// 본 결과는 기억해 둔다(저장소 목록의 '새 분석 결과 있음' 표시용, 이 브라우저에만)
function markSeen(aid) {
  try {
    const seen = JSON.parse(localStorage.getItem("owm-seen") || "[]");
    if (!seen.includes(aid)) localStorage.setItem("owm-seen", JSON.stringify([...seen, aid].slice(-200)));
  } catch {
    /* 저장이 막힌 브라우저면 표시만 덜 정확해진다 */
  }
}

export default function Result({ id }) {
  const [a, setA] = useState(null);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState("all");

  useEffect(() => {
    let timer;
    const load = () =>
      api
        .analysis(id)
        .then((x) => {
          setA(x);
          if (x.status === "done") markSeen(x.id);
          const f = x.fill || {};
          // 준비가 끝나 새 결과가 생기면 그 결과로 넘어간다
          if (f.new_aid && f.new_aid !== x.id) return go(`/result/${f.new_aid}`);
          if (x.status !== "done" && x.status !== "error") timer = setTimeout(load, 1000);
          else if (f.state === "queued" || f.state === "running") timer = setTimeout(load, 3000);
        })
        .catch((e) => setError(e.message));
    load();
    return () => clearTimeout(timer);
  }, [id]);

  if (error) return <p className="alert">{error}</p>;
  if (!a) return <p className="muted">불러오는 중…</p>;
  const r = a.result;
  const pending = a.status !== "done";

  const vulns = r
    ? r.packages
        .flatMap((p) => p.vulns.map((v) => ({ ...v, pkg: p.name, version: p.version, upgrade: p.upgrade })))
        .filter((v) => filter === "all" || v.grade === filter)
        .sort((x, y) => GRADE_ORDER[x.grade] - GRADE_ORDER[y.grade])
    : [];
  const loud = vulns.filter((v) => v.grade !== SAFE);
  const quiet = vulns.filter((v) => v.grade === SAFE);

  return (
    <section>
      <div className="result-head">
        <div>
          <h1>{a.repo}</h1>
          <p className="muted small">
        {STATUS_TEXT[a.status]} · {a.trigger} 분석 · {timeText(a.finished || a.created)}
        {a.sha && (
          <>
            {" "}
            · 커밋 <span className="mono">{a.sha.slice(0, 7)}</span>
          </>
        )}
        {r && ` · 보안 문제 목록 ${r.snapshot} 기준`}
          </p>
        </div>
        <AlertBox repo={a.repo} done={a.status === "done"} />
      </div>
      <Pipeline status={a.status} />
      <FillBanner repo={a.repo} fill={a.fill} />
      {a.status === "error" && <p className="alert">{a.error}</p>}

      {r && (
        <>
          {r.files.length === 0 && <p className="alert">라이브러리 목록 파일(requirements.txt 등)이 없어 판정하지 않았습니다.</p>}

          {r.malicious.length > 0 && (
            <div className="malicious">
              <h2>악성 라이브러리 — 바로 지우세요</h2>
              <ul>
                {r.malicious.map((m) => (
                  <li key={m.name + m.id}>
                    <b>{m.name}</b> {m.version || "버전 미확정"} <span className="mono">{m.id}</span> —{" "}
                    {m.exact ? "등록된 악성 버전과 일치" : "같은 이름으로 악성 버전이 등록된 적 있음"} ({m.source})
                  </li>
                ))}
              </ul>
            </div>
          )}

          {r.files.length > 0 && <Verdict r={r} pending={pending} />}

          {r.packages.length > 0 && (
            <div className="filters">
              {[
                ["all", "전체"],
                [NOW, NOW],
                [UNSURE, UNSURE],
                [SAFE, SAFE],
              ].map(([k, label]) => (
                <button key={k} className={filter === k ? "on" : ""} onClick={() => setFilter(k)}>
                  {label}
                </button>
              ))}
            </div>
          )}

          {loud.map((v) => (
            <VulnCard key={v.pkg + v.id} v={v} fill={a.fill} />
          ))}

          {quiet.length > 0 && (
            <div className="quiet-list">
              {quiet.map((v) => (
                <div className="quiet-row" key={v.pkg + v.id}>
                  <span>
                    <Grade g={v.grade} /> <b>{v.pkg}</b> <span className="mono">{v.version}</span>{" "}
                    <span className="mono muted small">{v.cve || v.id}</span>
                    <span className="muted small"> · 위험한 버전이지만 그 위험한 기능은 쓰지 않음</span>
                  </span>
                  <span className="small nowrap">
                    {v.upgrade ? (
                      <>
                        <b className="mono">{v.upgrade}</b>로 올리면 해결
                      </>
                    ) : (
                      "수정 버전 확인 필요"
                    )}
                  </span>
                </div>
              ))}
            </div>
          )}

          {r.ranged.length > 0 && (
            <div className="block">
              <h2>버전이 정확히 적히지 않은 라이브러리 — {UNSURE}</h2>
              <p className="muted small">"이 버전 이상"처럼 범위로만 적혀 있어, 실제로 설치된 버전을 알 수 없습니다. 범위 안에 위험한 버전이 있습니다.</p>
              <ul>
                {r.ranged.map((d) => (
                  <li key={d.name}>
                    <b>{d.name}</b> <span className="mono">{d.specifier}</span> 위험한 버전 포함 {d.hit}건 · 확인 불가{" "}
                    {d.unsure}건 ({d.source}) → {d.hint}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {r.unknown.length > 0 && (
            <div className="block">
              <h2>버전이 적히지 않은 라이브러리 — {UNSURE}</h2>
              <ul>
                {r.unknown.map((d) => (
                  <li key={d.name}>
                    <b>{d.name}</b> 알려진 보안 문제 {d.count}건 ({d.note}, {d.source})
                  </li>
                ))}
              </ul>
            </div>
          )}
          {r.clear.length > 0 && (
            <div className="block">
              <h2>범위로 적혔지만 위험한 버전이 없는 라이브러리</h2>
              <ul>
                {r.clear.map((d) => (
                  <li key={d.name}>
                    {d.name} <span className="mono">{d.specifier}</span> ({d.source})
                  </li>
                ))}
              </ul>
            </div>
          )}
          {(r.lock_needed || r.ranged.length > 0 || r.unknown.length > 0) && (
            <>
              <p className="note">
                {r.lock_needed
                  ? "함께 설치되는 다른 라이브러리의 버전을 몰라서 안전하다고 하지 못한 항목이 있습니다. 아래처럼 전체 목록 파일을 두면 더 정확해집니다."
                  : "설치된 버전을 몰라 판정하지 못한 라이브러리가 있습니다. 아래처럼 전체 목록 파일을 두면 해결됩니다."}
              </p>
              <LockGuide open />
            </>
          )}
          <p className="foot-link small muted">
            읽은 라이브러리 목록 파일 {r.files.length ? r.files.join(", ") : "없음"} · 라이브러리 {r.package_count}개(버전이 정확히 적힌 것{" "}
            {r.pinned_count})
          </p>
        </>
      )}
    </section>
  );
}
