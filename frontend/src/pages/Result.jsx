import { useEffect, useState } from "react";
import { api, GRADE_CLASS, GRADE_ORDER, NOW, PENDING, SAFE, STATUS_TEXT, UNSURE, timeText } from "../api.js";
import LockGuide from "../LockGuide.jsx";

const STEPS = ["fetching", "versions", "code", "done"];

function Grade({ g }) {
  return <span className={`badge ${GRADE_CLASS[g] || ""}`}>{g}</span>;
}

function Progress({ status }) {
  const at = STEPS.indexOf(status);
  return (
    <ol className="steps">
      {["저장소 받기", "버전 대조", "함수 분석", "완료"].map((label, i) => (
        <li key={label} className={i < at || status === "done" ? "done" : i === at ? "now" : ""}>
          {label}
        </li>
      ))}
    </ol>
  );
}

function Vuln({ v }) {
  const [open, setOpen] = useState(v.grade === NOW);
  // 함수 분석이 끝나 즉시 조치로 바뀌면 그때 펼친다(처음엔 '분석 중'이라 닫혀 있다)
  useEffect(() => {
    if (v.grade === NOW) setOpen(true);
  }, [v.grade]);
  const detail = v.hits.length > 0 || v.floors.length > 0 || v.condition;
  return (
    <>
      <tr className={`vuln ${GRADE_CLASS[v.grade]}`} onClick={() => detail && setOpen(!open)}>
        <td>
          <Grade g={v.grade} />
        </td>
        <td>
          <span className="badge warn">경고</span>
        </td>
        <td>
          <div className="mono">{v.id}</div>
          {v.cve && <div className="mono small muted">{v.cve}</div>}
        </td>
        <td>{v.summary}</td>
        <td className="mono">{v.fix || "-"}</td>
        <td className="toggle">{detail ? (open ? "▾" : "▸") : ""}</td>
      </tr>
      {open && detail && (
        <tr className="detail">
          <td colSpan={6}>
            {v.condition && (
              <p>
                <b>위험한 조건</b> {v.condition}
              </p>
            )}
            {v.hits.length > 0 && (
              <>
                <b>근거(내 코드에서 쓰는 곳)</b>
                <ul className="hits">
                  {v.hits.map((h, i) => (
                    <li key={i}>
                      <span className="mono">{h.path ? `${h.path}:${h.line}` : "(설정)"}</span> {h.reason}
                      {h.grade !== v.grade && <Grade g={h.grade} />}
                    </li>
                  ))}
                </ul>
              </>
            )}
            {v.grade !== NOW && v.floors.length > 0 && (
              <>
                <b>여유 있음을 막은 이유</b>
                <ul className="floors">
                  {v.floors.map((f, i) => (
                    <li key={i}>{f}</li>
                  ))}
                </ul>
              </>
            )}
          </td>
        </tr>
      )}
    </>
  );
}

function Compare({ result }) {
  const all = result.packages.flatMap((p) => p.vulns);
  const count = (g) => all.filter((v) => v.grade === g).length;
  return (
    <div className="compare">
      <div className="col old">
        <h3>버전만 보는 방식</h3>
        <div className="big-num">{all.length}</div>
        <div>건 모두 경고</div>
        <p className="muted small">취약 버전이면 코드가 쓰든 안 쓰든 똑같이 알립니다.</p>
      </div>
      <div className="col new">
        <h3>OnlyWhatMatters</h3>
        <div className="grades">
          <div className="now">
            <div className="big-num">{count(NOW)}</div>
            {NOW}
          </div>
          <div className="unsure">
            <div className="big-num">{count(UNSURE)}</div>
            {UNSURE}
          </div>
          <div className="safe">
            <div className="big-num">{count(SAFE)}</div>
            {SAFE}
          </div>
          {count(PENDING) > 0 && (
            <div className="pending">
              <div className="big-num">{count(PENDING)}</div>
              {PENDING}
            </div>
          )}
        </div>
        <p className="muted small">
          {NOW}: 취약 버전이고 코드가 취약 함수를 실제로 부름 · {SAFE}: 취약 버전이지만 그 함수를 쓰지 않음 · {UNSURE}: 정적
          분석으로 확신할 수 없음(업데이트 권장)
        </p>
      </div>
    </div>
  );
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
          if (x.status !== "done" && x.status !== "error") timer = setTimeout(load, 2000);
        })
        .catch((e) => setError(e.message));
    load();
    return () => clearTimeout(timer);
  }, [id]);

  if (error) return <p className="alert">{error}</p>;
  if (!a) return <p className="muted">불러오는 중…</p>;
  const r = a.result;

  const packages = r
    ? r.packages
        .map((p) => ({
          ...p,
          vulns: [...p.vulns]
            .filter((v) => filter === "all" || v.grade === filter)
            .sort((x, y) => GRADE_ORDER[x.grade] - GRADE_ORDER[y.grade]),
        }))
        .filter((p) => p.vulns.length > 0)
        .sort((x, y) => GRADE_ORDER[x.vulns[0].grade] - GRADE_ORDER[y.vulns[0].grade])
    : [];

  return (
    <section>
      <h1>
        {a.repo} <span className="mono small muted">{a.sha && a.sha.slice(0, 7)}</span>
      </h1>
      <p className="muted">
        {STATUS_TEXT[a.status]} · {a.trigger} 분석 · {timeText(a.finished || a.created)}
        {r && ` · OSV 스냅샷 ${r.snapshot}`}
      </p>
      {a.status !== "done" && a.status !== "error" && <Progress status={a.status} />}
      {a.status === "code" && (
        <p className="note">버전 대조 결과를 먼저 보여 줍니다. 함수 분석이 끝나면 등급이 채워집니다.</p>
      )}
      {a.status === "error" && <p className="alert">{a.error}</p>}

      {r && (
        <>
          <p className="muted small">
            읽은 의존성 파일: {r.files.length ? r.files.join(", ") : "없음"} · 패키지 {r.package_count}개(버전 확정{" "}
            {r.pinned_count})
          </p>
          {r.files.length === 0 && <p className="alert">의존성 파일이 없어 판정하지 않았습니다.</p>}

          {r.malicious.length > 0 && (
            <div className="malicious">
              <h2>악성 패키지 — 즉시 제거</h2>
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

          {r.packages.length > 0 && <Compare result={r} />}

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

          {packages.map((p) => (
            <div className="pkg" key={p.name}>
              <div className="pkg-head">
                <h2>
                  {p.name} <span className="mono">{p.version}</span>
                </h2>
                <span className="muted small">{p.source}</span>
                <div className="upgrade">
                  {p.upgrade ? (
                    <>
                      올릴 버전 <b className="mono">{p.upgrade}</b> — 알려진 취약점 모두 해당 없음
                    </>
                  ) : (
                    "수정 버전 확인 필요"
                  )}
                </div>
              </div>
              <table className="vulns">
                <thead>
                  <tr>
                    <th>판정</th>
                    <th>버전만 보면</th>
                    <th>취약점</th>
                    <th>요약(공개 권고문)</th>
                    <th>수정 버전</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {p.vulns.map((v) => (
                    <Vuln key={v.id} v={v} />
                  ))}
                </tbody>
              </table>
            </div>
          ))}

          {r.ranged.length > 0 && (
            <div className="block">
              <h2>범위로 적힌 패키지 — {UNSURE}</h2>
              <p className="muted small">허용 범위에 취약 버전이 있거나 확인할 수 없습니다(실제 설치 버전은 모름).</p>
              <ul>
                {r.ranged.map((d) => (
                  <li key={d.name}>
                    <b>{d.name}</b> <span className="mono">{d.specifier}</span> 취약 버전 포함 {d.hit}건 · 확인 불가{" "}
                    {d.unsure}건 ({d.source}) → {d.hint}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {r.unknown.length > 0 && (
            <div className="block">
              <h2>버전 미확정 — {UNSURE}</h2>
              <ul>
                {r.unknown.map((d) => (
                  <li key={d.name}>
                    <b>{d.name}</b> 취약점 {d.count}건 등록 ({d.note}, {d.source})
                  </li>
                ))}
              </ul>
            </div>
          )}
          {r.clear.length > 0 && (
            <div className="block">
              <h2>범위로 적힌 패키지 — 해당 없음</h2>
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
                  ? "다른 패키지가 따라 설치하는 패키지의 버전을 몰라 여유 있음을 내지 못한 취약점이 있습니다."
                  : "설치 버전을 몰라 판정하지 못한 패키지가 있습니다."}
              </p>
              <LockGuide open />
            </>
          )}
          <p>
            <a href="#/subscribe">이 저장소에 새 위험이 생기면 메일 받기 →</a>
          </p>
        </>
      )}
    </section>
  );
}
