import { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { api, NOW, SAFE, STATUS_TEXT, UNSURE, timeText } from "../api.js";
import { go } from "../App.jsx";
import LockGuide from "../LockGuide.jsx";
import { GitHubMark } from "./Login.jsx";

// 최근 분석의 등급 비율을 막대 하나로(빨강 부분이 지금 고칠 것)
function Mini({ counts }) {
  const parts = [
    [NOW, "now"],
    [UNSURE, "unsure"],
    [SAFE, "safe"],
  ].map(([g, cls]) => [g, cls, counts[g] || 0]);
  const total = parts.reduce((s, [, , n]) => s + n, 0);
  if (!total)
    return (
      <>
        <div className="mini">
          <span className="clean" style={{ width: "100%" }} />
        </div>
        <div className="mini-legend g-safe">알려진 보안 문제 없음</div>
      </>
    );
  return (
    <>
      <div className="mini">
        {parts.map(([g, cls, n]) => n > 0 && <span key={g} className={cls} style={{ width: `${(n / total) * 100}%` }} />)}
      </div>
      <div className="mini-legend">
        <span className="g-now">
          {NOW} {counts[NOW] || 0}
        </span>{" "}
        · {UNSURE} {counts[UNSURE] || 0} · {SAFE} {counts[SAFE] || 0}
      </div>
    </>
  );
}

// 내가 직접 돌린 게 아닌 결과(준비 완료 뒤 다시 분석, 감시의 다시 검사)를 아직 안 봤으면 '새 분석 결과 있음'
function isNew(latest) {
  if (!latest || latest.status !== "done" || latest.trigger === "직접") return false;
  try {
    return !JSON.parse(localStorage.getItem("owm-seen") || "[]").includes(latest.id);
  } catch {
    return false;
  }
}

// 불러오는 동안: 반짝이는 회색 줄(자리표시)
function Skeleton() {
  return (
    <div className="repo-list" aria-busy="true" aria-label="저장소 목록을 불러오는 중">
      {[0, 1, 2, 3].map((i) => (
        <div className="repo" key={i}>
          <div>
            <div className="sk" style={{ width: `${40 + i * 9}%` }} />
            <div className="sk thin" style={{ width: "60%" }} />
          </div>
          <div className="sk thin" style={{ width: "70%" }} />
          <div />
          <div className="sk btn-sk" />
        </div>
      ))}
    </div>
  );
}

// "GitHub에서 저장소 고르기": 바로 보내지 않고, GitHub 화면에서 무엇을 누르면 되는지 먼저 보여 준다
function InstallGuide({ url, onClose, onRefresh }) {
  const [opened, setOpened] = useState(false);
  useEffect(() => {
    const esc = (e) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, []);
  // 화면 맨 위층(body)에 그린다 — 본문의 전환 효과(transform) 안에 있으면 배경이 화면 전체를 덮지 못한다
  return createPortal(
    <div className="modal-bg" onClick={onClose}>
      <div className="modal" role="dialog" aria-modal="true" aria-label="GitHub에서 저장소 고르는 법" onClick={(e) => e.stopPropagation()}>
        <h2>GitHub에서 분석할 저장소 고르기</h2>
        <p className="muted">GitHub 페이지가 새 탭으로 열립니다. 거기서 아래처럼 하고 이 탭으로 돌아오세요.</p>
        <ol className="modal-steps">
          <li>
            <b>"Repository access"에서 하나를 고릅니다</b>
            <div className="gh-mock" aria-hidden="true">
              <div className="gh-mock-title">Repository access</div>
              <div className="gh-opt">
                <span className="radio on" />
                <div>
                  <b>All repositories</b>
                  <span>지금 있는 저장소와 앞으로 만들 저장소 전부</span>
                </div>
              </div>
              <div className="gh-opt">
                <span className="radio" />
                <div>
                  <b>Only select repositories</b>
                  <span>분석할 저장소만 골라서 — 필요한 것만 주고 싶다면 이쪽</span>
                </div>
              </div>
              <span className="gh-save">Save</span>
            </div>
          </li>
          <li>
            <b>초록 버튼을 누릅니다</b>
            <span>처음이면 <b>Install</b>, 이미 설치했다면 <b>Save</b>입니다.</span>
          </li>
          <li>
            <b>이 탭으로 돌아와 [목록 새로고침]</b>
            <span>고른 저장소가 목록에 나타납니다.</span>
          </li>
        </ol>
        <p className="small muted">OnlyWhatMatters가 받는 권한은 코드 읽기·저장소 정보 읽기뿐입니다. 코드를 바꾸거나 실행하지 않습니다.</p>
        <div className="modal-actions">
          <a className="btn primary gh" href={url} target="_blank" rel="noreferrer" onClick={() => setOpened(true)}>
            <GitHubMark size={18} /> GitHub 열기
          </a>
          <button className={`btn ${opened ? "primary" : ""}`} onClick={onRefresh}>
            목록 새로고침
          </button>
          <button className="btn quiet" onClick={onClose}>
            닫기
          </button>
        </div>
      </div>
    </div>,
    document.body
  );
}

// 앱을 아직 설치하지 않은 첫 사용자용 안내
function FirstUse({ onPick }) {
  return (
    <div className="first-use">
      <h2>처음 오셨네요 — 세 단계면 됩니다</h2>
      <ol>
        <li>
          <b>GitHub에서 읽을 저장소 고르기</b>
          <span>GitHub에 OnlyWhatMatters 앱을 설치하면서 분석할 저장소만 고릅니다. 코드 읽기 권한만 받고, 나중에 추가·제외도 같은 곳에서 합니다.</span>
          <button className="btn primary" onClick={onPick}>
            GitHub에서 저장소 고르기
          </button>
        </li>
        <li>
          <b>라이브러리 전체 목록 파일 두기</b>
          <span>프로젝트가 실제로 쓰는 라이브러리 목록(lock·freeze 파일)이 있으면 결과가 더 정확해집니다. 아래 안내를 보세요.</span>
        </li>
        <li>
          <b>돌아와서 분석 시작</b>
          <span>고른 저장소가 이 화면에 나타납니다. 버튼 하나로 분석합니다.</span>
        </li>
      </ol>
    </div>
  );
}

export default function Repos({ conf }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");
  const [guide, setGuide] = useState(false); // GitHub 저장소 고르기 안내 창
  const [show, setShow] = useState("all"); // 요약 카드를 누르면 목록을 거른다: all / analyzed / now

  const load = () => {
    setData(null);
    setError("");
    api
      .repos()
      .then(setData)
      .catch((e) => setError(e.message));
  };
  useEffect(load, []);

  const start = async (repo) => {
    setBusy(repo);
    setError("");
    try {
      const { id } = await api.startAnalysis(repo);
      go(`/result/${id}`);
    } catch (e) {
      setError(e.message);
      setBusy("");
    }
  };

  const repos = data ? data.repos : [];
  const analyzed = repos.filter((r) => r.latest && r.latest.counts);
  const nowTotal = analyzed.reduce((s, r) => s + (r.latest.counts[NOW] || 0), 0);
  const empty = data && repos.length === 0;
  const hasNow = (r) => r.latest && r.latest.counts && (r.latest.counts[NOW] || 0) > 0;
  const shown = repos.filter((r) => (show === "analyzed" ? r.latest && r.latest.counts : show === "now" ? hasNow(r) : true));
  const noDeps = (r) => r.deps && r.deps.complete && r.deps.files.length === 0; // 목록 파일이 확실히 없음
  const STAT = (key, n, label, cls = "") => (
    <button className={`stat ${cls} ${show === key ? "on" : ""}`} onClick={() => setShow(show === key ? "all" : key)} aria-pressed={show === key}>
      <strong>{n}</strong>
      {label}
    </button>
  );

  return (
    <section>
      <div className="page-head">
        <div>
          <h1>저장소 선택·분석</h1>
          <p className="muted" style={{ marginBottom: 0 }}>
            GitHub에서 고른 저장소 가운데 내가 관리하는(쓰기 권한이 있는) 저장소가 보입니다. 공개·비공개 모두 됩니다.
          </p>
        </div>
        {conf.install_url && !empty && (
          <button className="btn gh" onClick={() => setGuide(true)} title="OnlyWhatMatters가 읽을 수 있는 저장소를 GitHub에서 추가하거나 뺍니다">
            <GitHubMark size={18} /> GitHub에서 저장소 고르기
          </button>
        )}
        {guide && (
          <InstallGuide
            url={conf.install_url}
            onClose={() => setGuide(false)}
            onRefresh={() => {
              setGuide(false);
              load();
            }}
          />
        )}
      </div>

      {data && !empty && (
        <div className="stats">
          {STAT("all", repos.length, "읽을 수 있는 저장소 — 전체 보기")}
          {STAT("analyzed", analyzed.length, "분석한 저장소만 보기")}
          {STAT("now", nowTotal, `지금 고칠 것(${NOW} 합계) — 있는 저장소만 보기`, nowTotal > 0 ? "hot" : "")}
        </div>
      )}

      {empty && <FirstUse onPick={() => setGuide(true)} />}
      <LockGuide />
      {error && <p className="alert">{error}</p>}
      {!data && !error && <Skeleton />}
      {empty && data.installations > 0 && <p className="empty">앱은 설치됐지만 쓰기 권한을 가진 저장소가 없습니다.</p>}
      {data && !empty && (
        <div className="repo-list">
          {shown.length === 0 && <p className="empty">조건에 맞는 저장소가 없습니다.</p>}
          {shown.map((r, i) => (
            <div className="repo fade-in" key={r.full_name} style={{ animationDelay: `${i * 30}ms` }}>
              <div>
                <div className="repo-name">
                  {/* 이름 누르기: 분석한 적 있으면 최근 결과 보기(다시 분석하지 않음), 없으면 분석 시작과 같음 */}
                  {r.latest ? (
                    <a className="name-link" href={`#/result/${r.latest.id}`} title="최근 분석 결과 보기">
                      {r.full_name}
                    </a>
                  ) : noDeps(r) ? (
                    r.full_name
                  ) : (
                    <button className="name-link" disabled={!!busy} onClick={() => start(r.full_name)} title="분석 시작">
                      {r.full_name}
                    </button>
                  )}{" "}
                  {r.private && <span className="tag">비공개</span>}
                </div>
                {r.description && <div className="repo-desc">{r.description}</div>}
                {r.deps && r.deps.files.length > 0 && (
                  <div className="repo-files">
                    {r.deps.files.slice(0, 3).map((f) => (
                      <span key={f} className="file-chip">
                        {f}
                      </span>
                    ))}
                    {r.deps.files.length > 3 && <span className="muted small">외 {r.deps.files.length - 3}개</span>}
                  </div>
                )}
                {noDeps(r) && (
                  <div className="repo-need">
                    라이브러리 목록 파일이 없어 분석할 수 없습니다. <button className="link" onClick={() => document.getElementById("lockguide")?.scrollIntoView({ behavior: "smooth" })}>
                      위 안내
                    </button>대로 만들어 커밋하면 바로 분석할 수 있어요.
                  </div>
                )}
              </div>
              <div className="repo-latest small">
                {r.latest ? (
                  <>
                    <a href={`#/result/${r.latest.id}`}>
                      {STATUS_TEXT[r.latest.status]} · {timeText(r.latest.finished || r.latest.created)}
                    </a>
                    {r.preparing && (
                      <span className="fill-tag prep">
                        <span className="spin dark small-spin" />
                        분석 준비 중
                      </span>
                    )}
                    {!r.preparing && isNew(r.latest) && (
                      <a className="fill-tag new" href={`#/result/${r.latest.id}`}>
                        새 분석 결과 있음
                      </a>
                    )}
                    {r.latest.counts && <Mini counts={r.latest.counts} />}
                  </>
                ) : (
                  <span className="muted">분석 기록 없음</span>
                )}
              </div>
              <div className="repo-sub">
                {r.subscribed === true ? (
                  <span className="sub-pill on">알림 받는 중</span>
                ) : r.subscribed === false ? (
                  <span className="sub-pill wait" title="받은 메일의 확인 링크를 누르면 시작합니다">메일 확인 대기</span>
                ) : r.latest && r.latest.counts ? (
                  <span className="sub-pill off">
                    알림 없음 · <a href="#/subscribe">신청</a>
                  </span>
                ) : (
                  <span className="sub-pill off" title="분석 결과가 알림의 기준이 되므로 먼저 분석해야 합니다">
                    분석 후 알림 가능
                  </span>
                )}
              </div>
              <div className="right">
                {noDeps(r) ? (
                  <button className="btn need" disabled title="라이브러리 목록 파일(requirements.txt 등)을 먼저 만들어 주세요">
                    목록 파일 필요
                  </button>
                ) : (
                  <button className="btn primary" disabled={!!busy} onClick={() => start(r.full_name)}>
                    {busy === r.full_name ? <span className="spin" aria-label="시작하는 중" /> : r.latest ? "다시 분석" : "분석 시작"}
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
