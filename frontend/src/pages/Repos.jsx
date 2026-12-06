import { useEffect, useState } from "react";
import { api, STATUS_TEXT, timeText } from "../api.js";
import { go } from "../App.jsx";
import LockGuide from "../LockGuide.jsx";

export default function Repos({ conf }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");

  const load = () =>
    api
      .repos()
      .then(setData)
      .catch((e) => setError(e.message));

  useEffect(() => {
    load();
  }, []);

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

  return (
    <section>
      <h1>저장소 선택·분석</h1>
      <p className="muted">
        OnlyWhatMatters 앱을 설치한 저장소 중 본인이 쓰기 권한을 가진 것만 보입니다(공개·비공개 모두).
        {conf.install_url && (
          <>
            {" "}
            저장소가 없으면{" "}
            <a href={conf.install_url} target="_blank" rel="noreferrer">
              앱 설치·저장소 추가
            </a>
            .
          </>
        )}
      </p>
      <LockGuide />
      {error && <p className="alert">{error}</p>}
      {!data && !error && <p className="muted">저장소 목록을 불러오는 중…</p>}
      {data && data.repos.length === 0 && (
        <p className="empty">
          {data.installations === 0
            ? "아직 앱을 설치한 곳이 없습니다. 위의 링크로 앱을 설치하고 분석할 저장소를 고르세요."
            : "쓰기 권한을 가진 저장소가 없습니다."}
        </p>
      )}
      {data && data.repos.length > 0 && (
        <table className="repos">
          <thead>
            <tr>
              <th>저장소</th>
              <th>최근 분석</th>
              <th>알림</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {data.repos.map((r) => (
              <tr key={r.full_name}>
                <td>
                  <b>{r.full_name}</b> {r.private && <span className="tag">비공개</span>}
                  {r.description && <div className="muted small">{r.description}</div>}
                </td>
                <td>
                  {r.latest ? (
                    <a href={`#/result/${r.latest.id}`}>
                      {STATUS_TEXT[r.latest.status]} · {timeText(r.latest.finished || r.latest.created)}
                    </a>
                  ) : (
                    <span className="muted">없음</span>
                  )}
                </td>
                <td>{r.subscribed === true ? "신청함" : r.subscribed === false ? "확인 대기" : "-"}</td>
                <td className="right">
                  <button className="btn primary" disabled={!!busy} onClick={() => start(r.full_name)}>
                    {busy === r.full_name ? "시작하는 중…" : "분석 시작"}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
