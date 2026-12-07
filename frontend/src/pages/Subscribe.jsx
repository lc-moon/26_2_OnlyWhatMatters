import { useEffect, useState } from "react";
import { api, NOW, timeText } from "../api.js";

const MESSAGES = {
  confirmed: ["ok", "이메일 확인이 끝났습니다. 이제 새로 즉시 조치가 생기면 메일을 보냅니다."],
  unsubscribed: ["ok", "알림을 해지했습니다."],
  "bad-link": ["alert", "링크가 올바르지 않거나 이미 사용되었습니다."],
};

// 다시 검사한 이유(서버 값) → 화면 문구
const TRIGGER = { "저장소 변경": "코드 변경(새 커밋)", "새 취약점": "새 보안 문제", "수동 검사": "직접 다시 검사 요청" };

const every = (sec) => (sec >= 60 ? `${Math.round(sec / 60)}분` : `${sec}초`);

// 감시 타임라인 한 줄: 언제·왜 검사했고, 즉시 조치가 몇 건이며 새로 생긴 것이 있었는지
function Event({ e, isFirst }) {
  const done = e.status === "done";
  const hot = done && e.new > 0;
  const auto = e.trigger !== "직접";
  return (
    <li className={`fade-in ${hot ? "hot" : isFirst ? "base" : ""}`}>
      <div className="tl-time">
        {timeText(e.time)}
        {e.sha && <span className="mono"> · {e.sha}</span>}
      </div>
      <div className="tl-what">
        {auto ? `${TRIGGER[e.trigger] || e.trigger} 감지 → 저장소 전체 다시 검사` : "직접 분석"}
        {done && (
          <>
            {" · "}
            <span className={e.now > 0 ? "g-now" : ""}>
              {NOW} {e.now}건
            </span>
            {hot && ` (새로 ${e.new}건)`}
          </>
        )}
        {e.status === "error" && " · 검사 실패"}
        {!done && e.status !== "error" && " · 검사 중…"}
      </div>
      {hot && auto && <span className="tl-mail">새 {NOW} 알림 메일 보냄</span>}
      <div className="small">
        <a href={`#/result/${e.id}`}>결과 보기</a>
      </div>
    </li>
  );
}

function Watch({ s, seconds, onCheck, onRemove }) {
  return (
    <div className="watch">
      <div className="watch-head">
        <div>
          <div className="card-title">{s.repo}</div>
          <div className="muted small">
            {s.email} ·{" "}
            {s.confirmed ? (
              <>
                기준 <b>{NOW} {s.now_count}건</b> — 여기에 없던 {NOW}만 알립니다
              </>
            ) : (
              "메일의 확인 링크를 누르면 시작합니다"
            )}
          </div>
        </div>
        <span className={`live ${s.confirmed ? "" : "off"}`}>
          {s.confirmed ? `${every(seconds)}마다 확인 중` : "메일 확인 대기"}
        </span>
      </div>
      {s.timeline.length > 0 ? (
        <ol className="tl">
          {s.timeline.map((e, i) => (
            <Event key={e.id} e={e} isFirst={i === 0} />
          ))}
        </ol>
      ) : (
        <p className="muted small" style={{ marginTop: 14 }}>
          아직 분석 기록이 없습니다. 저장소 화면에서 먼저 분석해 두면 그 결과가 기준이 됩니다.
        </p>
      )}
      {s.last_note && <p className="muted small">마지막 확인 {timeText(s.last_check)} — {s.last_note}</p>}
      <div className="watch-actions">
        {s.confirmed && (
          <button className="btn quiet" onClick={() => onCheck(s.repo)}>
            지금 다시 검사
          </button>
        )}
        <button className="btn quiet" onClick={() => onRemove(s.repo)}>
          해지
        </button>
      </div>
    </div>
  );
}

export default function Subscribe({ conf, params }) {
  const [repos, setRepos] = useState([]);
  const [subs, setSubs] = useState(null);
  const [repo, setRepo] = useState("");
  const [email, setEmail] = useState("");
  const [msg, setMsg] = useState(MESSAGES[params.get("msg")] || null);
  const [busy, setBusy] = useState(false);

  const load = () => api.subscriptions().then((d) => setSubs(d.subscriptions)).catch((e) => setMsg(["alert", e.message]));

  useEffect(() => {
    api
      .repos()
      .then((d) => {
        // 분석을 끝낸 저장소만 신청할 수 있다(분석 결과가 알림의 기준점). 가장 최근에 분석한 것을 먼저 고른다
        const done = d.repos.filter((r) => r.latest && r.latest.counts).sort((x, y) => y.latest.id - x.latest.id);
        setRepos(done);
        // 결과 화면의 [알림 받기]로 왔으면 그 저장소를 고른다
        const want = params.get("repo");
        const pick = done.find((r) => r.full_name === want) || done[0];
        if (pick) setRepo(pick.full_name);
      })
      .catch((e) => setMsg(["alert", e.message]));
    load();
    // 감시는 서버가 한다 — 화면은 몇 초마다 새로 읽어 새 검사·메일을 바로 보여 준다(새로고침 필요 없음)
    const timer = setInterval(load, Math.min(5, conf.watch_seconds || 5) * 1000);
    return () => clearInterval(timer);
  }, []);

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    try {
      const r = await api.subscribe(repo, email);
      setMsg([
        "ok",
        r.mail === "sent"
          ? `${email}로 확인 메일을 보냈습니다. 메일의 링크를 눌러야 알림이 시작됩니다.`
          : `메일 계정이 설정되지 않아 확인 메일을 파일로 저장했습니다: ${r.file}`,
      ]);
      load();
    } catch (err) {
      setMsg(["alert", err.message]);
    }
    setBusy(false);
  };

  const remove = async (r) => {
    await api.unsubscribe(r);
    load();
  };

  const check = async (r) => {
    try {
      await api.checkNow(r);
      setMsg(["ok", `${r} 다시 검사를 시작했습니다. 아래 타임라인에 곧 나타납니다.`]);
    } catch (err) {
      setMsg(["alert", err.message]);
    }
  };

  return (
    <section>
      <div className="sub-layout">
        <div>
          <h1>알림 신청</h1>
          <p>
            코드가 바뀌거나(새 커밋) 새 보안 문제가 알려지면 저장소 <b>전체</b>를 다시 검사합니다. 지난번에 없던{" "}
            <span className="g-now">{NOW}</span>가 새로 생겼을 때만 메일을 보냅니다.
          </p>
          {conf.mail_mode === "file" && (
            <p className="note small">지금은 메일 계정이 없어 보낼 메일을 서버의 backend/outbox/ 폴더에 파일로 저장합니다.</p>
          )}
          <form className="sub-form" onSubmit={submit}>
            <label>
              저장소
              <select value={repo} onChange={(e) => setRepo(e.target.value)} required>
                {repos.map((r) => (
                  <option key={r.full_name} value={r.full_name}>
                    {r.full_name}
                  </option>
                ))}
              </select>
            </label>
            <label>
              받을 이메일
              <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="me@example.com" required />
            </label>
            {repos.length === 0 && (
              <p className="note small" style={{ margin: 0 }}>
                알림은 분석한 저장소만 신청할 수 있습니다. <a href="#/repos">저장소 화면</a>에서 먼저 분석해 주세요.
              </p>
            )}
            <button className="btn primary" disabled={busy || !repo}>
              {busy ? "보내는 중…" : "신청하고 확인 메일 받기"}
            </button>
          </form>
          <p className="muted small">남의 주소로 신청할 수 없게, 메일의 확인 링크를 눌러야 시작합니다. 모든 메일에 해지 링크가 있습니다.</p>
        </div>
        <div className="mail-preview" aria-label="알림 메일 예시">
          <header>
            <b>[OnlyWhatMatters] 저장소: 새로 즉시 조치 1건</b>
            알림 메일 예시 — 새로 위험해진 것만, 고칠 곳과 함께
          </header>
          <div>
            저장소를 다시 검사했더니(코드 변경) 새로 <span className="g-now">"{NOW}"</span>가 된 보안 문제가 있습니다.
            <br />
            <br />- 라이브러리·버전 · 보안 문제 번호
            <br />
            &nbsp;&nbsp;언제 위험한지 · 내 코드의 <span className="mono">파일:줄</span>
            <br />
            &nbsp;&nbsp;→ 몇 버전으로 올리면 해결되는지
            <br />
            <br />
            <span className="muted">전체 결과 링크 · 알림 그만 받기 링크</span>
          </div>
        </div>
      </div>

      {msg && (
        <p className={msg[0] === "ok" ? "note" : "alert"} style={{ marginTop: 20 }}>
          {msg[1]}
        </p>
      )}

      <h2>내 알림</h2>
      {subs === null && <p className="muted">불러오는 중…</p>}
      {subs && subs.length === 0 && <p className="empty">신청한 알림이 없습니다.</p>}
      {subs && subs.map((s) => <Watch key={s.repo} s={s} seconds={conf.watch_seconds} onCheck={check} onRemove={remove} />)}
    </section>
  );
}
