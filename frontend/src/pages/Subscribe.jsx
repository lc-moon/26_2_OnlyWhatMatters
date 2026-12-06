import { useEffect, useState } from "react";
import { api, timeText } from "../api.js";

const MESSAGES = {
  confirmed: ["ok", "이메일 확인이 끝났습니다. 이제 새로 즉시 조치가 생기면 메일을 보냅니다."],
  unsubscribed: ["ok", "알림을 해지했습니다."],
  "bad-link": ["alert", "링크가 올바르지 않거나 이미 사용되었습니다."],
};

export default function Subscribe({ conf, params }) {
  const [repos, setRepos] = useState([]);
  const [subs, setSubs] = useState([]);
  const [repo, setRepo] = useState("");
  const [email, setEmail] = useState("");
  const [msg, setMsg] = useState(MESSAGES[params.get("msg")] || null);
  const [busy, setBusy] = useState(false);

  const load = () => {
    api.subscriptions().then((d) => setSubs(d.subscriptions)).catch((e) => setMsg(["alert", e.message]));
  };

  useEffect(() => {
    api
      .repos()
      .then((d) => {
        setRepos(d.repos);
        if (d.repos[0]) setRepo(d.repos[0].full_name);
      })
      .catch((e) => setMsg(["alert", e.message]));
    load();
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
      // 다시 검사는 뒤에서 돈다 — 몇 초마다 목록을 새로 읽어 결과 한 줄을 보여 준다
      [3, 8, 15, 25, 40].forEach((sec) => setTimeout(load, sec * 1000));
      setMsg(["ok", `${r} 다시 검사를 시작했습니다. 끝나면 저장소 화면의 최근 분석에 나타나고, 새로 즉시 조치가 생겼으면 메일이 갑니다.`]);
    } catch (err) {
      setMsg(["alert", err.message]);
    }
  };

  return (
    <section>
      <h1>알림 신청</h1>
      <p className="muted">
        저장소가 바뀌거나(새 커밋) 새 취약점이 등록되면 저장소 <b>전체</b>를 다시 검사합니다. 지난 검사에 없던{" "}
        <b className="g now">즉시 조치</b>가 생겼을 때만 메일을 보냅니다. 확인 간격: {conf.watch_seconds >= 60 ? `${Math.round(conf.watch_seconds / 60)}분` : `${conf.watch_seconds}초`}.
        {conf.mail_mode === "file" && " (지금은 메일 계정이 없어 보낼 메일을 서버의 backend/outbox/ 폴더에 파일로 저장합니다)"}
      </p>
      {msg && <p className={msg[0] === "ok" ? "note" : "alert"}>{msg[1]}</p>}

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
          이메일
          <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="me@example.com" required />
        </label>
        <button className="btn primary" disabled={busy || !repo}>
          {busy ? "보내는 중…" : "신청(확인 메일 받기)"}
        </button>
      </form>
      <p className="muted small">남의 주소로 신청할 수 없도록, 메일의 확인 링크를 눌러야 알림이 시작됩니다. 모든 알림 메일에 해지 링크가 들어 있습니다.</p>

      <h2>내 알림</h2>
      {subs.length === 0 ? (
        <p className="muted">신청한 알림이 없습니다.</p>
      ) : (
        <table className="repos">
          <thead>
            <tr>
              <th>저장소</th>
              <th>이메일</th>
              <th>상태</th>
              <th>마지막 검사</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {subs.map((s) => (
              <tr key={s.repo}>
                <td>
                  <b>{s.repo}</b>
                </td>
                <td>{s.email}</td>
                <td>{s.confirmed ? `확인됨 · 즉시 조치 ${s.now_count}건 기준` : "메일 확인 대기"}</td>
                <td>
                  {s.last_check ? timeText(s.last_check) : "-"}
                  {s.last_note && <div className="muted small">{s.last_note}</div>}
                </td>
                <td className="right">
                  {s.confirmed && (
                    <button className="btn" onClick={() => check(s.repo)}>
                      지금 다시 검사
                    </button>
                  )}{" "}
                  <button className="btn" onClick={() => remove(s.repo)}>
                    해지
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
