import { useEffect, useState } from "react";
import { api } from "./api.js";
import Login from "./pages/Login.jsx";
import Repos from "./pages/Repos.jsx";
import Result from "./pages/Result.jsx";
import Subscribe from "./pages/Subscribe.jsx";

// 주소의 # 뒤를 화면 이름·인자·쿼리로 나눈다: #/result/12, #/subscribe?msg=confirmed
function parseHash() {
  const raw = window.location.hash.replace(/^#\/?/, "");
  const [path, query = ""] = raw.split("?");
  const [page = "", arg = ""] = path.split("/");
  return { page, arg, params: new URLSearchParams(query) };
}

export function go(to) {
  window.location.hash = to;
}

export default function App() {
  const [route, setRoute] = useState(parseHash());
  const [conf, setConf] = useState(null);

  useEffect(() => {
    const onHash = () => setRoute(parseHash());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  useEffect(() => {
    api.config().then(setConf).catch(() => setConf({ user: null }));
  }, [route.page]);

  if (!conf) return <div className="page muted">불러오는 중…</div>;

  const user = conf.user;
  let page = route.page || (user ? "repos" : "login");
  if (!user && page !== "login") page = "login";

  const logout = async () => {
    await api.logout();
    setConf({ ...conf, user: null });
    go("/login");
  };

  return (
    <div className="app">
      <header className="topbar">
        <a className="brand" href="#/repos">
          {/* 회색 막대 셋 중 하나만 빨강 — 여러 경고 중 중요한 것만 */}
          <span className="brand-mark" aria-hidden="true">
            <i />
            <i />
            <i />
          </span>
          OnlyWhatMatters
        </a>
        {user && (
          <nav>
            <a href="#/repos" className={page === "repos" || page === "result" ? "on" : ""}>
              저장소·분석
            </a>
            <a href="#/subscribe" className={page === "subscribe" ? "on" : ""}>
              알림 신청
            </a>
            <span className="who">
              {user.avatar && <img src={user.avatar} alt="" />}
              {user.login}
            </span>
            <button className="link" onClick={logout}>
              로그아웃
            </button>
          </nav>
        )}
      </header>
      {/* 화면이 바뀔 때마다 살짝 떠오르며 나타난다 */}
      <main className="page fade-in" key={page + route.arg}>
        {page === "login" && <Login conf={conf} params={route.params} />}
        {page === "repos" && <Repos conf={conf} />}
        {page === "result" && <Result id={route.arg} />}
        {page === "subscribe" && <Subscribe conf={conf} params={route.params} />}
      </main>
    </div>
  );
}
