// API 호출 — 상태를 바꾸는 요청에는 X-OWM 헤더를 붙인다(서버가 이 헤더 없는 요청은 거절: 다른 사이트의 몰래 요청 차단)
async function call(method, path, body) {
  const res = await fetch(path, {
    method,
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(method !== "GET" ? { "X-OWM": "1" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.detail || `요청 실패(${res.status})`);
    err.status = res.status;
    throw err;
  }
  return data;
}

export const api = {
  config: () => call("GET", "/api/config"),
  logout: () => call("POST", "/api/auth/logout"),
  repos: () => call("GET", "/api/repos"),
  startAnalysis: (repo) => call("POST", "/api/analyses", { repo }),
  analysis: (id) => call("GET", `/api/analyses/${id}`),
  subscriptions: () => call("GET", "/api/subscriptions"),
  subscribe: (repo, email) => call("POST", "/api/subscriptions", { repo, email }),
  unsubscribe: (repo) => call("POST", "/api/subscriptions/delete", { repo }),
  checkNow: (repo) => call("POST", "/api/subscriptions/check", { repo }),
};

// 등급 용어는 프로젝트 용어 그대로 쓴다
export const NOW = "즉시 조치";
export const UNSURE = "판단 불가";
export const SAFE = "여유 있음";
export const PENDING = "분석 중";
export const GRADE_ORDER = { [NOW]: 0, [UNSURE]: 1, [PENDING]: 2, [SAFE]: 3 };
export const GRADE_CLASS = { [NOW]: "now", [UNSURE]: "unsure", [SAFE]: "safe", [PENDING]: "pending" };

export const STATUS_TEXT = {
  queued: "대기 중",
  fetching: "저장소 받는 중",
  versions: "버전 확인 중",
  code: "코드 읽는 중",
  done: "완료",
  error: "오류",
};

export function timeText(sec) {
  if (!sec) return "";
  return new Date(sec * 1000).toLocaleString("ko-KR", { dateStyle: "short", timeStyle: "short" });
}
