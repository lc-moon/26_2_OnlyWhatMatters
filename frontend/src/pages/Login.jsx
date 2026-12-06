const ERRORS = {
  state: "로그인 요청이 만료되었거나 올바르지 않습니다. 다시 시도해 주세요.",
  token: "GitHub에서 로그인 정보를 받지 못했습니다. 다시 시도해 주세요.",
};

export default function Login({ conf, params }) {
  const error = ERRORS[params.get("error")];
  return (
    <section className="login">
      <h1>내 코드가 실제로 쓰는 취약점만</h1>
      <p className="lead">
        의존성의 알려진 취약점을 버전만 보고 모두 경고하지 않습니다. 내 코드가 그 취약한 함수를 실제로 부르는지까지 보고
        <b className="g now"> 즉시 조치</b> · <b className="g unsure">판단 불가</b> · <b className="g safe">여유 있음</b>으로 나눕니다.
      </p>
      {error && <p className="alert">{error}</p>}
      {!conf.ready && <p className="alert">서버 설정이 끝나지 않았습니다(backend/.env 확인).</p>}
      <a className="btn primary big" href="/api/auth/login">
        GitHub로 로그인
      </a>
      <ul className="promises">
        <li>코드는 실행하지 않고 읽기만 합니다(파이썬 ast 정적 분석).</li>
        <li>코드는 AI(LLM)에 보내지 않습니다. AI는 공개 취약점 문서만 읽습니다.</li>
        <li>의존성 파일과 .py 파일만 받아 분석이 끝나면 바로 지웁니다. 저장하는 것은 판정과 파일 경로·줄 번호뿐입니다.</li>
        <li>본인이 쓰기 권한을 가진 저장소만 분석합니다. GitHub 권한은 코드 읽기·저장소 정보 읽기만 받습니다.</li>
      </ul>
    </section>
  );
}
