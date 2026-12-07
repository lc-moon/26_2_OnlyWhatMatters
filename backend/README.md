# 최소 서비스 실행 방법

FastAPI(`backend/`) + React(`frontend/`). 분석은 CLI와 같은 코드(`onlywhatmatters/__main__.py`의 `analyze` → `judge_code`)를 그대로 불러 쓴다.

## 1. GitHub App 만들기 (한 번만)

OAuth App이 아니라 **GitHub App**이다. OAuth App에는 "비공개 저장소 읽기 전용" 권한이 없어서(`repo` 권한은 코드 쓰기까지 준다) 최소 권한을 지킬 수 없다.

GitHub → 오른쪽 위 프로필 → Settings → Developer settings → GitHub Apps → **New GitHub App**

| 칸 | 값 |
|---|---|
| GitHub App name | 아무 이름(전 세계에서 겹치지 않게, 예: `onlywhatmatters-내아이디`) |
| Homepage URL | `http://localhost:8000` |
| Callback URL | `http://localhost:8000/api/auth/callback` |
| Expire user authorization tokens | 체크된 그대로(서버가 갱신 토큰으로 새로 받는다) |
| Request user authorization (OAuth) during installation | 체크하지 않음 |
| Webhook → Active | **체크 해제** |
| Repository permissions | **Contents: Read-only**, Metadata: Read-only(자동). 나머지는 모두 No access |
| Account permissions | 모두 No access |
| Where can this GitHub App be installed? | Only on this account |

만든 뒤 화면에서
1. **Client ID**를 복사하고, **Generate a new client secret**으로 Client secret을 만들어 복사한다(다시 볼 수 없다). Private key는 필요 없다
2. 왼쪽 **Install App** → 내 계정 옆 Install → 분석할 저장소를 고른다(공개·비공개 모두 가능)
3. 앱 주소 `https://github.com/apps/<이름>`의 `<이름>` 부분을 적어 둔다

## 2. `backend/.env`

`backend/.env.example`을 `backend/.env`로 복사해 채운다(커밋되지 않는다).
- `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GITHUB_APP_SLUG`(위 `<이름>`)
- `SECRET_KEY`: `py -c "import secrets;print(secrets.token_urlsafe(32))"`의 출력
- `OWM_DATA_DIR`: OSV 덤프(`raw/`)와 DB 항목(`records/`)이 든 폴더. 비우면 저장소의 `data/`
- 메일: `SMTP_*`를 비우면 보낼 메일을 `backend/outbox/*.eml` 파일로 저장한다
- `OWM_ON_DEMAND`: `1`이면 DB에 없는 취약점의 취약 함수 정보를 그때 만든다(엔진 `scripts/on_demand.fill`, LLM 비용 발생). 기본 꺼짐 — 꺼져 있으면 지금처럼 판단 불가 그대로.
  켜져 있으면 결과에 "분석 준비 중" 띠·이름표가 뜨고, 스레드 하나가 한 번에 하나씩 만든 뒤 그 저장소를 다시 분석한다(화면이 새 결과로 넘어감, 저장소 목록엔 "새 분석 결과 있음").
  알림을 받는 저장소면 감시 경로로 다시 검사해 새 즉시 조치만 메일. 준비 상태는 메모리에만 있어 서버를 다시 켜면 사라진다
- `WATCH_SECONDS`: 저장소 변경·새 취약점 확인 간격(초). 기본 600, 시연 때는 5(확인 1번에 GitHub 요청 2번)

## 3. 실행

```
py -m pip install fastapi "uvicorn[standard]" cryptography python-dotenv requests packaging
cd frontend && npm install && npm run build && cd ..
py -m uvicorn backend.main:app --port 8000
```

브라우저에서 `http://localhost:8000`. 화면을 고치며 볼 때는 서버를 띄운 채 `cd frontend && npm run dev`(5173, `/api`는 8000으로 넘김).
단 GitHub 로그인 뒤 돌아오는 주소는 `PUBLIC_URL`(8000)이다.

시연 전에 리허설 기록을 지우려면 `py -m backend.reset 소유자/저장소` — 그 저장소의 분석 기록·알림 신청만 서비스 DB에서 지운다(GitHub 저장소·로그인 정보는 그대로).

## 개발용 시뮬레이션 서버

`py -m backend.devserver` → `http://localhost:8100`, 개발 패널 `http://localhost:8100/dev`.
진짜 GitHub·메일 없이 가상 사용자(dev-user, 저장소 0개인 newbie)와 가상 저장소 5개로 처음부터 끝까지 반복 시험한다. 분석은 진짜 엔진.
패널: 처음 상태로(전부 지우기) · DB에 없는 취약점 그때 만들기 켜기/끄기(가짜 fill: 8초 뒤 1건 만듦·나머지 정보 없음) · 예시 상태 채우기(분석 3개·알림 받는 중/확인 대기/없음 섞기) · PR 머지(새 커밋) · 새 취약점 등록 흉내 · 메일함(확인·해지 링크 동작).
DB `backend/dev.db`·메일 `backend/dev_outbox/`는 서비스와 따로이고 커밋하지 않는다. localhost가 아니면 켜지지 않는다.

## 4. 배포 (Azure for Students)

주소: `https://onlywhatmatters.eastasia.cloudapp.azure.com` (GitHub App의 Redirect URI에 `…/api/auth/callback`을 localhost와 함께 등록)

- 서버: 리소스 그룹 `owm-rg`, VM `owm-vm`(eastasia, Standard_B2ats_v2 메모리 1GB, Ubuntu 24.04, 스왑 2GB).
  학생 구독은 허용 지역이 5곳뿐이고 B1s는 한국 중부·홍콩 모두 용량 부족이라 이 크기를 썼다(둘 다 학생 무료 목록)
- 구성: Caddy(자동 HTTPS, 보안 헤더 — `/etc/caddy/Caddyfile`) → uvicorn `127.0.0.1:8000`(systemd `owm`, 재부팅·종료 시 자동 시작). Python 3.14(uv), 코드는 `~/owm`
- 올리는 법: 프로젝트 저장소가 공개라 푸시하지 않고 묶어서 복사한다
  ```
  tar -czf code.tgz backend/*.py onlywhatmatters frontend/dist      # 화면은 먼저 npm run build
  scp code.tgz owm@onlywhatmatters.eastasia.cloudapp.azure.com:~/
  ssh owm@… 'cd ~/owm && tar -xzf ~/code.tgz && sudo systemctl restart owm'
  ```
  데이터(`data/raw/PyPI_current.*`, `data/records/`)는 `~/owm/data/`에 같은 방식으로. 서버 `backend/.env`는 `PUBLIC_URL`만 배포 주소
- 그때 만들기·하루 갱신(엔진 `scripts/`)도 서버에 있고 평소엔 꺼 둔다. 켜고 끄기(서버 안에서): `~/owm/owm-switch.sh ondemand on|off`,
  `~/owm/owm-switch.sh daily on|off`(systemd 타이머 owm-daily 매일 04:30 KST·owm-collect 15분마다), `~/owm/owm-switch.sh status`.
  API 키는 사용자가 `~/owm/.env`(600)에 직접 넣는다. 작업 폴더 `~/owm-external`
- **한계(12/7 시험): 서버 지역(홍콩)에서는 Anthropic API가 막혀 있다**(키 없이도 403 forbidden "Request not allowed", 한국에선 정상).
  그래서 서버의 그때 만들기는 LLM 없이 엔진 추적만으로 항목을 만든다(표시 'LLM 정리 전'). LLM까지 쓰려면 API가 되는 지역으로 서버를 옮겨야 한다
- 한계: 서버의 OSV 덤프·DB 항목은 자동으로 갱신되지 않는다(하루 갱신은 노트북에서만) — "새 취약점" 감지는 데이터를 다시 올려야 동작

## 지키는 것 (CLAUDE.md 보안 요구사항)

- 사용자 코드는 실행하지 않고(ast만) LLM에 보내지 않는다 — 서비스는 엔진의 판정 함수만 부르고 LLM을 부르지 않는다
- 저장소는 tarball 하나를 메모리에서 열어 의존성 파일·`.py`(와 가상환경 표시 `pyvenv.cfg`)만 임시 폴더에 쓰고, 분석이 끝나면 바로 지운다
- DB(`backend/service.db`)에는 판정·파일 경로·줄 번호·라이브러리 이름·공개 권고문 요약만. GitHub 토큰은 암호화해 저장
- 분석·알림 신청 직전에 GitHub에서 그 저장소의 쓰기 권한을 다시 확인하고, 모든 조회는 로그인한 사용자 것만 돌려준다
- 분석 오류는 종류만 남긴다(메시지에 소스 줄이 섞일 수 있음). 접속 로그의 `code`·`state`·`token` 값은 가린다
- 저장소 목록 화면에서는 저장소마다 **파일 이름 목록만**(GitHub tree API, 코드 읽기 권한 안) 보고 라이브러리 목록 파일이 있는지 표시한다. 없으면 분석 버튼을 끈다. 파일 내용은 받지 않는다
- 압축 폭탄: 풀어 쓸 파일 하나 5MB·합계 200MB·개수 20,000을 넘으면 일부만 보지 않고 분석을 멈춘다(파일을 건너뛰면 호출을 놓쳐 '여유 있음'으로 오판할 수 있어서)
- 횟수 제한: 확인 메일은 사용자마다 10분에 3통·전체 1시간에 100통, '지금 다시 검사'는 같은 저장소가 검사 중이거나 동시 3개를 넘으면 거절(429)
- 메일은 STARTTLS 인증서·호스트 이름을 확인한다(앱 비밀번호를 중간자에게 넘기지 않게). 로그아웃 때 확인된 알림이 없으면 저장한 GitHub 토큰을 지운다
- 프로세스가 분석 도중 죽어 남은 받은 소스(`owm-src-*` 임시 폴더)는 서버가 시작할 때 지운다. API 문서(`/docs`·`/openapi.json`)는 내지 않는다
- 배포본 Caddy: HSTS·CSP·X-Frame-Options DENY·nosniff·Referrer-Policy, Server 헤더 제거, 접속 로그 끔(메일 링크 token 값이 남지 않게)
- 알림: 이메일 소유 확인 링크를 눌러야 시작, 모든 메일에 해지 링크. 링크 토큰은 해시로 찾는다(확인 토큰은 해시만, 해지 토큰은 메일마다 다시 쓰려고 암호화해 둠)
