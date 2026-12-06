"""메일 보내기 — SMTP 설정이 있으면 보내고, 없으면 backend/outbox/에 .eml 파일로 저장한다(시연용 파일 모드).

메일에는 패키지·취약점 ID·등급·파일 경로·줄 번호와 링크만 담는다. 사용자 소스 줄은 담지 않는다.
"""

import re
import smtplib
import ssl
import time
from email.message import EmailMessage

from . import config

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def valid_email(addr):
    return bool(EMAIL_RE.match(addr or "")) and len(addr) <= 254


def send(to, subject, text):
    msg = EmailMessage()
    msg["From"] = config.MAIL_FROM
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(text)
    if config.SMTP_HOST:
        with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=30) as s:
            s.starttls(context=ssl.create_default_context())   # 인증서·호스트 이름을 확인해야 중간자가 비밀번호를 못 가로챈다
            if config.SMTP_USER:
                s.login(config.SMTP_USER, config.SMTP_PASSWORD)
            s.send_message(msg)
        return "sent"
    config.OUTBOX_DIR.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9]+", "_", to)[:40]
    path = config.OUTBOX_DIR / f"{time.strftime('%Y%m%d-%H%M%S')}_{safe}_{int(time.time() * 1000) % 1000:03d}.eml"
    path.write_bytes(bytes(msg))
    return str(path)


def confirm_mail(to, repo, token):
    link = f"{config.PUBLIC_URL}/api/subscriptions/confirm?token={token}"
    return send(to, f"[OnlyWhatMatters] {repo} 알림 신청 확인", f"""\
{repo} 저장소의 취약점 알림을 이 주소로 받겠다는 신청이 들어왔습니다.

본인이 신청한 것이 맞으면 아래 링크를 눌러 확인해 주세요. 확인 전에는 알림을 보내지 않습니다.
{link}

신청하지 않았다면 이 메일을 무시하세요.
""")


def alert_mail(to, repo, items, analysis_url, unsub_token, trigger):
    lines = []
    for it in items:
        lines.append(f"- {it['package']} {it['version']}  {it['id']}{' (' + it['cve'] + ')' if it['cve'] else ''}")
        if it.get("summary"):
            lines.append(f"    {it['summary']}")
        if it.get("condition"):
            lines.append(f"    위험한 조건: {it['condition']}")
        for h in it["hits"][:3]:
            where = f"{h['path']}:{h['line']}" if h["path"] else "(설정)"
            lines.append(f"    근거: {where}  {h['reason']}")
        if it.get("upgrade"):
            lines.append(f"    → {it['upgrade']}로 올리면 알려진 취약점 모두 해당 없음")
    body = "\n".join(lines)
    return send(to, f"[OnlyWhatMatters] {repo}: 새로 즉시 조치 {len(items)}건", f"""\
{repo} 저장소를 다시 검사했더니({trigger}) 새로 "즉시 조치"가 된 취약점이 있습니다.
코드가 취약한 함수를 실제로 부르고 있어 바로 고쳐야 하는 것입니다.

{body}

전체 결과: {analysis_url}

알림 그만 받기: {config.PUBLIC_URL}/api/subscriptions/unsubscribe?token={unsub_token}
""")
