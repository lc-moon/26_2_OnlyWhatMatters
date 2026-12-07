"""다운로드: 사용자가 요청한 파일을 업로드 폴더 안에서 찾는다."""
from werkzeug.security import safe_join

UPLOAD_DIR = "/srv/uploads"


def find_file(name):
    return safe_join(UPLOAD_DIR, name)
