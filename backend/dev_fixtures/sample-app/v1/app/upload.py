"""업로드: 파일 이름을 안전하게 바꾼다."""
from werkzeug.utils import secure_filename


def clean_name(name):
    return secure_filename(name)
