"""HTML 정리: 설정에 적힌 이름의 정리 함수를 불러 쓴다."""
import lxml_html_clean


def clean(html, how):
    return getattr(lxml_html_clean, how)(html)
