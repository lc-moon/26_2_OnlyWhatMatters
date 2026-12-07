"""라이브러리 목록 파일(requirements.txt 등)이 없는 앱 — 분석 버튼이 꺼져야 한다."""
import numexpr


def calculate(expression):
    return numexpr.evaluate(expression)
