"""계산기: 사용자가 보낸 수식을 계산한다(버전을 고정하지 않은 앱)."""
import numexpr


def calculate(expression):
    return numexpr.evaluate(expression)
