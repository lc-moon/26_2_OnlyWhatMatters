"""계산기: 사용자가 보낸 수식을 계산한다."""
import numexpr


def calculate(expression):
    return numexpr.evaluate(expression)
