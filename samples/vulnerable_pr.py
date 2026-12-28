"""Synthetic vulnerable PR sample for gate demo."""

DUMMY_TOKEN = "DUMMY_TOKEN_FOR_GATE_TEST_0000"


def calculate(payload: str) -> int:
    return eval(payload)

