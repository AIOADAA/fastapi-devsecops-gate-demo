"""Synthetic patched PR sample for gate demo."""


def calculate(payload: str) -> int:
    if not payload.isdigit():
        raise ValueError("digits only")
    return int(payload)

