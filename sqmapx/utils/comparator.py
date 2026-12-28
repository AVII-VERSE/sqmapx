import difflib

def similarity(a: str, b: str) -> float:
    if not a and not b:
        return 1.0
    return difflib.SequenceMatcher(None, a, b).ratio()

def length_delta(base: int, test: int) -> float:
    if base == 0:
        return 0.0
    return abs(test - base) / base
