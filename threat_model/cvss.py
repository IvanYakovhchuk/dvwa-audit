"""CVSS v3.1 Base Score calculator per FIRST CVSS v3.1 Specification."""

import math
import sys

WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
    "AC": {"L": 0.77, "H": 0.44},
    "PR_U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "PR_C": {"N": 0.85, "L": 0.68, "H": 0.50},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"N": 0.00, "L": 0.22, "H": 0.56},
    "I": {"N": 0.00, "L": 0.22, "H": 0.56},
    "A": {"N": 0.00, "L": 0.22, "H": 0.56},
}


def roundup(val: float) -> float:
    """Official FIRST CVSS v3.1 Roundup function (integer arithmetic to avoid FP drift)."""
    int_input = round(val * 100000)
    if (int_input % 10000) == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def parse_vector(vector: str) -> dict:
    parts = vector.strip().split("/")
    if not parts or parts[0] != "CVSS:3.1":
        raise ValueError(f"Unsupported CVSS vector prefix: {vector}")
    metrics = {}
    for p in parts[1:]:
        k, v = p.split(":", 1)
        metrics[k] = v
    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    missing = required - metrics.keys()
    if missing:
        raise ValueError(f"Missing CVSS metrics: {missing}")
    return metrics


def base_score(vector: str) -> float:
    m = parse_vector(vector)
    scope_changed = m["S"] == "C"

    av = WEIGHTS["AV"][m["AV"]]
    ac = WEIGHTS["AC"][m["AC"]]
    pr = WEIGHTS["PR_C" if scope_changed else "PR_U"][m["PR"]]
    ui = WEIGHTS["UI"][m["UI"]]
    c = WEIGHTS["C"][m["C"]]
    i = WEIGHTS["I"][m["I"]]
    a = WEIGHTS["A"][m["A"]]

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if not scope_changed:
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        return 0.0
    if not scope_changed:
        return roundup(min(impact + exploitability, 10.0))
    return roundup(min(1.08 * (impact + exploitability), 10.0))


def severity_uk(score: float) -> str:
    if score == 0.0:
        return "немає"
    if score <= 3.9:
        return "низький"
    if score <= 6.9:
        return "середній"
    if score <= 8.9:
        return "високий"
    return "критичний"


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python cvss.py <CVSS:3.1/...>")
        sys.exit(1)
    vec = sys.argv[1]
    sc = base_score(vec)
    print(vec)
    print(f"базова оцінка: {sc:.1f} ({severity_uk(sc)})")
