"""Калькулятор базової оцінки CVSS v3.1 (FIRST, специфікація 3.1, розд. 7)."""
import math
import sys

W = {"AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44},
     "UI": {"N": .85, "R": .62}, "CIA": {"H": .56, "L": .22, "N": 0}}
PR = {"U": {"N": .85, "L": .62, "H": .27}, "C": {"N": .85, "L": .68, "H": .5}}


def roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def base_score(vector: str) -> float:
    m = dict(p.split(":") for p in vector.split("/")[1:])
    iss = 1 - (1 - W["CIA"][m["C"]]) * (1 - W["CIA"][m["I"]]) * (1 - W["CIA"][m["A"]])
    imp = 6.42 * iss if m["S"] == "U" else 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15
    expl = 8.22 * W["AV"][m["AV"]] * W["AC"][m["AC"]] * PR[m["S"]][m["PR"]] * W["UI"][m["UI"]]
    if imp <= 0:
        return 0.0
    return roundup(min(imp + expl, 10)) if m["S"] == "U" else roundup(min(1.08 * (imp + expl), 10))


def level(s: float) -> str:
    return "немає" if s == 0 else "низький" if s < 4 else "середній" if s < 7 else "високий" if s < 9 else "критичний"


if __name__ == "__main__":
    for v in sys.argv[1:]:
        s = base_score(v)
        print(f"{v}  {s}  {level(s)}")
