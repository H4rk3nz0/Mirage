#!/usr/bin/env python3
"""Exact small-cache reference for causal deadline coverage versus byte hits.

The built-in demo is synthetic, not a native application measurement. Each case
is a separate isolated burst scenario; cases never compete for the same bytes.
Times are absolute seconds, supplied as JSON numbers or decimal strings. A body
opportunity helps only when arrival < commit and delivery <= deadline, in the
case's direction. A declared asset is an exact restoration model, not an asset
the ordinary application would necessarily fetch again.

Exhaustive subset enumeration is a reference method, not a novel algorithm.
At most 18 assets are supported. Storage does not account for model bootstrap
traffic unless the input budget and workload account for it separately.
"""

import argparse
import json
from decimal import Decimal
from fractions import Fraction
from pathlib import Path

if __package__:
    from .cover_frontier import time_ns
else:
    from cover_frontier import time_ns


MAX_ASSETS = 18
DIRECTIONS = {"up", "down"}


def fields(value, required, location):
    """Reject missing, unknown, or non-object schema entries."""
    if not isinstance(value, dict):
        raise ValueError(f"{location} must be an object")
    missing, extra = required - value.keys(), value.keys() - required
    if missing or extra:
        raise ValueError(
            f"{location}: missing fields {sorted(missing)}; unknown fields {sorted(extra)}"
        )


def nonnegative_int(value, location, positive=False):
    if type(value) is not int or value < (1 if positive else 0):
        kind = "positive" if positive else "nonnegative"
        raise ValueError(f"{location} must be a {kind} integer (not a boolean)")
    return value


def instant(value, location):
    if isinstance(value, bool) or not isinstance(value, (str, int, Decimal)):
        raise ValueError(f"{location} must be decimal seconds")
    try:
        result = time_ns(value)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"{location}: {exc}") from exc
    if result < 0:
        raise ValueError(f"{location} must be nonnegative")
    return result


def seconds(value):
    whole, remainder = divmod(value, 1_000_000_000)
    return str(whole) if not remainder else f"{whole}.{remainder:09d}".rstrip("0")


def validate(model):
    """Validate and normalize a model without treating cases as joint arrivals."""
    fields(model, {"assets", "opportunities", "cases", "cache_budget_bytes"}, "model")
    for key in ("assets", "opportunities", "cases"):
        if not isinstance(model[key], list):
            raise ValueError(f"{key} must be a list")
    if len(model["assets"]) > MAX_ASSETS:
        raise ValueError(f"at most {MAX_ASSETS} assets are supported")
    if not model["cases"]:
        raise ValueError("at least one case is required")
    budget = nonnegative_int(model["cache_budget_bytes"], "cache_budget_bytes")
    assets = {}
    for index, asset in enumerate(model["assets"]):
        where = f"assets[{index}]"
        fields(asset, {"id", "storage_bytes"}, where)
        name = asset["id"]
        if not isinstance(name, str) or not name or name.strip() != name:
            raise ValueError(f"{where}.id must be a nonempty string without outer whitespace")
        if name in assets:
            raise ValueError(f"duplicate asset id: {name}")
        assets[name] = nonnegative_int(asset["storage_bytes"], f"{where}.storage_bytes")
    names = sorted(assets)
    indexes = {name: index for index, name in enumerate(names)}
    opportunities = []
    for index, item in enumerate(model["opportunities"]):
        where = f"opportunities[{index}]"
        fields(item, {"asset", "commit_s", "delivery_s", "direction", "usable_bytes"}, where)
        if not isinstance(item["asset"], str) or item["asset"] not in indexes:
            raise ValueError(f"{where}.asset is not a declared asset id")
        if not isinstance(item["direction"], str) or item["direction"] not in DIRECTIONS:
            raise ValueError(f"{where}.direction must be up or down")
        commit = instant(item["commit_s"], f"{where}.commit_s")
        delivery = instant(item["delivery_s"], f"{where}.delivery_s")
        if delivery < commit:
            raise ValueError(f"{where}: delivery must not precede commit")
        size = nonnegative_int(item["usable_bytes"], f"{where}.usable_bytes")
        opportunities.append((indexes[item["asset"]], commit, delivery, item["direction"], size))
    cases = []
    for index, item in enumerate(model["cases"]):
        where = f"cases[{index}]"
        fields(item, {"arrival_s", "deadline_s", "direction", "bytes", "weight"}, where)
        if not isinstance(item["direction"], str) or item["direction"] not in DIRECTIONS:
            raise ValueError(f"{where}.direction must be up or down")
        arrival = instant(item["arrival_s"], f"{where}.arrival_s")
        deadline = instant(item["deadline_s"], f"{where}.deadline_s")
        if deadline <= arrival:
            raise ValueError(f"{where}: absolute deadline must exceed arrival")
        size = nonnegative_int(item["bytes"], f"{where}.bytes", positive=True)
        weight = nonnegative_int(item["weight"], f"{where}.weight")
        cases.append((arrival, deadline, item["direction"], size, weight))
    if not sum(case[4] for case in cases):
        raise ValueError("case weights must have a positive total")
    return names, [assets[name] for name in names], opportunities, cases, budget


def solve(model):
    """Enumerate feasible caches with exact weighted scores and stable tie breaks."""
    names, costs, opportunities, cases, budget = validate(model)
    contributions = [[0] * len(cases) for _ in names]
    raw = [0] * len(names)
    for asset, commit, delivery, direction, size in opportunities:
        # Byte hits count each declared opportunity once, never once per case.
        raw[asset] += size
        for index, (arrival, deadline, case_direction, _, _) in enumerate(cases):
            if direction == case_direction and arrival < commit and delivery <= deadline:
                contributions[asset][index] += size

    services = [0] * len(cases)
    storage = raw_bytes = previous = feasible = 0
    best_deadline = best_hits = None
    for sequence in range(1 << len(names)):
        mask = sequence ^ (sequence >> 1)
        if sequence:
            changed = mask ^ previous
            asset = changed.bit_length() - 1
            sign = 1 if mask & changed else -1
            storage += sign * costs[asset]
            raw_bytes += sign * raw[asset]
            for index, amount in enumerate(contributions[asset]):
                services[index] += sign * amount
        previous = mask
        if storage > budget:
            continue
        feasible += 1
        covered = sum(weight for amount, (_, _, _, size, weight) in zip(services, cases) if amount >= size)
        partial = sum(
            (Fraction(weight * min(amount, size), size)
             for amount, (_, _, _, size, weight) in zip(services, cases)),
            Fraction(),
        )
        selected = tuple(name for index, name in enumerate(names) if mask & (1 << index))
        candidate = (selected, storage, covered, partial, raw_bytes, services.copy())
        deadline_key = (covered, partial, raw_bytes, -storage)
        hit_key = (raw_bytes, covered, partial, -storage)
        if (best_deadline is None or deadline_key > best_deadline[0]
                or (deadline_key == best_deadline[0] and selected < best_deadline[1][0])):
            best_deadline = (deadline_key, candidate)
        if (best_hits is None or hit_key > best_hits[0]
                or (hit_key == best_hits[0] and selected < best_hits[1][0])):
            best_hits = (hit_key, candidate)

    total_weight = sum(case[4] for case in cases)

    def describe(winner):
        selected, storage, covered, partial, raw_bytes, service = winner[1]
        return {
            "selected_assets": list(selected),
            "storage_bytes": storage,
            "coverage_weight": covered,
            "total_case_weight": total_weight,
            "coverage_weight_fraction": str(Fraction(covered, total_weight)),
            "weighted_partial_score": str(partial),
            "normalized_partial_score": str(partial / total_weight),
            "raw_opportunity_bytes": raw_bytes,
            "per_case": [
                {
                    "case": index,
                    "arrival_s": seconds(arrival),
                    "deadline_s": seconds(deadline),
                    "direction": direction,
                    "required_bytes": size,
                    "weight": weight,
                    "service_bytes": amount,
                    "fully_covered": amount >= size,
                    "partial_fraction": str(Fraction(min(amount, size), size)),
                }
                for index, ((arrival, deadline, direction, size, weight), amount)
                in enumerate(zip(cases, service))
            ],
        }

    return {
        "method": "Exact exhaustive subsets; a reference objective comparison, not a novel algorithm.",
        "interpretation": "Each case is an isolated alternative burst; this does not schedule simultaneous cases or establish cover equivalence.",
        "raw_byte_definition": "Each declared native opportunity counted once for selected restoration assets, independently of case coverage.",
        "tie_breaks": "Deadline: coverage weight, exact capped partial score, raw bytes. Byte hits: raw bytes, coverage weight, partial score. Remaining ties: less storage, then lexicographic asset ids.",
        "cache_budget_bytes": budget,
        "asset_count": len(names),
        "case_count": len(cases),
        "feasible_caches": feasible,
        "deadline_winner": describe(best_deadline),
        "byte_hit_winner": describe(best_hits),
    }


def demo():
    """One large bulk opportunity versus ten small timely upstream opportunities."""
    model = {
        "assets": [{"id": name, "storage_bytes": 1048576} for name in ("A_bulk", "B_control")],
        "cache_budget_bytes": 1048576,
        "opportunities": [{"asset": "A_bulk", "commit_s": "0.1", "delivery_s": "0.2", "direction": "down", "usable_bytes": 1048576}],
        "cases": [{"arrival_s": "0", "deadline_s": "0.3", "direction": "down", "bytes": 65536, "weight": 1}],
    }
    for index in range(1, 11):
        model["opportunities"].append({"asset": "B_control", "commit_s": str(index), "delivery_s": f"{index}.050", "direction": "up", "usable_bytes": 8192})
        model["cases"].append({"arrival_s": f"{index - 1}.950", "deadline_s": f"{index}.100", "direction": "up", "bytes": 8192, "weight": 1})
    return model


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def invalid_constant(value):
    raise ValueError(f"nonfinite JSON number: {value}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, help="JSON model; omitted runs a synthetic illustration")
    args = parser.parse_args()
    try:
        model = demo() if args.model is None else json.loads(
            args.model.read_text(encoding="utf-8-sig"),
            parse_float=Decimal, parse_constant=invalid_constant,
            object_pairs_hook=unique_object,
        )
        result = {
            "status": "Synthetic illustration, not measurements." if args.model is None else "Input-model reference calculation, not a transport measurement or security guarantee.",
            "source": "built-in synthetic demo" if args.model is None else str(args.model),
            **solve(model),
        }
    except (ValueError, OSError, UnicodeError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
