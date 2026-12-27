#!/usr/bin/env python3
"""Calculate cover-service limits; optionally inspect native body opportunities.

Standard library only. The built-in examples are analytic illustrations, not
measurements. CSV input must come from application instrumentation, not inferred
ciphertext packet lengths. See docs/proteus-successor-study.md.
"""

import argparse
import csv
import json
import math
from decimal import Decimal, InvalidOperation
from pathlib import Path


NS = 1_000_000_000
DAY = 86_400


def time_ns(value):
    """Read seconds exactly, with at most nanosecond precision."""
    try:
        number = Decimal(value)
    except InvalidOperation as exc:
        raise ValueError(f"invalid time: {value}") from exc
    if not number.is_finite():
        raise ValueError(f"time must be finite with at most 9 decimals: {value}")
    numerator, denominator = number.as_integer_ratio()
    scaled, remainder = divmod(numerator * NS, denominator)
    if remainder:
        raise ValueError(f"time must be finite with at most 9 decimals: {value}")
    return scaled


def bernoulli_kl(q, p):
    """D(Bernoulli(q) || Bernoulli(p)), in nats."""
    if not 0 < p < 1 or not 0 <= q <= 1:
        raise ValueError("expected 0 < p < 1 and 0 <= q <= 1")
    first = 0 if q == 0 else q * math.log(q / p)
    second = 0 if q == 1 else (1 - q) * math.log((1 - q) / (1 - p))
    return first + second


def maximum_fast_probability(p, decisions, budget):
    """Optimal common high-service probability in the two-action toy model."""
    if decisions <= 0 or budget < 0:
        raise ValueError("decisions must be positive and budget nonnegative")
    if decisions * bernoulli_kl(1, p) <= budget:
        return 1.0
    low, high = p, 1.0
    for _ in range(100):
        middle = (low + high) / 2
        if decisions * bernoulli_kl(middle, p) <= budget:
            low = middle
        else:
            high = middle
    return low


def illustrations():
    """Return calculations with explicit assumptions and units."""
    daily_bytes = 2.5e9
    rate_mbps = daily_bytes * 8 / DAY / 1e6
    p, decisions, budget = 0.1, 60, 0.02
    slow, fast = 0.25, 25.0
    q = maximum_fast_probability(p, decisions, budget)
    return {
        "status": "analytic examples, not measured transport performance",
        "byte_budget": {
            "daily_decimal_GB": daily_bytes / 1e9,
            "continuous_wire_Mbit_s": rate_mbps,
            "active_seconds_at_wire_rate": {
                str(rate): daily_bytes * 8 / (rate * 1e6)
                for rate in (20, 50, 100)
            },
            "note": "Rate is total wire rate for this arithmetic; no free ACKs or retries.",
        },
        "arbitrary_burst_idle_floor": [
            {
                "burst_bytes": size,
                "deadline_s": delay,
                "minimum_usable_Mbit_s": size * 8 / delay / 1e6,
                "minimum_decimal_GB_day": size / delay * DAY / 1e9,
                "random_arrival_success_upper_bound_at_budget": min(
                    1, daily_bytes / DAY * delay / size
                ),
            }
            for size, delay in ((8192, 0.25), (65536, 0.1), (1048576, 0.25))
        ],
        "inner_queue_and_credit": {
            "credit_bytes": 65536,
            "credit_RTT_s": 0.1,
            "credit_rate_ceiling_Mbit_s": 65536 * 8 / 0.1 / 1e6,
            "FIFO_bytes": 262144,
            "FIFO_service_s_at_budget_rate": 262144 * 8 / (rate_mbps * 1e6),
            "FIFO_service_s_at_50_Mbit_s": 262144 * 8 / 50e6,
            "credit_bytes_needed_at_50_Mbit_s_100ms": 50e6 * 0.1 / 8,
        },
        "two_action_divergence_model": {
            "reference_fast_probability": p,
            "decision_count": decisions,
            "slow_service_Mbit_s": slow,
            "fast_service_Mbit_s": fast,
            "total_KL_budget_nats": budget,
            "maximum_fast_probability": q,
            "reference_mean_service_Mbit_s": slow + (fast - slow) * p,
            "maximum_mean_service_Mbit_s": slow + (fast - slow) * q,
            "KL_nats_if_fast_probability_is_half": decisions * bernoulli_kl(0.5, p),
            "note": "Exact for the symmetric toy reference's mean service, not a pointwise cap on adaptive choices or a network privacy certificate.",
        },
    }


def opportunity_samples(path, start, end):
    """Read payload cutoff and validated delivery times for body opportunities."""
    result = {"up": [], "down": []}
    with path.open(newline="", encoding="utf-8-sig") as source:
        reader = csv.DictReader(source)
        required = {"commit_s", "delivery_s", "direction", "usable_bytes"}
        if not required.issubset(reader.fieldnames or []):
            raise ValueError(f"CSV needs columns {sorted(required)}")
        for line, row in enumerate(reader, start=2):
            try:
                commit = time_ns(row["commit_s"])
                delivery = time_ns(row["delivery_s"])
                direction = row["direction"].strip()
                size = int(row["usable_bytes"])
                if direction not in result or size < 0 or not start <= commit <= delivery <= end:
                    raise ValueError("invalid direction/bytes or expected start <= commit <= delivery <= end")
                if size:
                    result[direction].append((commit, delivery, size))
            except (ValueError, TypeError, InvalidOperation) as exc:
                raise ValueError(f"{path}:{line}: {exc}") from exc
    for samples in result.values():
        samples.sort()
    return result


def weighted_quantile(segments, percentile):
    total = sum(weight for _, weight in segments)
    cumulative = 0
    for value, weight in sorted(segments):
        cumulative += weight
        if cumulative * 100 >= total * percentile:
            return value
    raise ValueError("empty service observation")


def service_windows(samples, start, end, window, burst):
    """Exact chunk eligibility, with arrivals uniform in recorded time.

    An opportunity can serve a fresh arrival only before its payload cutoff and
    if validated delivery falls before the arrival's deadline. Only full future
    windows count. Start/end come from the recording, not first/last packet.
    """
    if window <= 0 or window >= end - start:
        raise ValueError("window must be positive and shorter than observation")
    changes = {}
    for commit, delivery, size in samples:
        first = delivery - window
        if first < commit:
            changes[first] = changes.get(first, 0) + size
            changes[commit] = changes.get(commit, 0) - size
    last_arrival = end - window
    points = sorted({start, last_arrival} | {
        change for change in changes if start < change < last_arrival
    })
    level = sum(delta for change, delta in changes.items() if change <= start)
    segments = []
    for a, b in zip(points, points[1:]):
        if a != start:
            level += changes.get(a, 0)
        segments.append((level, b - a))
    endpoint = level + changes.get(last_arrival, 0)
    full_window_span = last_arrival - start
    return {
        "window_s": window / NS,
        "minimum_usable_bytes": min(value for value, _ in segments + [(endpoint, 0)]),
        "uniform_time_p01_bytes": weighted_quantile(segments, 1),
        "uniform_time_p05_bytes": weighted_quantile(segments, 5),
        "uniform_time_p50_bytes": weighted_quantile(segments, 50),
        "burst_bytes": burst,
        "uniform_time_fraction_with_enough_service": sum(
            weight for value, weight in segments if value >= burst
        ) / full_window_span,
        "excluded_end_arrival_span_s": window / NS,
    }


def analyze(path, start, end, windows, burst):
    if end <= start or burst <= 0:
        raise ValueError("end must exceed start; burst must be positive")
    samples = opportunity_samples(path, start, end)
    result = {
        "input": str(path),
        "start_s": start / NS,
        "end_s": end / NS,
        "interpretation": "Eligibility under the supplied atomic-chunk/timestamp model. Timestamp margins can undercount real opportunity; omitted backlog/credit can overstate proxy performance. No population or delay guarantee.",
        "directions": {},
    }
    for direction, events in samples.items():
        total = sum(size for _, delivery, size in events if start < delivery <= end)
        result["directions"][direction] = {
            "events": len(events),
            "usable_bytes": total,
            "usable_mean_Mbit_s": total * 8 / ((end - start) / NS) / 1e6,
            "windows": [service_windows(events, start, end, w, burst) for w in windows],
        }
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--opportunities", type=Path)
    parser.add_argument("--start-s")
    parser.add_argument("--end-s")
    parser.add_argument("--window-s", nargs="+", default=["0.1", "0.25", "1", "5"])
    parser.add_argument("--burst-bytes", type=int, default=65536)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        result = {"illustrations": illustrations()}
        if args.opportunities:
            if args.start_s is None or args.end_s is None:
                parser.error("--opportunities requires explicit --start-s and --end-s")
            result["observed_service"] = analyze(
                args.opportunities, time_ns(args.start_s), time_ns(args.end_s),
                [time_ns(value) for value in args.window_s], args.burst_bytes,
            )
        elif args.start_s is not None or args.end_s is not None:
            parser.error("observation boundaries require --opportunities")
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    output = json.dumps(result, indent=2, allow_nan=False) + "\n"
    if args.output:
        args.output.write_text(output, encoding="utf-8")
    else:
        print(output, end="")


if __name__ == "__main__":
    main()
