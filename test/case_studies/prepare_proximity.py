#!/usr/bin/env python3
"""Match GeoLife observations in public time windows and export party inputs."""

import argparse
import csv
import math
from pathlib import Path
import random


def trajectory_points(data, window):
    for path in sorted(data.glob("[0-9][0-9][0-9]/Trajectory/*.plt")):
        side = int(path.parents[1].name) % 2
        with path.open() as trajectory:
            for _ in range(6):
                next(trajectory, None)
            for line in trajectory:
                if not line.strip():
                    continue
                latitude, longitude, _, _, _, date, time = line.strip().split(",")
                latitude, longitude = float(latitude), float(longitude)
                if 39.65 <= latitude <= 40.15 and 116.08 <= longitude <= 116.72:
                    second = int(time[6:8])
                    yield (date, time[:5], second // window), side, (second, latitude, longitude)


def project(point):
    _, latitude, longitude = point
    meters_per_degree = math.pi * 6_371_008.8 / 180
    return ((longitude - 116.4) * math.cos(math.radians(39.9)) * meters_per_degree,
            (latitude - 39.9) * meters_per_degree)


def prepare(args):
    thresholds = [radius * radius // (4 << args.scale) for radius in args.radii]
    if not 0 < thresholds[0] <= thresholds[-1] <= 1 << 14 or sorted(set(thresholds)) != thresholds:
        raise ValueError("Radii must yield increasing, positive thresholds no greater than 16384")

    windows = {}
    for timestamp, side, point in trajectory_points(args.data, args.window):
        pair = windows.setdefault(timestamp, [None, None])
        if pair[side] is None or point[0] < pair[side][0]:
            pair[side] = point

    matched = sorted(timestamp for timestamp, pair in windows.items() if None not in pair)
    if len(matched) < args.pairs:
        raise ValueError(f"Found {len(matched)} matched windows, need {args.pairs}")
    selected = random.Random(args.seed).sample(matched, args.pairs)

    args.output.mkdir(parents=True, exist_ok=True)
    with (args.output / "a.txt").open("w") as alice, \
         (args.output / "b.txt").open("w") as bob, \
         (args.output / "reference.csv").open("w", newline="") as reference:
        writer = csv.writer(reference, lineterminator="\n")
        writer.writerow(("pair", "distance_m", "level_fixed", "level_double"))
        for index, timestamp in enumerate(selected):
            a, b = map(project, windows[timestamp])
            ax, ay = (round(coordinate / 2) for coordinate in a)
            bx, by = (round(coordinate / 2) for coordinate in b)
            if not all(-16384 <= value < 16384 for value in (ax, ay, bx, by)):
                raise ValueError(f"Pair {index} exceeds the centered coordinate range")
            dx, dy = ax - bx, ay - by
            squared = sum(min((delta * delta) >> args.scale, 1 << 14) for delta in (dx, dy))
            distance = math.dist(a, b)
            alice.write(f"{ax} {ay}\n")
            bob.write(f"{bx} {by}\n")
            writer.writerow((index, distance, sum(squared < t for t in thresholds),
                             sum(distance < radius for radius in args.radii)))
    print(f"Wrote {len(selected)} of {len(matched)} matched windows to {args.output}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data", type=Path, help="GeoLife Data directory")
    parser.add_argument("output", type=Path)
    parser.add_argument("--pairs", type=int, default=10_000)
    parser.add_argument("--window", type=int, default=5, help="seconds per window")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--scale", type=int, default=4)
    parser.add_argument("--radii", type=int, nargs="+", default=[50, 100, 500, 1000])
    args = parser.parse_args()
    if args.pairs < 1 or args.window < 1 or 60 % args.window or not 0 <= args.scale <= 30:
        parser.error("pairs must be positive, window must divide 60, scale must be in [0, 30]")
    if len(args.radii) > 255 or any(radius <= 0 for radius in args.radii):
        parser.error("provide 1 to 255 positive radii")
    prepare(args)
