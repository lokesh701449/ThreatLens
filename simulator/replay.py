"""Replay NSL-KDD rows as simulated live traffic against the ThreatLens API."""

import argparse
from collections import Counter
import os
import random
import sys
import time
from typing import Any

import pandas as pd
import requests

from ml.schema import FEATURES, load_dataset

RANDOM_SEED = 42
DEFAULT_FILE = "data/KDDTest+.txt"
DEFAULT_API_URL = os.getenv("API_URL", "http://127.0.0.1:8000").rstrip("/")
DST_IP = "10.0.1.10"
ATTACKER_IPS = [
    "203.0.113.10",
    "203.0.113.11",
    "203.0.113.12",
    "203.0.113.13",
    "203.0.113.14",
]


def parse_args() -> argparse.Namespace:
    """Parse command-line options for the traffic replay simulator."""
    parser = argparse.ArgumentParser(
        description="Replay NSL-KDD connection records to the ThreatLens FastAPI backend."
    )
    parser.add_argument(
        "--file",
        default=DEFAULT_FILE,
        help=f"Path to NSL-KDD dataset file (default: {DEFAULT_FILE})",
    )
    parser.add_argument(
        "--scenario",
        choices=["demo", "normal-only", "attack-only", "mixed"],
        default="mixed",
        help="Traffic scenario to replay (default: mixed)",
    )
    parser.add_argument(
        "--rate",
        type=float,
        default=5.0,
        help="Rows per second to send for non-demo scenarios (default: 5)",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Maximum total number of rows to send (default: unlimited)",
    )
    parser.add_argument(
        "--username",
        default=os.getenv("THREATLENS_USERNAME"),
        help="ThreatLens username for API authentication (or set THREATLENS_USERNAME).",
    )
    parser.add_argument(
        "--password",
        default=os.getenv("THREATLENS_PASSWORD"),
        help="ThreatLens password for API authentication (or set THREATLENS_PASSWORD).",
    )
    return parser.parse_args()


def pick_src_ip(true_label: str, rng: random.Random) -> str:
    """Assign a simulated source IP based on whether the row is Normal or an attack."""
    if true_label == "Normal":
        return f"10.0.0.{rng.randint(2, 60)}"
    return rng.choice(ATTACKER_IPS)


def build_payload(row: pd.Series, true_label: str, rng: random.Random) -> dict[str, Any]:
    """Build a POST /predict request body using only the 41 features (never the label)."""
    features = {
        col: (str(row[col]) if isinstance(row[col], str) else float(row[col]))
        for col in FEATURES
    }
    return {
        "src_ip": pick_src_ip(true_label, rng),
        "dst_ip": DST_IP,
        "features": features,
    }


def wait_for_api(
    session: requests.Session, api_url: str, max_retries: int = 5, delay: float = 1.5
) -> None:
    """Verify the API is reachable, retrying a few times before exiting on failure."""
    health_url = f"{api_url}/health"
    for attempt in range(1, max_retries + 1):
        try:
            resp = session.get(health_url, timeout=3.0)
            resp.raise_for_status()
            data = resp.json()
            if not data.get("model_loaded", False):
                print("Error: API is up, but model is not loaded.", file=sys.stderr)
                sys.exit(1)
            return
        except requests.RequestException as exc:
            print(
                f"API unreachable at {health_url} (attempt {attempt}/{max_retries}): {exc}",
                file=sys.stderr,
            )
            if attempt < max_retries:
                time.sleep(delay)

    print(
        f"Error: Could not connect to ThreatLens API at {api_url}. Start uvicorn first.",
        file=sys.stderr,
    )
    sys.exit(1)


def authenticate_session(
    session: requests.Session,
    api_url: str,
    username: str | None,
    password: str | None,
) -> str:
    """Authenticate against POST /auth/login and return the session CSRF token."""
    from getpass import getpass

    resolved_user = (username or "").strip() or input("ThreatLens username: ").strip()
    resolved_pw = password or getpass("ThreatLens password: ")
    try:
        resp = session.post(
            f"{api_url}/auth/login",
            json={"username": resolved_user, "password": resolved_pw},
            timeout=5.0,
        )
        resp.raise_for_status()
        data = resp.json()
        csrf_token = str(data.get("csrf_token") or "")
        if not csrf_token:
            raise RuntimeError("Missing csrf_token from login response.")
        session.headers["X-CSRF-Token"] = csrf_token
        return csrf_token
    except (requests.RequestException, RuntimeError) as exc:
        print(f"Error: ThreatLens authentication failed: {exc}", file=sys.stderr)
        sys.exit(1)


def send_prediction(
    session: requests.Session,
    api_url: str,
    payload: dict[str, Any],
    max_retries: int = 3,
) -> dict[str, Any]:
    """Send one flow to POST /predict with brief retries on transient connection errors."""
    predict_url = f"{api_url}/predict"
    for attempt in range(1, max_retries + 1):
        try:
            resp = session.post(predict_url, json=payload, timeout=5.0)
            resp.raise_for_status()
            return resp.json()
        except requests.RequestException as exc:
            if attempt == max_retries:
                print(
                    f"\nError: Lost connection to API at {predict_url}: {exc}",
                    file=sys.stderr,
                )
                sys.exit(1)
            time.sleep(1.0)
    raise RuntimeError("Unreachable")


def fetch_active_blocks(session: requests.Session, api_url: str) -> int:
    """Query current active blocklist count from GET /blocklist."""
    try:
        resp = session.get(f"{api_url}/blocklist", timeout=3.0)
        resp.raise_for_status()
        return len(resp.json())
    except requests.RequestException:
        return -1


def select_indices(
    y: pd.Series, filter_mode: str, count: int | None, seed: int
) -> list[int]:
    """Select reproducible row indices for normal, dos, attack, or mixed subsets."""
    if filter_mode == "normal":
        pool = y[y == "Normal"].index.tolist()
    elif filter_mode == "dos":
        pool = y[y == "DoS"].index.tolist()
    elif filter_mode == "attack":
        pool = y[y != "Normal"].index.tolist()
    elif filter_mode == "mixed":
        pool = y.index.tolist()
    else:
        raise ValueError(f"Unknown filter_mode: {filter_mode}")

    if not pool:
        raise ValueError(f"No rows available for filter_mode={filter_mode!r}")

    rng = random.Random(seed)
    shuffled = pool.copy()
    rng.shuffle(shuffled)

    if count is None:
        return shuffled

    # Repeat cleanly if requested count exceeds subset length.
    selected: list[int] = []
    while len(selected) < count:
        selected.extend(shuffled)
    return selected[:count]


def build_schedule(
    y: pd.Series, scenario: str, rate: float, limit: int | None
) -> list[tuple[str, list[int], float]]:
    """Build replay phases as (phase_name, row_indices, rows_per_second)."""
    if scenario == "demo":
        phases: list[tuple[str, list[int], float]] = [
            ("Phase 1: Normal-only (20s @ 5/s)", select_indices(y, "normal", 100, RANDOM_SEED), 5.0),
            ("Phase 2: DoS burst (15s @ 15/s)", select_indices(y, "dos", 225, RANDOM_SEED + 1), 15.0),
            ("Phase 3: Mixed traffic (20s @ 5/s)", select_indices(y, "mixed", 100, RANDOM_SEED + 2), 5.0),
        ]
        if limit is not None:
            capped: list[tuple[str, list[int], float]] = []
            remaining = limit
            for name, indices, phase_rate in phases:
                if remaining <= 0:
                    break
                take = indices[:remaining]
                capped.append((name, take, phase_rate))
                remaining -= len(take)
            return capped
        return phases

    mode_map = {
        "normal-only": "normal",
        "attack-only": "attack",
        "mixed": "mixed",
    }
    indices = select_indices(y, mode_map[scenario], limit, RANDOM_SEED)
    return [(f"Scenario: {scenario}", indices, rate)]


def format_actions(counts: Counter[str]) -> str:
    """Format action counts cleanly for terminal output."""
    ordered = ["allowed", "logged", "flagged", "blocked", "dropped_blocked_ip"]
    return ", ".join(f"{name}={counts[name]}" for name in ordered)


def main() -> None:
    """Load dataset, check API health, replay selected scenario, and report results."""
    args = parse_args()
    if args.rate <= 0:
        print("Error: --rate must be positive.", file=sys.stderr)
        sys.exit(1)
    if args.limit is not None and args.limit <= 0:
        print("Error: --limit must be positive.", file=sys.stderr)
        sys.exit(1)

    print(f"Loading dataset from {args.file} using ml.schema...")
    X, y = load_dataset(args.file)
    phases = build_schedule(y, args.scenario, args.rate, args.limit)
    total_planned = sum(len(indices) for _, indices, _ in phases)

    rng = random.Random(RANDOM_SEED)
    action_counts: Counter[str] = Counter()
    confusion_pairs: Counter[tuple[str, str]] = Counter()
    rows_sent = 0

    with requests.Session() as session:
        wait_for_api(session, DEFAULT_API_URL)
        authenticate_session(session, DEFAULT_API_URL, args.username, args.password)
        print(
            f"Connected to {DEFAULT_API_URL}. Starting '{args.scenario}' "
            f"({total_planned} rows)..."
        )

        last_summary_time = time.monotonic()

        for phase_name, indices, phase_rate in phases:
            print(f"\n--> {phase_name}")
            interval = 1.0 / phase_rate
            next_send = time.monotonic()

            for idx in indices:
                now = time.monotonic()
                if now < next_send:
                    time.sleep(next_send - now)
                next_send += interval

                true_label = str(y.iloc[idx])
                payload = build_payload(X.iloc[idx], true_label, rng)
                result = send_prediction(session, DEFAULT_API_URL, payload)

                rows_sent += 1
                action = str(result["action"])
                action_counts[action] += 1

                pred_label = result.get("label") or "DROPPED"
                confusion_pairs[(true_label, pred_label)] += 1

                if time.monotonic() - last_summary_time >= 5.0:
                    active_blocks = fetch_active_blocks(session, DEFAULT_API_URL)
                    print(
                        f"[Summary] sent={rows_sent}/{total_planned} | "
                        f"{format_actions(action_counts)} | "
                        f"active_blocks={active_blocks}"
                    )
                    last_summary_time = time.monotonic()

        final_blocks = fetch_active_blocks(session, DEFAULT_API_URL)

    print("\n=== Replay Complete ===")
    print(f"Total rows sent: {rows_sent}")
    print(f"Actions:         {format_actions(action_counts)}")
    print(f"Active blocks:   {final_blocks}")

    true_attacks = sum(
        count for (true_lbl, _), count in confusion_pairs.items() if true_lbl != "Normal"
    )
    true_normal = rows_sent - true_attacks
    correct_classified = sum(
        count
        for (true_lbl, pred_lbl), count in confusion_pairs.items()
        if pred_lbl == true_lbl
    )
    evaluated_rows = sum(
        count for (_, pred_lbl), count in confusion_pairs.items() if pred_lbl != "DROPPED"
    )

    print("\nTrue vs Predicted Summary (label never sent to API):")
    print(f"  True Normal rows sent: {true_normal}")
    print(f"  True Attack rows sent: {true_attacks}")
    print(f"  Rows classified by ML: {evaluated_rows}")
    print(f"  Rows dropped by block: {rows_sent - evaluated_rows}")
    if evaluated_rows > 0:
        print(
            f"  Exact 5-class match on classified rows: "
            f"{correct_classified}/{evaluated_rows} "
            f"({correct_classified / evaluated_rows:.2%})"
        )


if __name__ == "__main__":
    main()
