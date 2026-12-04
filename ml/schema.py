"""Shared NSL-KDD schema, feature order, and attack-to-class label mapping."""

from pathlib import Path
import pandas as pd

# Exact 41 feature columns in the order they appear in KDDTrain+.txt and KDDTest+.txt.
FEATURES: list[str] = [
    "duration",
    "protocol_type",
    "service",
    "flag",
    "src_bytes",
    "dst_bytes",
    "land",
    "wrong_fragment",
    "urgent",
    "hot",
    "num_failed_logins",
    "logged_in",
    "num_compromised",
    "root_shell",
    "su_attempted",
    "num_root",
    "num_file_creations",
    "num_shells",
    "num_access_files",
    "num_outbound_cmds",
    "is_host_login",
    "is_guest_login",
    "count",
    "srv_count",
    "serror_rate",
    "srv_serror_rate",
    "rerror_rate",
    "srv_rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "srv_diff_host_rate",
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
]

# The 3 categorical features; the remaining 38 features are numeric.
CATEGORICAL: list[str] = ["protocol_type", "service", "flag"]
NUMERIC: list[str] = [col for col in FEATURES if col not in CATEGORICAL]

# Raw NSL-KDD files have 43 comma-separated columns with no header row.
ALL_COLUMNS: list[str] = FEATURES + ["label", "difficulty"]

# Exact 5 target classes in fixed order.
CLASSES: list[str] = ["Normal", "DoS", "Probe", "R2L", "U2R"]

# Attack name -> high-level class mapping from PROJECT_SPEC.md Section 5.3.
ATTACK_GROUPS: dict[str, list[str]] = {
    "Normal": ["normal"],
    "DoS": [
        "back",
        "land",
        "neptune",
        "pod",
        "smurf",
        "teardrop",
        "apache2",
        "mailbomb",
        "processtable",
        "udpstorm",
        "worm",
    ],
    "Probe": ["ipsweep", "nmap", "portsweep", "satan", "mscan", "saint"],
    "R2L": [
        "ftp_write",
        "guess_passwd",
        "imap",
        "multihop",
        "phf",
        "spy",
        "warezclient",
        "warezmaster",
        "httptunnel",
        "named",
        "sendmail",
        "snmpgetattack",
        "snmpguess",
        "xlock",
        "xsnoop",
    ],
    "U2R": [
        "buffer_overflow",
        "loadmodule",
        "perl",
        "rootkit",
        "ps",
        "sqlattack",
        "xterm",
    ],
}

ATTACK_TO_CLASS: dict[str, str] = {
    attack_name: group_name
    for group_name, names in ATTACK_GROUPS.items()
    for attack_name in names
}


def map_labels(raw_labels: pd.Series) -> pd.Series:
    """Map raw NSL-KDD attack names to the 5 target classes.

    Raises ValueError listing any unknown attack names instead of guessing.
    """
    cleaned = raw_labels.astype(str).str.strip()
    unknown = sorted(set(cleaned.unique()) - set(ATTACK_TO_CLASS.keys()))
    if unknown:
        raise ValueError(f"Unknown attack names found in dataset: {unknown}")
    return cleaned.map(ATTACK_TO_CLASS)


def load_dataset(filepath: str | Path) -> tuple[pd.DataFrame, pd.Series]:
    """Load an NSL-KDD .txt file, drop difficulty, and return (X, y)."""
    df = pd.read_csv(filepath, header=None, names=ALL_COLUMNS)
    df = df.drop(columns=["difficulty"])
    X = df[FEATURES].copy()
    y = map_labels(df["label"])
    return X, y
