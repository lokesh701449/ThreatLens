"""Reproducible downloader and Zeek 9.0.2 JSON extractor for selected IoT-23 scenarios."""

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

IOT23_BASE_URL = (
    "https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/"
)
EXPECTED_TOTAL_RAW_MB = 560.0
MIN_REQUIRED_FREE_GB = 2.0


@dataclass(frozen=True)
class IoT23ScenarioSpec:
    """Metadata and URL paths for one Stratosphere IoT-23 scenario."""

    scenario_id: str
    split: str  # "train" | "val" | "test"
    device_or_family: str
    scenario_kind: str  # "benign_honeypot" | "malware_mixed"
    pcap_relpath: str
    labeled_conn_relpath: str
    readme_relpath: str
    expected_mb: float
    pcap_compressed_xz: bool = False


IOT23_SCENARIOS: tuple[IoT23ScenarioSpec, ...] = (
    IoT23ScenarioSpec(
        scenario_id="CTU-Honeypot-Capture-4-1",
        split="train",
        device_or_family="Philips Hue Bridge (Benign)",
        scenario_kind="benign_honeypot",
        pcap_relpath="2018-10-25-14-06-32-192.168.1.132.pcap.xz",
        labeled_conn_relpath="bro/conn.log.labeled",
        readme_relpath="README.md",
        expected_mb=0.5,
        pcap_compressed_xz=True,
    ),
    IoT23ScenarioSpec(
        scenario_id="CTU-IoT-Malware-Capture-20-1",
        split="train",
        device_or_family="Torii (RPi-01)",
        scenario_kind="malware_mixed",
        pcap_relpath="2018-10-02-13-12-30-192.168.100.103.pcap",
        labeled_conn_relpath="bro/conn.log.labeled",
        readme_relpath="README.md",
        expected_mb=4.3,
    ),
    IoT23ScenarioSpec(
        scenario_id="CTU-IoT-Malware-Capture-42-1",
        split="train",
        device_or_family="Trojan (RPi-04)",
        scenario_kind="malware_mixed",
        pcap_relpath="2019-01-10-14-34-38-192.168.1.197.pcap",
        labeled_conn_relpath="bro/conn.log.labeled",
        readme_relpath="README.md",
        expected_mb=3.4,
    ),
    IoT23ScenarioSpec(
        scenario_id="CTU-IoT-Malware-Capture-34-1",
        split="train",
        device_or_family="Mirai (RPi-02)",
        scenario_kind="malware_mixed",
        pcap_relpath="2018-12-21-15-50-14-192.168.1.195.pcap",
        labeled_conn_relpath="bro/conn.log.labeled",
        readme_relpath="README.md",
        expected_mb=122.8,
    ),
    IoT23ScenarioSpec(
        scenario_id="CTU-Honeypot-Capture-5-1",
        split="val",
        device_or_family="Amazon Echo Dot (Benign)",
        scenario_kind="benign_honeypot",
        pcap_relpath="2018-09-21-capture.pcap",
        labeled_conn_relpath="bro/conn.log.labeled",
        readme_relpath="README.md",
        expected_mb=364.2,
    ),
    IoT23ScenarioSpec(
        scenario_id="CTU-IoT-Malware-Capture-21-1",
        split="val",
        device_or_family="Torii (RPi-05)",
        scenario_kind="malware_mixed",
        pcap_relpath="2018-10-03-15-22-32-192.168.100.113.pcap",
        labeled_conn_relpath="bro/conn.log.labeled",
        readme_relpath="README.md",
        expected_mb=4.3,
    ),
    IoT23ScenarioSpec(
        scenario_id="CTU-Honeypot-Capture-7-1/Somfy-01",
        split="test",
        device_or_family="Somfy Gateway (Benign)",
        scenario_kind="benign_honeypot",
        pcap_relpath="2019-07-03-15-15-47-first_start_somfy_gateway.pcap",
        labeled_conn_relpath="bro/conn.log.labeled",
        readme_relpath="",
        expected_mb=2.1,
    ),
    IoT23ScenarioSpec(
        scenario_id="CTU-IoT-Malware-Capture-8-1",
        split="test",
        device_or_family="Hakai",
        scenario_kind="malware_mixed",
        pcap_relpath="2018-07-31-15-15-09-192.168.100.113.pcap",
        labeled_conn_relpath="bro/conn.log.labeled",
        readme_relpath="README.md",
        expected_mb=3.4,
    ),
    IoT23ScenarioSpec(
        scenario_id="CTU-IoT-Malware-Capture-3-1",
        split="test",
        device_or_family="Muhstik",
        scenario_kind="malware_mixed",
        pcap_relpath="2018-05-21_capture.pcap",
        labeled_conn_relpath="bro/conn.log.labeled",
        readme_relpath="README.md",
        expected_mb=78.0,
    ),
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _download_file(url: str, dest: Path) -> None:
    if dest.exists() and dest.stat().st_size > 0:
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.part")
    try:
        subprocess.run(["curl", "-fsSL", url, "-o", str(tmp)], check=True)
        tmp.replace(dest)
    finally:
        if tmp.exists():
            tmp.unlink()


def prepare_iot23_scenarios(
    raw_root: Path,
    *,
    scenarios: tuple[IoT23ScenarioSpec, ...] = IOT23_SCENARIOS,
) -> dict:
    """Verify disk space, download scenario PCAPs + labeled logs, and extract Zeek JSON logs."""
    raw_root.mkdir(parents=True, exist_ok=True)
    usage = shutil.disk_usage(raw_root)
    free_gb = usage.free / (1024 ** 3)
    if free_gb < MIN_REQUIRED_FREE_GB:
        raise RuntimeError(
            f"Insufficient disk space ({free_gb:.2f} GiB free < {MIN_REQUIRED_FREE_GB:.2f} GiB required)."
        )

    zeek_bin = shutil.which("zeek")
    if not zeek_bin:
        raise RuntimeError("Zeek executable not found on PATH.")
    zeek_ver = subprocess.check_output([zeek_bin, "--version"], text=True).strip()

    scenario_records: list[dict] = []
    for spec in scenarios:
        safe_dir_name = spec.scenario_id.replace("/", "__")
        scen_dir = raw_root / safe_dir_name
        scen_dir.mkdir(parents=True, exist_ok=True)

        base_url = f"{IOT23_BASE_URL}{spec.scenario_id}/"
        pcap_dest = scen_dir / "capture.pcap"
        if not pcap_dest.exists():
            if spec.pcap_compressed_xz:
                xz_dest = scen_dir / "capture.pcap.xz"
                _download_file(f"{base_url}{spec.pcap_relpath}", xz_dest)
                subprocess.run(["xz", "-df", str(xz_dest)], check=True)
            else:
                _download_file(f"{base_url}{spec.pcap_relpath}", pcap_dest)

        labeled_dest = scen_dir / "conn.log.labeled"
        _download_file(f"{base_url}{spec.labeled_conn_relpath}", labeled_dest)

        readme_dest = scen_dir / "README.md"
        if spec.readme_relpath and not readme_dest.exists():
            try:
                _download_file(f"{base_url}{spec.readme_relpath}", readme_dest)
            except subprocess.CalledProcessError:
                pass

        zeek_json_dir = scen_dir / "zeek_json"
        conn_json = zeek_json_dir / "conn.log"
        zeek_warning: str | None = None
        if not conn_json.exists():
            zeek_json_dir.mkdir(parents=True, exist_ok=True)
            proc = subprocess.run(
                [zeek_bin, "-C", "-r", str(pcap_dest.resolve()), "LogAscii::use_json=T"],
                cwd=str(zeek_json_dir),
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0:
                if "truncated dump file" in proc.stderr and conn_json.exists() and conn_json.stat().st_size > 0:
                    zeek_warning = proc.stderr.strip()
                else:
                    raise RuntimeError(
                        f"Zeek failed on {pcap_dest} (rc={proc.returncode}): {proc.stderr.strip()}"
                    )

        log_files = sorted(p.name for p in zeek_json_dir.glob("*.log"))
        scenario_records.append(
            {
                "scenario_id": spec.scenario_id,
                "split": spec.split,
                "device_or_family": spec.device_or_family,
                "scenario_kind": spec.scenario_kind,
                "pcap_bytes": pcap_dest.stat().st_size,
                "pcap_sha256": _sha256_file(pcap_dest),
                "labeled_conn_bytes": labeled_dest.stat().st_size,
                "labeled_conn_sha256": _sha256_file(labeled_dest),
                "zeek_json_dir": str(zeek_json_dir),
                "zeek_json_logs": log_files,
                "zeek_warning": zeek_warning,
            }
        )

    manifest = {
        "dataset": "IoT-23 (Stratosphere Laboratory, CTU Prague)",
        "source_base_url": IOT23_BASE_URL,
        "zeek_version": zeek_ver,
        "disk_free_gb_before_or_after": round(free_gb, 2),
        "expected_total_download_mb": sum(s.expected_mb for s in scenarios),
        "scenarios": scenario_records,
    }
    (raw_root / "download_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest
