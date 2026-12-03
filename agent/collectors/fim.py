"""
File Integrity Monitoring (FIM) Collector.
Tracks protected directories and files, computes SHA-256 hashes,
generates unified text diffs on modifications, maintains baseline backups,
and facilitates one-click restore and quarantine.
"""
import os
import time
import shutil
import hashlib
import difflib
from pathlib import Path
from typing import Dict, List, Any, Optional

from agent.config import ENDPOINT_ID, FIM_MONITOR_DIR, FIM_BACKUP_DIR, QUARANTINE_DIR

class FIMCollector:
    def __init__(self):
        self.baseline_hashes: Dict[str, str] = {}
        self.previous_hashes: Dict[str, str] = {}
        self._initialize_sample_monitored_files()
        self._take_baseline_snapshot()

    def _initialize_sample_monitored_files(self):
        """Creates sample critical configuration files to demonstrate FIM."""
        sample_config = FIM_MONITOR_DIR / "critical_service_config.ini"
        if not sample_config.exists():
            sample_config.write_text(
                "[Security]\nAuthMode=Strict\nAdminPort=8443\nAllowRemoteAccess=False\nMaxFailedAttempts=3\n",
                encoding="utf-8"
            )

        sample_policy = FIM_MONITOR_DIR / "host_access_policy.conf"
        if not sample_policy.exists():
            sample_policy.write_text(
                "# Production Host Access Policy\nALLOWED_IPS=10.0.0.0/8\nAUDIT_LOGGING=ENABLED\nROOT_LOGIN=DISABLED\n",
                encoding="utf-8"
            )

    def _compute_sha256(self, file_path: Path) -> Optional[str]:
        if not file_path.exists() or not file_path.is_file():
            return None
        sha = hashlib.sha256()
        try:
            with open(file_path, "rb") as f:
                while chunk := f.read(65536):
                    sha.update(chunk)
            return sha.hexdigest()
        except Exception:
            return None

    def _take_baseline_snapshot(self):
        """Snapshots all files in the monitored directory as known-good baselines."""
        for p in FIM_MONITOR_DIR.glob("**/*"):
            if p.is_file():
                h = self._compute_sha256(p)
                if h:
                    str_path = str(p)
                    self.baseline_hashes[str_path] = h
                    self.previous_hashes[str_path] = h
                    # Backup to baseline directory
                    backup_file = FIM_BACKUP_DIR / f"{p.name}.baseline"
                    if not backup_file.exists():
                        shutil.copy2(p, backup_file)

    def scan_for_changes(self) -> List[Dict[str, Any]]:
        """Scans monitored directory and returns detected FIM events."""
        events = []
        current_files = set()

        for p in FIM_MONITOR_DIR.glob("**/*"):
            if not p.is_file():
                continue
            str_path = str(p)
            current_files.add(str_path)
            curr_hash = self._compute_sha256(p)
            if not curr_hash:
                continue

            prev_hash = self.previous_hashes.get(str_path)
            base_hash = self.baseline_hashes.get(str_path)

            if prev_hash is None:
                # File created
                self.previous_hashes[str_path] = curr_hash
                self.baseline_hashes[str_path] = curr_hash
                # Backup
                shutil.copy2(p, FIM_BACKUP_DIR / f"{p.name}.baseline")
                events.append({
                    "endpoint_id": ENDPOINT_ID,
                    "timestamp": int(time.time() * 1000),
                    "file_path": str_path,
                    "change_type": "CREATED",
                    "sha256_hash": curr_hash,
                    "previous_sha256_hash": None,
                    "baseline_sha256_hash": curr_hash,
                    "unified_diff": None,
                    "file_size_bytes": p.stat().st_size,
                    "is_quarantined": False,
                    "quarantine_path": None,
                    "is_restored": False,
                })
            elif curr_hash != prev_hash:
                # File modified - generate unified diff
                diff_text = self._generate_diff(p)
                self.previous_hashes[str_path] = curr_hash
                events.append({
                    "endpoint_id": ENDPOINT_ID,
                    "timestamp": int(time.time() * 1000),
                    "file_path": str_path,
                    "change_type": "MODIFIED",
                    "sha256_hash": curr_hash,
                    "previous_sha256_hash": prev_hash,
                    "baseline_sha256_hash": base_hash,
                    "unified_diff": diff_text,
                    "file_size_bytes": p.stat().st_size,
                    "is_quarantined": False,
                    "quarantine_path": None,
                    "is_restored": False,
                })

        # Check for deleted files
        for tracked_path in list(self.previous_hashes.keys()):
            if tracked_path not in current_files and not Path(tracked_path).exists():
                prev_hash = self.previous_hashes.pop(tracked_path, None)
                base_hash = self.baseline_hashes.get(tracked_path)
                events.append({
                    "endpoint_id": ENDPOINT_ID,
                    "timestamp": int(time.time() * 1000),
                    "file_path": tracked_path,
                    "change_type": "DELETED",
                    "sha256_hash": "",
                    "previous_sha256_hash": prev_hash,
                    "baseline_sha256_hash": base_hash,
                    "unified_diff": f"--- {tracked_path}\n+++ /dev/null\nFile was deleted.",
                    "file_size_bytes": 0,
                    "is_quarantined": False,
                    "quarantine_path": None,
                    "is_restored": False,
                })

        return events

    def _generate_diff(self, current_file: Path) -> Optional[str]:
        """Generates unified diff between baseline backup and current modified file."""
        baseline_file = FIM_BACKUP_DIR / f"{current_file.name}.baseline"
        if not baseline_file.exists():
            return None
        try:
            base_lines = baseline_file.read_text(encoding="utf-8", errors="ignore").splitlines(keepends=True)
            curr_lines = current_file.read_text(encoding="utf-8", errors="ignore").splitlines(keepends=True)
            diff = difflib.unified_diff(
                base_lines,
                curr_lines,
                fromfile=f"baseline/{current_file.name}",
                tofile=f"modified/{current_file.name}",
            )
            return "".join(diff)
        except Exception:
            return None

    def restore_file(self, file_path_str: str) -> bool:
        """Restores a modified or deleted file from baseline backup."""
        target_path = Path(file_path_str)
        backup_file = FIM_BACKUP_DIR / f"{target_path.name}.baseline"
        if not backup_file.exists():
            return False
        shutil.copy2(backup_file, target_path)
        new_hash = self._compute_sha256(target_path)
        if new_hash:
            self.previous_hashes[file_path_str] = new_hash
        return True

    def quarantine_file(self, file_path_str: str) -> Optional[str]:
        """Moves a suspicious file to the quarantine sandbox."""
        target_path = Path(file_path_str)
        if not target_path.exists():
            return None
        quarantine_target = QUARANTINE_DIR / f"{target_path.name}.quarantined_{int(time.time())}"
        shutil.move(target_path, quarantine_target)
        self.previous_hashes.pop(file_path_str, None)
        return str(quarantine_target)
