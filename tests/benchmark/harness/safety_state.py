"""Local marker/path controls and sample-based resource policy; no workload execution."""

from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import stat
import time
import uuid

from safety_guards import GIB, MIB, SafetyError, integer, require, validate_run_id


def _safe_existing_directory(path: Path) -> Path:
    require(path.is_absolute() and ".." not in path.parts, "unsafe_directory")
    for part in reversed((path, *path.parents)):
        info = part.lstat()
        reparse = getattr(info, "st_file_attributes", 0) & 0x400
        require(stat.S_ISDIR(info.st_mode) and not reparse, "unsafe_directory")
    return path.resolve(strict=True)


def validate_evidence_root(root: Path, repository: Path, approved_root: Path) -> Path:
    """Require existing approved directories; reject links and repository overlap."""
    try:
        actual = _safe_existing_directory(root)
        repo = _safe_existing_directory(repository)
        approved = _safe_existing_directory(approved_root)
    except OSError:
        raise SafetyError("evidence_directory_unavailable") from None
    require(actual == approved and actual != Path(actual.anchor), "evidence_root_not_approved")
    require(not actual.is_relative_to(repo) and not repo.is_relative_to(actual),
            "evidence_repository_overlap")
    return actual


class RunMarker:
    """Cooperative persistent exclusive marker, not a lock against privileged external writers.

    No automatic release on error or process death. Manual recovery is an owner operation.
    """

    def __init__(self, root: Path, repository: Path, approved_root: Path, run_id: str):
        validate_run_id(run_id)
        self.root = validate_evidence_root(root, repository, approved_root)
        self.run_id = run_id
        self.path = self.root / ".asg-benchmark.lock"
        self.payload = json.dumps({"run_id": run_id, "pid": os.getpid(), "nonce": uuid.uuid4().hex},
                                  sort_keys=True).encode("ascii")
        self.identity = None

    def acquire(self) -> None:
        require(self.identity is None, "marker_already_acquired")
        try:
            _safe_existing_directory(self.root)
            with self.path.open("xb") as handle:
                handle.write(self.payload)
                handle.flush()
                os.fsync(handle.fileno())
                info = os.fstat(handle.fileno())
                self.identity = (info.st_dev, info.st_ino)
        except OSError:
            # A partially created marker remains unresolved; do not remove it.
            raise SafetyError("exclusive_marker_unavailable") from None

    def verify(self) -> None:
        require(self.identity is not None, "marker_not_owned")
        try:
            _safe_existing_directory(self.root)
            info = self.path.lstat()
            require(stat.S_ISREG(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400
                    and info.st_nlink == 1 and info.st_size == len(self.payload), "marker_changed")
            require((info.st_dev, info.st_ino) == self.identity
                    and self.path.read_bytes() == self.payload, "marker_changed")
        except OSError:
            raise SafetyError("marker_unavailable") from None

    def create_run_directory(self) -> Path:
        self.verify()
        path = self.root / self.run_id
        try:
            path.mkdir(mode=0o700, exist_ok=False)
        except OSError:
            raise SafetyError("run_directory_creation_denied") from None
        return path

    def release(self, *, closed: bool, restored: bool) -> None:
        require(closed is True and restored is True, "marker_release_denied")
        self.verify()
        try:
            self.path.unlink()
        except OSError:
            raise SafetyError("marker_release_failed") from None
        self.identity = None


@dataclass(frozen=True)
class ResourceSample:
    timestamp: float
    windows_available: int
    vm_available: int
    docker_disk_free: int
    evidence_disk_free: int
    redis_used: int
    redis_max: int
    evidence_bytes: int
    log_growth_bytes: int
    batch_bytes: int
    healthy: bool
    persistence_ok: bool
    identity_ok: bool
    lock_ok: bool
    evidence_ok: bool
    operator_stop: bool


def _validate_sample(sample: ResourceSample) -> None:
    require(type(sample.timestamp) in (int, float) and math.isfinite(sample.timestamp)
            and sample.timestamp >= 0, "invalid_sample_timestamp")
    for value in (sample.windows_available, sample.vm_available, sample.docker_disk_free,
                  sample.evidence_disk_free, sample.redis_used, sample.redis_max,
                  sample.evidence_bytes, sample.log_growth_bytes, sample.batch_bytes):
        require(integer(value, 0, 2**63 - 1), "invalid_resource_sample")
    require(sample.redis_max == 128 * MIB, "redis_maxmemory_mismatch")
    require(all(flag is True for flag in (sample.healthy, sample.persistence_ok, sample.identity_ok,
                                         sample.lock_ok, sample.evidence_ok))
            and sample.operator_stop is False, "critical_runtime_failure")
    require(min(sample.docker_disk_free, sample.evidence_disk_free) >= 5 * GIB, "disk_floor")
    require(sample.redis_used * 10 < sample.redis_max * 9, "redis_memory_abort")
    require(sample.evidence_bytes < 128 * MIB, "evidence_budget")
    require(sample.log_growth_bytes < 64 * MIB, "log_growth_budget")


class ResourcePolicy:
    """Deterministic sampled thresholds; future supervisor must stop its owned process."""

    def __init__(self):
        self.last_timestamp = None
        self.windows_low = 0
        self.vm_low = 0
        self.misses = 0
        self.failed = False

    def _guard(self, operation, *args):
        require(not self.failed, "safety_abort_latched")
        try:
            return operation(*args)
        except SafetyError:
            self.failed = True
            raise

    def preflight(self, sample: ResourceSample, now: float) -> None:
        self._guard(self._preflight, sample, now)

    def _preflight(self, sample, now):
        require(self.last_timestamp is None, "preflight_already_started")
        _validate_sample(sample)
        require(sample.windows_available >= 1536 * MIB and sample.vm_available >= 768 * MIB,
                "preflight_memory_floor")
        require(sample.batch_bytes < 4 * GIB, "batch_budget")
        self._fresh(sample.timestamp, now)
        self.last_timestamp = sample.timestamp

    @staticmethod
    def _fresh(timestamp, now):
        require(type(now) in (int, float) and math.isfinite(now)
                and 0 <= now - timestamp <= 15, "stale_sample")

    def observe(self, sample: ResourceSample, now: float) -> tuple[str, ...]:
        return self._guard(self._observe, sample, now)

    def _observe(self, sample, now):
        require(self.last_timestamp is not None, "preflight_required")
        _validate_sample(sample)
        self._fresh(self.last_timestamp, now)
        self._fresh(sample.timestamp, now)
        require(sample.timestamp > self.last_timestamp, "non_monotonic_sample")
        require(sample.timestamp - self.last_timestamp < 15, "sample_gap")
        if sample.timestamp - self.last_timestamp > 10 or self.misses:
            self.windows_low = self.vm_low = 0
        self.last_timestamp = sample.timestamp
        self.misses = 0
        require(sample.windows_available >= 512 * MIB and sample.vm_available >= 256 * MIB,
                "critical_memory_floor")
        self.windows_low = self.windows_low + 1 if sample.windows_available < GIB else 0
        self.vm_low = self.vm_low + 1 if sample.vm_available < 512 * MIB else 0
        require(self.windows_low < 3 and self.vm_low < 3, "sustained_memory_floor")
        warnings = []
        if sample.redis_used * 5 >= sample.redis_max * 4:
            warnings.append("redis_memory_warning")
        if sample.evidence_bytes >= 96 * MIB:
            warnings.append("evidence_warning")
        if sample.batch_bytes >= 4 * GIB:
            warnings.append("no_new_run")
        return tuple(warnings)

    def missing_sample(self, now: float) -> None:
        self._guard(self._missing_sample, now)

    def _missing_sample(self, now):
        require(self.last_timestamp is not None, "preflight_required")
        self._fresh(self.last_timestamp, now)
        self.misses += 1
        self.windows_low = self.vm_low = 0
        require(self.misses < 2, "consecutive_missing_samples")

    def check_freshness(self, now: float | None = None) -> None:
        self._guard(self._check_freshness, time.monotonic() if now is None else now)

    def _check_freshness(self, now):
        require(self.last_timestamp is not None, "preflight_required")
        self._fresh(self.last_timestamp, now)
