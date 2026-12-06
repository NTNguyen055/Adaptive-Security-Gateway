"""Pure E1 safety policy checks. No Docker commands, HTTP, or load generation."""

from dataclasses import dataclass
import re
from typing import Mapping


PROJECT = "asg-benchmark"
NETWORK = "asg-benchmark_lab"
ORIGINS = {"A": "http://127.0.0.1:18000", "B": "https://127.0.0.1:18443"}
ROUTES = {"R01": "/", "R02": "/userappointment/", "R03": "/User_SearchAppointment/"}
LEVELS = {"L1": (1, 2), "L2": (1, 1), "L3": (2, 1)}
IMAGE_IDS = {
    "app": "sha256:55f75aadd97eaf6cf3d24f0bebfd02dc3c6b81d73666f5f5f98e853091327901",
    "gateway": "sha256:565033e94352cd0548b806809fd0d1caa72c53369d69207241a258107fa4f8c3",
}
IMAGE_REFS = {
    "app": "adaptive-security-app:local",
    "gateway": "adaptive-security-gateway:local",
    "db": "mysql@sha256:a81d043930e51745522bd5c430961cf8286f0a23f0a9a2a6e0108f7ea71b0902",
    "redis": "redis@sha256:7b1753b4c5ad8458906c272a8132b8c15f5557b000379eb115fb239706a384b7",
}
# The original maps remain the historical/development contract.
APP_LOCAL = "local"
APP_V3 = "static-v3"
ACTIVE_APP = APP_V3
APP_V3_REF = "adaptive-security-app:benchmark-static-v3"
APP_V3_ID = "sha256:779a86cee7a090a3f42dabb4292ae1322b407efa0343262a91614706972d66ea"
# Keep the qualified collected assets immutable at application startup.
APP_V3_COMMAND = (
    "sh", "-c", "python manage.py migrate --noinput && "
    "exec gunicorn docappsystem.wsgi:application "
    "--config /app/docappsystem/gunicorn_config.py "
    "--bind 0.0.0.0:8000 --workers 2 --threads 2 --timeout 60",
)

GATEWAY_V1 = "v1"
GATEWAY_V2 = "v2"
ACTIVE_GATEWAY = GATEWAY_V2
GATEWAY_V2_REF = "adaptive-security-gateway:benchmark-waf-v2"
GATEWAY_V2_ID = "sha256:00337adb9644f51e6a39b1c747b7eedb4733b0baa59cc22ff0556acc39b89d64"

# Strict candidate endpoint for the inventoried Windows Docker Desktop context.
DOCKER_ENDPOINT = "npipe:////./pipe/dockerDesktopLinuxEngine"
RUN_ID_PATTERN = re.compile(r"[0-9]{8}T[0-9]{6}Z-[a-f0-9]{16}")
HEX64 = re.compile(r"[a-f0-9]{64}")
MIB = 1024**2
GIB = 1024**3


class SafetyError(RuntimeError):
    """A fixed, non-secret-bearing reason for denying a safety operation."""


def require(condition: bool, reason: str) -> None:
    if condition is not True:
        raise SafetyError(reason)


def app_identity(variant: str) -> tuple[str, str]:
    """Separate the reviewed benchmark App from Development and historical runs."""
    require(variant in (APP_LOCAL, APP_V3), "app_variant_not_approved")
    if variant == APP_V3:
        return APP_V3_REF, APP_V3_ID
    return IMAGE_REFS["app"], IMAGE_IDS["app"]


def gateway_identity(variant: str) -> tuple[str, str]:
    """Select only an explicitly reviewed image pair; never infer from a live container."""
    require(variant in (GATEWAY_V1, GATEWAY_V2), "gateway_variant_not_approved")
    if variant == GATEWAY_V2:
        return GATEWAY_V2_REF, GATEWAY_V2_ID
    return IMAGE_REFS["gateway"], IMAGE_IDS["gateway"]


def integer(value: object, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def validate_run_id(run_id: str) -> None:
    require(isinstance(run_id, str) and RUN_ID_PATTERN.fullmatch(run_id) is not None,
            "invalid_run_id")


def target_url(arm: str, route_id: str) -> str:
    require(arm in ORIGINS and route_id in ROUTES, "target_not_allowed")
    return ORIGINS[arm] + ROUTES[route_id]


def validate_target(arm: str, route_id: str, method: str, url: str) -> None:
    require(method == "GET" and url == target_url(arm, route_id), "target_not_allowed")


def validate_environment(env: Mapping[str, str]) -> None:
    """Reject inherited overrides by name (including empty values); never print values."""
    forbidden = {
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY",
        "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH",
        "DOCKER_CONFIG", "SSL_CERT_FILE", "SSL_CERT_DIR",
    }
    for name in env:
        upper = name.upper()
        require(upper not in forbidden and not upper.startswith(("K6_", "COMPOSE_", "BENCH_")),
                "environment_override")


def validate_docker_context(context: str, endpoint: str) -> None:
    require(context == "desktop-linux" and endpoint == DOCKER_ENDPOINT,
            "docker_context_not_allowed")


@dataclass(frozen=True)
class E1Plan:
    arm: str
    level: str
    purpose: str = "pilot"
    scenario: str = "E1"
    warmup_s: int = 60
    measurement_s: int = 120
    warmup_vus: int = 4
    measurement_vus: int = 4
    request_timeout_s: int = 10
    drain_s: int = 15
    watchdog_s: int = 240
    readiness_probes: int = 0
    redirects: int = 0
    retries: int = 0
    generator_count: int = 1
    monitoring: bool = False
    proxy: bool = False
    external_output: bool = False
    embedded_resources: bool = False
    insecure_tls: bool = False


def validate_plan(plan: E1Plan) -> int:
    """Validate a pilot candidate; return total scheduled slots, not launch permission."""
    require(plan.scenario == "E1" and plan.purpose == "pilot", "scenario_not_enabled")
    require(plan.arm in ORIGINS and plan.level == "L2", "pilot_level_not_allowed")
    return _validate_e1_budget(plan)


def validate_main_plan(plan: E1Plan) -> int:
    """Validate main shape only; runner owns explicit freeze and launch approval."""
    require(plan.scenario == "E1" and plan.purpose == "main", "scenario_not_enabled")
    require(plan.arm in ORIGINS and plan.level in LEVELS, "main_level_not_allowed")
    require(plan.warmup_vus == plan.measurement_vus == 4
            and plan.request_timeout_s == 10 and plan.drain_s == 15
            and plan.watchdog_s == 240 and plan.readiness_probes == 0,
            "main_fixed_options")
    return _validate_e1_budget(plan)


def _validate_e1_budget(plan: E1Plan) -> int:
    require(integer(plan.warmup_s, 60, 60) and integer(plan.measurement_s, 120, 120),
            "phase_budget")
    require(integer(plan.warmup_vus, 1, 32) and integer(plan.measurement_vus, 1, 32)
            and plan.warmup_vus + plan.measurement_vus <= 32, "vu_budget")
    require(integer(plan.request_timeout_s, 1, 10) and integer(plan.drain_s, 0, 15)
            and integer(plan.watchdog_s, 1, 240), "time_budget")
    require(plan.watchdog_s >= plan.warmup_s + plan.measurement_s + plan.drain_s,
            "watchdog_too_short")
    require(integer(plan.readiness_probes, 0, 10) and integer(plan.generator_count, 1, 1),
            "generator_or_probe_budget")
    require(integer(plan.redirects, 0, 0) and integer(plan.retries, 0, 0), "redirect_or_retry")
    require(all(flag is False for flag in (plan.monitoring, plan.proxy, plan.external_output,
                                          plan.embedded_resources, plan.insecure_tls)),
            "unsafe_option")
    numerator, seconds = LEVELS[plan.level]
    slots = (plan.warmup_s + plan.measurement_s) * numerator // seconds
    require(slots <= 360, "scheduled_attempt_budget")
    return slots


def validate_attempts(plan: E1Plan, attempts: int, elapsed_s: float) -> None:
    """A check for the future watchdog, not an atomic runtime attempt reservation."""
    scheduled = validate_plan(plan)
    require(integer(attempts, 0, scheduled), "attempt_budget")
    require(type(elapsed_s) in (int, float) and 0 <= elapsed_s < plan.watchdog_s, "watchdog_expired")


def volume_name(run_id: str, purpose: str) -> str:
    validate_run_id(run_id)
    require(purpose in ("redis", "gateway_logs", "gateway_audit", "prometheus"),
            "volume_purpose_not_allowed")
    return f"{PROJECT}_run_{run_id}_{purpose}"


def validate_volume(volume: Mapping, run_id: str, purpose: str, *, compose_key: str) -> None:
    """Check actual inspect metadata against an independently recorded expected identity."""
    expected = volume_name(run_id, purpose)
    expected_key = {"redis": "redis_data", "gateway_logs": "gateway_logs",
                    "gateway_audit": "gateway_audit", "prometheus": "prometheus_data"}[purpose]
    require(compose_key == expected_key, "volume_key_mismatch")
    require(volume.get("Name") == expected and volume.get("Driver") == "local"
            and volume.get("Scope") == "local" and volume.get("Options") in ({}, None),
            "volume_identity_mismatch")
    labels = volume.get("Labels")
    require(isinstance(labels, dict), "volume_labels_missing")
    required = {
        "com.docker.compose.project": PROJECT,
        "com.docker.compose.volume": compose_key,
        "asg.benchmark.run_id": run_id,
        "asg.benchmark.purpose": purpose,
    }
    require(all(labels.get(key) == value for key, value in required.items()),
            "volume_ownership_mismatch")


def validate_retirement(volume: Mapping, run_id: str, purpose: str, *, compose_key: str,
                        attached_ids: tuple[str, ...], inventory_complete: bool,
                        stopped: bool, archived: bool, hashes_verified: bool,
                        backup_verified: bool, owner_approved: bool) -> None:
    """Pure refusal predicate. Does not issue a removal command or verify archive contents."""
    validate_volume(volume, run_id, purpose, compose_key=compose_key)
    require(inventory_complete is True and attached_ids == (), "volume_attachment_unknown_or_present")
    require(all(flag is True for flag in (stopped, archived, hashes_verified,
                                         backup_verified, owner_approved)), "retirement_not_authorized")


@dataclass(frozen=True)
class ServiceEvidence:
    container_id: str
    project: str
    service: str
    image_id: str
    image_ref: str
    status: str
    health: str
    networks: tuple[str, ...]
    # Each tuple: (mount type, volume name, container destination, writable).
    mounts: tuple[tuple[str, str, str, bool], ...]
    # Each tuple: (host IP, host port, container port/protocol).
    bindings: tuple[tuple[str, int, str], ...]
    restart_count: int
    oom_killed: bool


TLS_TARGET = "/etc/letsencrypt/live/asg-datn.duckdns.org"
TLS_MOUNT = ("bind", "", TLS_TARGET, False)


def validate_runtime(arm: str, run_id: str, services: tuple[ServiceEvidence, ...], *,
                     expected_images: Mapping[str, str], network_member_ids: tuple[str, ...],
                     inventory_complete: bool, other_running_containers: int,
                     opposing_port_closed: bool, host_binding_verified: bool, lab_tls: bool = False,
                     gateway_variant: str = GATEWAY_V1, app_variant: str = APP_LOCAL) -> None:
    """Validate normalized evidence. Acquisition and freshness are future adapter responsibilities."""
    validate_run_id(run_id)
    require(arm in ORIGINS, "arm_not_allowed")
    expected = {"db", "redis", "app"} | ({"gateway"} if arm == "B" else set())
    require(inventory_complete is True and len(services) == len(expected)
            and {s.service for s in services} == expected, "service_inventory_mismatch")
    ids = {s.container_id for s in services}
    require(len(ids) == len(services) and all(HEX64.fullmatch(i) for i in ids),
            "container_identity_mismatch")
    require(len(network_member_ids) == len(ids) and set(network_member_ids) == ids,
            "network_membership_mismatch")
    require(integer(other_running_containers, 0, 0), "other_containers_running")
    require(opposing_port_closed is True and host_binding_verified is True, "port_boundary_unverified")
    require(set(expected_images) == expected and all(
        isinstance(v, str) and re.fullmatch(r"sha256:[a-f0-9]{64}", v)
        for v in expected_images.values()), "approved_image_inventory_missing")
    mounts = {
        "db": (("volume", f"{PROJECT}_mysql_data", "/var/lib/mysql", True),),
        "redis": (("volume", volume_name(run_id, "redis"), "/data", True),),
        "app": (),
        "gateway": (
            ("volume", volume_name(run_id, "gateway_logs"), "/usr/local/openresty/nginx/logs", True),
            ("volume", volume_name(run_id, "gateway_audit"), "/var/log/asg-audit", True),
        ),
    }
    require(type(lab_tls) is bool and (not lab_tls or arm == "B"), "invalid_lab_tls")
    if lab_tls:
        mounts["gateway"] += (TLS_MOUNT,)
    gateway_ref, gateway_id = gateway_identity(gateway_variant)
    app_ref, app_id = app_identity(app_variant)
    require(arm == "A" or app_variant != APP_V3 or gateway_variant == GATEWAY_V2,
            "app_gateway_pair_not_approved")
    for s in services:
        require(s.project == PROJECT and s.networks == (NETWORK,), "project_or_network_mismatch")
        ref = gateway_ref if s.service == "gateway" else IMAGE_REFS[s.service]
        identity = gateway_id if s.service == "gateway" else IMAGE_IDS.get(s.service, s.image_id)
        if s.service == "app":
            ref, identity = app_ref, app_id
        require(s.image_ref == ref and s.image_id == expected_images[s.service]
                and s.image_id == identity, "image_identity_mismatch")
        require(s.status == "running" and s.health == "healthy"
                and integer(s.restart_count, 0, 0) and s.oom_killed is False, "runtime_unhealthy")
        require(sorted(s.mounts) == sorted(mounts[s.service]), "mount_contract_mismatch")
        binding = ()
        if arm == "A" and s.service == "app":
            binding = (("127.0.0.1", 18000, "8000/tcp"),)
        elif arm == "B" and s.service == "gateway":
            binding = (("127.0.0.1", 18443, "443/tcp"),)
        require(s.bindings == binding, "port_binding_mismatch")
