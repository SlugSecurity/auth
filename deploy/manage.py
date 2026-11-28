#!/usr/bin/env python3

import argparse
import base64
import fcntl
import grp
import hashlib
import json
import os
import pwd
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

import certificates

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "service"))
from contracts import json_array, json_object, json_string

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "deploy/oci/compose.yaml"
TUNNEL_TOKEN = Path("/etc/identity/secrets/tunnel.token")
USAGE_UID = 10006
STARTUP_TIMEOUT_SECONDS = 100
IMAGE_KEYS = ("IDENTITY_KANIDM_IMAGE", "IDENTITY_PORTAL_IMAGE")
PATH_KEYS = (
    "IDENTITY_KANIDM_DATA_DIR",
    "IDENTITY_PORTAL_STATE_DIR",
    "IDENTITY_CONFIG_DIR",
    "IDENTITY_PKI_DIR",
    "IDENTITY_GOOGLE_CLIENT",
    "IDENTITY_OPERATOR_CREDENTIALS",
    "IDENTITY_BACKEND_CA_KEY",
    "IDENTITY_TUNNEL_TOKEN_FILE",
    "IDENTITY_POSIX_STATE_DIR",
    "IDENTITY_POSIX_STATUS_DIR",
    "IDENTITY_BACKUP_STATUS_DIR",
    "IDENTITY_OPERATOR_SESSION_DIR",
    "IDENTITY_METRICS_DASHBOARD_DIR",
    "IDENTITY_MEMBER_DASHBOARD_DIR",
    "IDENTITY_USAGE_STATE_DIR",
    "IDENTITY_USAGE_EXPORT_DIR",
)
OBSERVER_MONITORING_KEY = "IDENTITY_OBSERVER_MONITORING_PATH"
TOKEN_ROTATION_THRESHOLD_DAYS = 20
SERVICE_TOKENS: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "enrollment": (
        "IDENTITY_PORTAL_STATE_DIR",
        "enrollment/kanidm.json",
        ("worker_token_expiry",),
    ),
    "posix": ("IDENTITY_POSIX_STATE_DIR", "service.json", ("token_expiry",)),
    "monitor": (
        "IDENTITY_PORTAL_STATE_DIR",
        "credentials.json",
        ("monitoring", "token_expiry"),
    ),
    "authorization": (
        "IDENTITY_PORTAL_STATE_DIR",
        "enrollment/kanidm.json",
        ("authorization_token_expiry",),
    ),
    "access": ("IDENTITY_PORTAL_STATE_DIR", "access/config.json", ("token_expiry",)),
}
OPERATOR_LOGIN = (
    "import os, sys\n"
    "sys.path.insert(0, '/app/service')\n"
    "sys.path.insert(0, '/app/deploy')\n"
    "os.umask(0o077)\n"
    "import runtime as native\n"
    "sys.modules['container'] = native\n"
    "native.cli('login')\n"
)


@dataclass
class Arguments(argparse.Namespace):
    command: str = ""
    env: str = ""


def require(value: object, message: str) -> None:
    if not value:
        raise RuntimeError(message)


def environment(path: str | Path) -> dict[str, str]:
    value: dict[str, str] = {}

    for line in Path(path).read_text().splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue

        key, separator, item = line.partition("=")

        require(
            separator and key not in value,
            "Deployment environment contains invalid or duplicate fields",
        )

        require(
            key
            in {*IMAGE_KEYS, *PATH_KEYS, OBSERVER_MONITORING_KEY, "IDENTITY_TUNNEL_ID"},
            "Deployment environment has an unsupported field",
        )

        require(
            item
            and not any(character.isspace() for character in item)
            and "$" not in item,
            "Deployment values must be literal, nonempty values without whitespace",
        )

        value[key] = item

    require(
        set(value) - {OBSERVER_MONITORING_KEY}
        == {*IMAGE_KEYS, *PATH_KEYS, "IDENTITY_TUNNEL_ID"},
        "Deployment environment fields are incomplete",
    )

    container_target = value.get(OBSERVER_MONITORING_KEY)

    require(
        container_target is None
        or (
            Path(container_target).is_absolute()
            and ".." not in Path(container_target).parts
        ),
        "The observer monitoring mount target must be an absolute path",
    )

    require(
        str(uuid.UUID(value["IDENTITY_TUNNEL_ID"])) == value["IDENTITY_TUNNEL_ID"],
        "Tunnel identity must be a canonical UUID",
    )

    for key in PATH_KEYS:
        candidate = Path(value[key])

        require(
            candidate.is_absolute()
            and ".." not in candidate.parts
            and candidate != Path("/")
            and candidate != ROOT
            and ROOT not in candidate.parents
            and candidate.resolve() != ROOT
            and ROOT not in candidate.resolve().parents,
            "Persistent data, deployment config and secrets must stay outside the checkout",
        )

    require(
        Path(value["IDENTITY_USAGE_STATE_DIR"]) == Path("/var/lib/identity/usage")
        and Path(value["IDENTITY_USAGE_EXPORT_DIR"])
        == Path("/var/lib/identity/usage-export"),
        "SSO collector state and export paths must use the service defaults",
    )

    require(
        Path(value["IDENTITY_TUNNEL_TOKEN_FILE"]) == TUNNEL_TOKEN,
        "The tunnel token must live at the path the tunnel unit loads as a credential",
    )

    require(
        len({value[key] for key in PATH_KEYS}) == len(PATH_KEYS),
        "Deployment paths must be distinct",
    )

    portal = Path(value["IDENTITY_PORTAL_STATE_DIR"]).resolve()

    for key in (
        "IDENTITY_POSIX_STATE_DIR",
        "IDENTITY_OPERATOR_SESSION_DIR",
        "IDENTITY_KANIDM_DATA_DIR",
        "IDENTITY_USAGE_STATE_DIR",
    ):
        secret = Path(value[key]).resolve()

        require(
            portal != secret
            and portal not in secret.parents
            and secret not in portal.parents,
            "Privileged state must stay outside the portal state tree",
        )

    for key in (
        "IDENTITY_METRICS_DASHBOARD_DIR",
        "IDENTITY_MEMBER_DASHBOARD_DIR",
        "IDENTITY_USAGE_EXPORT_DIR",
    ):
        dashboard = Path(value[key]).resolve()

        for other in PATH_KEYS:
            if other == key:
                continue

            path = Path(value[other]).resolve()

            require(
                dashboard != path
                and dashboard not in path.parents
                and path not in dashboard.parents,
                "Dashboard exports must stay separate from private state and each other",
            )

    return value


def command(
    *arguments: str,
    env: Mapping[str, str] | None = None,
    check: bool = True,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        arguments, env=env, capture_output=True, text=True, check=False, timeout=timeout
    )

    require(
        not check or result.returncode == 0,
        f"{arguments[0]} {arguments[1]} failed, output was withheld",
    )

    return result


def compose(
    config: Mapping[str, str],
    *arguments: str,
    check: bool = True,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[str]:
    return command(
        "docker",
        "compose",
        "--file",
        str(COMPOSE),
        *arguments,
        env=dict(os.environ) | dict(config),
        check=check,
        timeout=timeout,
    )


def remaining_timeout(deadline: float) -> float:
    remaining = deadline - time.monotonic()

    require(remaining > 0, "Production startup timed out")

    return remaining


def wait_for_readiness(config: Mapping[str, str], deadline: float) -> None:
    name = f"identity-readiness-{os.getpid()}"

    while True:
        try:
            result = compose(
                config,
                "run",
                "--rm",
                "--no-deps",
                "--name",
                name,
                "--env",
                "IDENTITY_PROCESS_ROLE=portal",
                "access",
                "check",
                check=False,
                timeout=remaining_timeout(deadline),
            )
        except subprocess.TimeoutExpired as error:
            command("docker", "rm", "--force", name, check=False, timeout=5)
            raise RuntimeError("Production readiness timed out") from error

        if result.returncode == 0:
            return

        require(
            result.returncode == 1,
            "Production readiness command failed",
        )

        time.sleep(min(2, remaining_timeout(deadline)))


def require_root_path(
    path: Path,
    *,
    directory: bool = False,
    missing: bool = False,
    mode: int | None = None,
    gid: int | None = None,
) -> None:
    require(path.is_absolute() and ".." not in path.parts, "Invalid deployment path")

    for item in (*reversed(path.parents), path):
        try:
            info = item.lstat()
        except FileNotFoundError:
            require(missing, "A required private deployment path is missing")

            continue

        expected = stat.S_ISDIR if item != path or directory else stat.S_ISREG

        require(
            expected(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
            "Operator paths must be root-owned and unwritable by service users",
        )

        if item == path:
            require(
                (mode is None or stat.S_IMODE(info.st_mode) == mode)
                and (gid is None or info.st_gid == gid),
                "Deployment secret ownership or permissions are invalid",
            )


def prepare_directory(path: Path, uid: int, gid: int, mode: int) -> None:
    require(path.is_absolute() and ".." not in path.parts, "Invalid deployment path")

    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    descriptor = os.open("/", flags)
    current = Path("/")

    try:
        for part in path.parts[1:]:
            current /= part

            with suppress(FileExistsError):
                os.mkdir(
                    part, mode=mode if current == path else 0o755, dir_fd=descriptor
                )

            child = os.open(part, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child

        require(
            os.fstat(descriptor).st_uid in {0, uid},
            "Deployment directory belongs to another service",
        )

        os.fchown(descriptor, uid, gid)
        os.fchmod(descriptor, mode)
    finally:
        os.close(descriptor)


def validate_image(value: object, kind: str, architecture: str = "arm64") -> None:
    metadata = json_object(value)

    require(
        metadata.get("Architecture") == architecture and metadata.get("Os") == "linux",
        "Production image architecture is unsupported",
    )

    labels = json_object(json_object(metadata.get("Config", {})).get("Labels") or {})

    require(
        labels.get("com.kanidm.version") == "1.12.0",
        "Production image version does not match the supported release",
    )

    origin = "https://auth.slugsec.club"

    require(
        labels.get("identity.production.service") == kind,
        "Production image service does not match the deployment",
    )

    require(
        labels.get("identity.production.origin") == origin,
        "Production image origin does not match the deployment",
    )

    require(
        labels.get("identity.credential-update-compare.version") == "1",
        "Production image lacks the native comparison capability",
    )

    if kind == "kanidm":
        require(
            labels.get("identity.usage-events.version") == "1",
            "Production image lacks committed SSO events",
        )

        from branding_config import branding_hash

        for name in (
            "consent-recipient",
            "credential-conflict",
            "page-load",
            "usage-events",
            "admin-delete",
            "reference-resolve",
            "unix-directory",
            "given-name",
        ):
            expected = hashlib.sha256(
                (ROOT / f"service/branding/kanidm-1.12.0/{name}.patch").read_bytes()
            ).hexdigest()

            require(
                labels.get(f"identity.{name}.patch-sha256") == expected,
                "Production image does not match the audited native patches",
            )

        require(
            labels.get("identity.production.branding-sha256") == branding_hash(),
            "Production image does not match the current branding build",
        )


def validate_tunnel_token(config: Mapping[str, str]) -> None:
    token = Path(config["IDENTITY_TUNNEL_TOKEN_FILE"]).read_bytes().strip()
    tunnel = json_object(json.loads(base64.b64decode(token, validate=True)))
    account = json_string(tunnel.get("a"))
    secret = json_string(tunnel.get("s"))

    require(
        tunnel.get("t") == config["IDENTITY_TUNNEL_ID"]
        and re.fullmatch(r"[a-f0-9]{32}", account),
        "Tunnel token does not match the configured connector",
    )

    require(
        len(base64.b64decode(secret, validate=True)) >= 32,
        "Tunnel token secret is invalid",
    )


def validate(config: Mapping[str, str], deadline: float | None = None) -> None:
    for key, kind in zip(IMAGE_KEYS, ("kanidm", "portal"), strict=True):
        require(
            re.fullmatch(r"sha256:[a-f0-9]{64}", config[key]),
            "Production images must use immutable loaded image IDs",
        )

        inspected = json_array(
            json.loads(
                command(
                    "docker",
                    "image",
                    "inspect",
                    config[key],
                    timeout=remaining_timeout(deadline)
                    if deadline is not None
                    else None,
                ).stdout
            )
        )

        require(
            len(inspected) == 1 and json_object(inspected[0]).get("Id") == config[key],
            "Loaded image ID changed",
        )

        validate_image(inspected[0], kind)

    metrics_group()
    usage_user()
    directory = Path(config["IDENTITY_CONFIG_DIR"])

    for key in (
        "IDENTITY_CONFIG_DIR",
        "IDENTITY_PKI_DIR",
        "IDENTITY_BACKUP_STATUS_DIR",
        "IDENTITY_OPERATOR_SESSION_DIR",
    ):
        require_root_path(Path(config[key]), directory=True)

    for filename in ("server.toml", "runtime.json"):
        require_root_path(directory / filename)

    require_root_path(Path(config["IDENTITY_PKI_DIR"]) / "ca.pem")

    for key, mode, gid in (
        ("IDENTITY_GOOGLE_CLIENT", 0o640, 10002),
        ("IDENTITY_OPERATOR_CREDENTIALS", 0o600, None),
        ("IDENTITY_BACKEND_CA_KEY", 0o600, None),
        ("IDENTITY_TUNNEL_TOKEN_FILE", 0o600, None),
    ):
        require_root_path(Path(config[key]), mode=mode, gid=gid)

    server = json_object(tomllib.loads((directory / "server.toml").read_text()))

    require(
        server.get("version") == "2"
        and server.get("domain") == "auth.slugsec.club"
        and server.get("origin") == "https://auth.slugsec.club"
        and "http_client_address_info" not in server,
        "Production server identity or proxy trust changed",
    )

    require(
        json_object(server.get("online_backup", {})).get("path") == "/data/backups",
        "Native online backups must stay in the persisted data directory",
    )

    os.environ["IDENTITY_RUNTIME_CONFIG"] = str(directory / "runtime.json")
    from runtime import load_config

    load_config(directory / "runtime.json")

    for key in PATH_KEYS:
        require(
            Path(config[key]).exists(), "A required private deployment path is missing"
        )

    validate_tunnel_token(config)
    client = json_object(
        json_object(json.loads(Path(config["IDENTITY_GOOGLE_CLIENT"]).read_text())).get(
            "web", {}
        )
    )

    require(
        client.get("client_id")
        and client.get("client_secret")
        and "https://auth.slugsec.club/google/callback"
        in json_array(client.get("redirect_uris", [])),
        "Google web client must register the production enrollment callback",
    )

    require(
        not str(client["client_secret"]).startswith(("CHANGE", "REPLACE")),
        "Google credentials are still placeholders",
    )

    operator = json_object(
        json.loads(Path(config["IDENTITY_OPERATOR_CREDENTIALS"]).read_text())
    )
    accounts = json_object(operator["accounts"])

    require(
        operator.get("url") == "https://auth.slugsec.club"
        and set(accounts) in (set(), {"admin", "idm_admin"})
        and all(
            isinstance(item, str)
            and item
            and not item.startswith(("CHANGE", "REPLACE"))
            for item in accounts.values()
        ),
        "Private operator credentials are incomplete",
    )

    compose(
        config,
        "config",
        "--quiet",
        timeout=remaining_timeout(deadline) if deadline is not None else None,
    )


def metrics_group(*, create: bool = False) -> None:
    require(
        not any(account.pw_gid == 10005 for account in pwd.getpwall()),
        "Metrics group ID is already assigned to a host account",
    )

    groups: list[grp.struct_group] = []

    lookups: tuple[Callable[[], grp.struct_group], ...] = (
        lambda: grp.getgrnam("identity-metrics"),
        lambda: grp.getgrgid(10005),
    )

    for lookup in lookups:
        with suppress(KeyError):
            groups.append(lookup())

    if not groups:
        require(create, "Metrics system group is missing, run deployment prepare")

        command("groupadd", "--system", "--gid", "10005", "identity-metrics")
        metrics_group()
        return

    require(
        len(groups) == 2
        and all(
            group.gr_name == "identity-metrics"
            and group.gr_gid == 10005
            and not group.gr_mem
            for group in groups
        ),
        "Metrics system group conflicts with an existing group or host members",
    )


def usage_group(*, create: bool = False) -> None:
    groups: list[grp.struct_group] = []

    lookups: tuple[Callable[[], grp.struct_group], ...] = (
        lambda: grp.getgrnam("identity-usage"),
        lambda: grp.getgrgid(USAGE_UID),
    )

    for lookup in lookups:
        with suppress(KeyError):
            groups.append(lookup())

    if not groups:
        require(create, "Usage collector group is missing, run deployment prepare")

        command("groupadd", "--system", "--gid", str(USAGE_UID), "identity-usage")
        usage_group()
        return

    require(
        len(groups) == 2
        and all(
            group.gr_name == "identity-usage" and group.gr_gid == USAGE_UID
            for group in groups
        ),
        "Usage collector group conflicts with an existing host group",
    )


def usage_user(*, create: bool = False) -> None:
    usage_group(create=create)
    accounts: list[pwd.struct_passwd] = []

    lookups: tuple[Callable[[], pwd.struct_passwd], ...] = (
        lambda: pwd.getpwnam("identity-usage"),
        lambda: pwd.getpwuid(USAGE_UID),
    )

    for lookup in lookups:
        with suppress(KeyError):
            accounts.append(lookup())

    if not accounts:
        require(create, "Usage collector user is missing, run deployment prepare")

        command(
            "useradd",
            "--system",
            "--uid",
            str(USAGE_UID),
            "--gid",
            str(USAGE_UID),
            "--no-user-group",
            "--no-create-home",
            "--shell",
            "/usr/sbin/nologin",
            "identity-usage",
        )
        usage_user()
        return

    require(
        len(accounts) == 2
        and all(
            account.pw_name == "identity-usage"
            and account.pw_uid == USAGE_UID
            and account.pw_gid == USAGE_UID
            for account in accounts
        ),
        "Usage collector user conflicts with an existing host account",
    )


def _owned_export(path: Path, uid: int, gid: int) -> os.stat_result:
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)

    try:
        info = os.fstat(descriptor)

        require(
            stat.S_ISREG(info.st_mode)
            and info.st_nlink == 1
            and info.st_uid in {0, USAGE_UID, os.geteuid()},
            "SSO export must be a regular file written by the collector",
        )

        os.fchown(descriptor, uid, gid)
        os.fchmod(descriptor, 0o640)
        return info
    finally:
        os.close(descriptor)


def _export_bytes(path: Path) -> bytes:
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)

    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())

        require(
            stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
            "SSO export must be a regular file written by the collector",
        )

        return stream.read(1024 * 1024)


def adopt_usage_exports(export: Path) -> None:
    private = export / "private"

    for name in ("usage.prom", "lookup.key", "people.json"):
        legacy = export / name

        if not legacy.is_symlink() and not legacy.exists():
            continue

        if name == "usage.prom":
            _owned_export(legacy, USAGE_UID, 10005)
            continue

        target = private / name

        if target.is_symlink() or target.exists():
            if name == "lookup.key":
                require(
                    _export_bytes(legacy) == _export_bytes(target),
                    "Legacy lookup key differs from the private copy, review it",
                )

            _export_bytes(legacy)
            legacy.unlink()
            continue

        info = _owned_export(legacy, USAGE_UID, 10002)
        os.rename(legacy, target)
        moved = target.lstat()

        if (moved.st_dev, moved.st_ino) != (info.st_dev, info.st_ino):
            target.unlink()
            raise RuntimeError("Legacy SSO export changed while it was being moved")


def prepare(config: Mapping[str, str]) -> None:
    require(os.geteuid() == 0, "Production preparation requires a root operator")

    metrics_group(create=True)
    usage_user(create=True)

    for key, uid, gid, mode in (
        ("IDENTITY_KANIDM_DATA_DIR", 10001, 10001, 0o700),
        ("IDENTITY_PORTAL_STATE_DIR", 10002, 10002, 0o700),
        ("IDENTITY_POSIX_STATE_DIR", 10004, 10004, 0o700),
        ("IDENTITY_POSIX_STATUS_DIR", 10004, 10002, 0o750),
        ("IDENTITY_BACKUP_STATUS_DIR", 0, 10002, 0o750),
        ("IDENTITY_OPERATOR_SESSION_DIR", 0, 0, 0o700),
        ("IDENTITY_METRICS_DASHBOARD_DIR", 10002, 10005, 0o2750),
        ("IDENTITY_MEMBER_DASHBOARD_DIR", 10002, 10005, 0o2750),
        ("IDENTITY_USAGE_STATE_DIR", USAGE_UID, USAGE_UID, 0o700),
        ("IDENTITY_USAGE_EXPORT_DIR", USAGE_UID, 10005, 0o750),
    ):
        path = Path(config[key])
        require_root_path(path.parent, directory=True, missing=True)
        prepare_directory(path, uid, gid, mode)

    usage_state = Path(config["IDENTITY_USAGE_STATE_DIR"])

    for item in usage_state.iterdir():
        if item.is_file() and not item.is_symlink():
            os.chown(item, USAGE_UID, USAGE_UID)

    usage_export = Path(config["IDENTITY_USAGE_EXPORT_DIR"])
    prepare_directory(usage_export / "private", USAGE_UID, 10002, 0o2750)
    adopt_usage_exports(usage_export)
    backups = Path(config["IDENTITY_KANIDM_DATA_DIR"]) / "backups"
    prepare_directory(backups, 10001, 10001, 0o700)
    prepare_directory(
        Path(config["IDENTITY_PORTAL_STATE_DIR"]) / "enrollment", 10002, 10002, 0o700
    )
    metrics = Path(config["IDENTITY_PORTAL_STATE_DIR"]) / "metrics"
    prepare_directory(metrics, 10002, 10002, 0o700)
    prepare_directory(metrics / "observer", 10002, 10002, 0o700)
    directory = Path(config["IDENTITY_CONFIG_DIR"])
    require_root_path(directory, directory=True, missing=True)
    directory.mkdir(parents=True, exist_ok=True, mode=0o755)

    for filename in ("server.toml", "runtime.json"):
        target = directory / filename
        require_root_path(target, missing=True)
        expected = (ROOT / "deploy/oci" / filename).read_bytes()

        require(
            not target.exists() or target.read_bytes() == expected,
            "Existing deployment config differs, review before replacing it",
        )

        if not target.exists():
            target.write_bytes(expected)

        os.chown(target, 0, 0)
        target.chmod(0o644)

    renew(config, activate=False)
    backup_status(config)


def backup_status(config: Mapping[str, str]) -> None:
    require(os.geteuid() == 0, "Backup status export requires a root operator")

    now = time.time()
    times: list[float] = []

    for path in (Path(config["IDENTITY_KANIDM_DATA_DIR"]) / "backups").glob("*"):
        if path.is_symlink() or not path.name.endswith((".json", ".json.gz")):
            continue

        info = path.stat()

        if path.is_file() and info.st_size and info.st_mtime <= now:
            times.append(info.st_mtime)

    directory = Path(config["IDENTITY_BACKUP_STATUS_DIR"])
    require_root_path(directory, directory=True)

    with tempfile.NamedTemporaryFile(mode="w", dir=directory, delete=False) as stream:
        temporary = Path(stream.name)

        try:
            os.fchmod(stream.fileno(), 0o640)
            os.fchown(stream.fileno(), 0, 10002)
            json.dump(
                {
                    "checked_at": now,
                    "present": bool(times),
                    "latest_at": max(times) if times else None,
                },
                stream,
            )
            stream.flush()
            os.fsync(stream.fileno())
            temporary.replace(directory / "status.json")
        finally:
            temporary.unlink(missing_ok=True)


def renew(config: Mapping[str, str], activate: bool = True) -> None:
    require(os.geteuid() == 0, "Backend certificate renewal requires a root operator")

    pki = Path(config["IDENTITY_PKI_DIR"])
    require_root_path(pki, directory=True, missing=True)
    require_root_path(Path(config["IDENTITY_BACKEND_CA_KEY"]), missing=True, mode=0o600)
    pki.mkdir(parents=True, exist_ok=True, mode=0o755)
    require_root_path(pki / "renew.lock", missing=True)

    with (pki / "renew.lock").open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        require_root_path(pki / "ca.pem", missing=True)

        for service in ("kanidm", "portal"):
            require_root_path(pki / service, directory=True, missing=True)

        certificates.ensure_ca(pki, config["IDENTITY_BACKEND_CA_KEY"])
        changed = [
            service
            for service, host in (
                ("kanidm", "auth.slugsec.club"),
                ("portal", "my.slugsec.club"),
            )
            if certificates.issue(
                pki,
                config["IDENTITY_BACKEND_CA_KEY"],
                service,
                host,
                gid=10001 if service == "kanidm" else 10002,
            )
        ]

        if activate:
            for service in ("kanidm", "portal"):
                generation = (pki / service / "current").readlink()

                require(
                    re.fullmatch(r"generation-[a-f0-9]{24}", str(generation)),
                    "Backend TLS generation must stay in its service directory",
                )

                require_root_path(pki / service / generation, directory=True)
                activated = pki / f"{service}.activated"
                require_root_path(activated, missing=True)

                if activated.exists() and activated.read_text() == str(generation):
                    continue

                if service == "kanidm":
                    compose(config, "kill", "--signal", "SIGHUP", service)
                else:
                    compose(config, "restart", service)

                with tempfile.NamedTemporaryFile(
                    mode="w", dir=pki, delete=False
                ) as stream:
                    temporary = Path(stream.name)

                    try:
                        stream.write(str(generation))
                        stream.flush()
                        os.fsync(stream.fileno())
                        temporary.replace(activated)
                    finally:
                        temporary.unlink(missing_ok=True)

        print(
            "Backend certificates renewed"
            if changed
            else "Backend certificates remain valid"
        )


def token_remaining(config: Mapping[str, str], service: str, now: float) -> float:
    directory, filename, keys = SERVICE_TOKENS[service]
    value: object = json.loads((Path(config[directory]) / filename).read_text())

    for key in keys:
        value = json_object(value)[key]

    expiry = datetime.fromisoformat(json_string(value))

    require(expiry.tzinfo is not None, f"{service} token expiry lacks a timezone")

    return expiry.timestamp() - now


def retirement_pending(config: Mapping[str, str]) -> set[str]:
    operations = Path(config["IDENTITY_PORTAL_STATE_DIR"]) / "operations"
    retirements = operations / "retirements.json"
    journal = operations / "rotation-journal.json"
    pending: set[str] = set()

    if retirements.exists():
        queues = json_object(json.loads(retirements.read_text()))
        pending |= {service for service, ids in queues.items() if json_array(ids)}

    if journal.exists():
        pending |= set(json_object(json.loads(journal.read_text())))

    return pending


def cached_session(config: Mapping[str, str]) -> str | None:
    path = Path(config["IDENTITY_OPERATOR_SESSION_DIR"]) / "tokens.json"

    if not path.exists():
        return None

    instances = json_object(
        json_object(json.loads(path.read_text())).get("instances", {})
    )
    tokens = json_object(
        json_object(instances.get("identity-production", {})).get("tokens", {})
    )
    session = tokens.get("idm_admin@auth.slugsec.club")
    return None if session is None else json_string(session)


def operator_run(
    config: Mapping[str, str], *arguments: str
) -> subprocess.CompletedProcess[str]:
    return compose(
        config,
        "--profile",
        "operator",
        "run",
        "--rm",
        "--no-deps",
        "-T",
        *arguments,
        check=False,
    )


def operator(config: Mapping[str, str], *arguments: str) -> int:
    result = operator_run(config, *arguments)

    if result.returncode:
        print(result.stderr.strip().rpartition("\n")[2])

    return result.returncode


def maintain_service_tokens(
    config: Mapping[str, str],
    remaining: Mapping[str, float],
    due: set[str],
    pending: set[str],
) -> bool:
    login = operator_run(
        config,
        "--env",
        "IDENTITY_BOOTSTRAP_PASSWORD=1",
        "--entrypoint",
        "python3",
        "operator",
        "-c",
        OPERATOR_LOGIN,
    ).returncode

    if login:
        print(f"Operator login failed (exit {login}), no service token was changed")
        return False

    succeeded = True

    for service, seconds in remaining.items():
        if service not in due | pending:
            continue

        left = f"{seconds / 86400:.1f} days left"
        retired = (
            operator(config, "operator", "retire", service) if service in pending else 0
        )

        if retired:
            skipped = ", rotation skipped" if service in due else ""
            print(f"{service}: retirement failed (exit {retired}){skipped}, {left}")
            succeeded = False
            continue

        if service not in due:
            print(f"{service}: retired, not due, {left}")
            continue

        rotated = operator(config, "operator", "rotate", service)

        if rotated:
            print(f"{service}: rotation failed (exit {rotated}), {left}")
            succeeded = False
            continue

        print(f"{service}: rotated for 30 days, was {left}")

    return succeeded


def rotate_tokens(config: Mapping[str, str]) -> bool:
    require(os.geteuid() == 0, "Service token rotation requires a root operator")

    session = Path(config["IDENTITY_OPERATOR_SESSION_DIR"])
    lock_path = session / "token-rotation.lock"
    require_root_path(session, directory=True)
    require_root_path(lock_path, missing=True)

    with lock_path.open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        signal.signal(signal.SIGTERM, lambda _, __: sys.exit(1))  # unit stop logs out
        now = time.time()
        remaining = {
            service: token_remaining(config, service, now) for service in SERVICE_TOKENS
        }
        due = {
            service
            for service, seconds in remaining.items()
            if seconds < TOKEN_ROTATION_THRESHOLD_DAYS * 86400
        }
        pending = retirement_pending(config)

        if not due and not pending:
            print("Service tokens remain valid")
            return True

        before = cached_session(config)
        succeeded = False

        try:
            succeeded = maintain_service_tokens(config, remaining, due, pending)
        finally:
            if cached_session(config) != before:
                logout = operator(config, "operator", "logout", "idm_admin")
                print(
                    f"Operator logout failed (exit {logout})"
                    if logout
                    else "Operator session logged out"
                )
                succeeded = succeeded and not logout

        return succeeded


def main() -> None:
    startup_deadline = time.monotonic() + STARTUP_TIMEOUT_SECONDS
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "command",
        choices=(
            "validate",
            "prepare",
            "renew-certificates",
            "backup-status",
            "rotate-tokens",
            "private-stage",
            "up",
        ),
    )
    parser.add_argument("--env", required=True)
    arguments = parser.parse_args(namespace=Arguments())
    config = environment(arguments.env)

    if arguments.command == "prepare":
        prepare(config)
        return

    if arguments.command == "renew-certificates":
        renew(config)
        return

    if arguments.command == "backup-status":
        backup_status(config)
        return

    if arguments.command == "rotate-tokens":
        if not rotate_tokens(config):
            raise SystemExit(1)

        return

    validate(config, deadline=startup_deadline if arguments.command == "up" else None)

    if arguments.command == "private-stage":
        backup_status(config)
        compose(
            config,
            "up",
            "--detach",
            "kanidm",
            "posix",
            "access",
            "portal",
            "observer",
        )
        print("Private identity services staged")

    if arguments.command == "up":
        backup_status(config)
        compose(
            config,
            "up",
            "--detach",
            "kanidm",
            "posix",
            "access",
            "portal",
            "observer",
            timeout=remaining_timeout(startup_deadline),
        )
        wait_for_readiness(config, startup_deadline)

    print("Production deployment validated")


if __name__ == "__main__":
    try:
        main()
    except subprocess.TimeoutExpired as error:
        print("Deployment command timed out, output was withheld", file=sys.stderr)
        raise SystemExit(1) from error
    except (OSError, ValueError, RuntimeError) as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1) from error
