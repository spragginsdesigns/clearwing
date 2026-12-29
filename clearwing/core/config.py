import os
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]


def _make_private_directory(directory: Path) -> None:
    """Create a config directory, or close an existing one to other accounts."""
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name != "posix":
        return  # Windows reports every directory as world-writable.
    info = directory.stat()
    # A sticky directory such as /tmp is shared on purpose, and other accounts
    # cannot replace our file there.
    if info.st_mode & stat.S_ISVTX or not info.st_mode & 0o077:
        return
    if info.st_uid == os.geteuid():
        directory.chmod(0o700)
    elif info.st_mode & 0o022:
        raise PermissionError(
            f"refusing to save credentials in {directory}: it belongs to another "
            "account and others can write to it"
        )


def _write_private_file(path: Path, content: str) -> None:
    """Atomically replace *path* with a file only its owner can read."""
    if path.is_symlink():
        # Follow a link the user made, such as one into a dotfiles repository.
        # Someone else's link could point the write at any file we own.
        if os.name == "posix" and path.lstat().st_uid != os.geteuid():
            raise PermissionError(f"refusing to follow another account's symlink: {path}")
        path = path.resolve()
    if path.exists() and not path.is_file():
        raise OSError(f"config path must be a regular file: {path}")

    # mkstemp creates the file with mode 0600, so the key is never exposed.
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        os.unlink(temporary)
        raise


def update_private_config(path: Path, updates: dict[str, Any]) -> None:
    """Merge top-level sections into an owner-only YAML config file."""
    _make_private_directory(path.parent)
    existing: dict[str, Any] = {}
    if path.is_file():
        try:
            loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (UnicodeError, yaml.YAMLError):
            loaded = None
        if isinstance(loaded, dict):
            existing = loaded
    existing.update(updates)
    _write_private_file(path, yaml.safe_dump(existing, default_flow_style=False, sort_keys=True))


def clearwing_home() -> Path:
    """Return the Clearwing home directory.

    Resolution order:
      1. ``CLEARWING_HOME`` environment variable
      2. ``~/.clearwing``
    """
    raw = os.environ.get("CLEARWING_HOME")
    if raw:
        return Path(raw).expanduser().resolve()
    return Path.home() / ".clearwing"


def _is_dev_checkout() -> bool:
    """True when running from a git checkout (developer install)."""
    return (Path(__file__).resolve().parent.parent.parent / ".git").is_dir()


def default_results_dir(subdir: str) -> str:
    """Return the default output directory for a pipeline.

    In a dev checkout results land in ``./results/<subdir>`` (relative to
    cwd).  For a PyPI install they go to ``~/.clearwing/results/<subdir>``
    so nothing is written into an arbitrary working directory.
    """
    if _is_dev_checkout():
        return f"./results/{subdir}"
    return str(clearwing_home() / "results" / subdir)


@dataclass
class SourceHuntLimits:
    """Centralized limits for the sourcehunt pipeline.

    Every module reads its limits from this single dataclass.  Defaults
    match the previously-hardcoded values for backward compatibility.
    """

    max_file_size: int = 1_000_000
    max_matches_per_pattern: int = 50
    max_entry_points_per_file: int = 20
    max_entries_per_file: int = 10
    max_seed_context_chars: int = 2000
    max_dedup_candidates: int = 3
    max_disclosure_batch_size: int = 5
    semgrep_timeout_seconds: int = 300

    @classmethod
    def from_env(cls) -> "SourceHuntLimits":
        """Build limits with env-var overrides."""
        kwargs: dict[str, int] = {}
        if val := os.environ.get("CLEARWING_MAX_FILE_SIZE"):
            kwargs["max_file_size"] = int(val)
        if val := os.environ.get("CLEARWING_SEMGREP_TIMEOUT"):
            kwargs["semgrep_timeout_seconds"] = int(val)
        if val := os.environ.get("CLEARWING_MAX_MATCHES_PER_PATTERN"):
            kwargs["max_matches_per_pattern"] = int(val)
        if val := os.environ.get("CLEARWING_MAX_ENTRY_POINTS_PER_FILE"):
            kwargs["max_entry_points_per_file"] = int(val)
        return cls(**kwargs)


@dataclass
class ScanConfig:
    """Configuration for scanning operations."""

    target: str = ""
    ports: list = field(default_factory=lambda: list(range(1, 1025)))
    # Default to "connect" (TCP connect / nmap -sT): works without root on
    # every OS. "syn" (raw-socket SYN scan via libpnet_pyo3) needs root + a
    # route to a usable IP source; without it every probe raises
    # PermissionError and the report looks empty. Users can opt back into
    # SYN explicitly.
    scan_type: str = "connect"
    threads: int = 100
    timeout: int = 1
    os_detection: bool = True
    service_detection: bool = True
    vulnerability_scan: bool = True
    exploit: bool = False
    output_format: str = "text"
    output_file: str | None = None
    log_file: str | None = None
    verbose: bool = False
    decoy_count: int = 0
    fragment_packets: bool = False


class Config:
    """Configuration management for Clearwing."""

    DEFAULT_CONFIG = {
        "scanning": {
            "default_ports": list(range(1, 1025)) + [3389, 5900, 8080, 8443],
            "common_ports": [
                21,
                22,
                23,
                25,
                53,
                80,
                110,
                143,
                443,
                445,
                993,
                995,
                3306,
                3389,
                5900,
                8080,
            ],
            "scan_timeout": 1,
            "max_threads": 100,
            "retry_count": 2,
        },
        "exploitation": {
            "auto_exploit": False,
            "metasploit_host": "127.0.0.1",
            "metasploit_port": 55553,
            "metasploit_password": os.environ.get("CLEARWING_MSF_PASSWORD", "msf"),
        },
        "reporting": {
            "default_format": "text",
            "include_recommendations": True,
            "include_mitigations": True,
        },
        "database": {"path": "clearwing.db", "auto_backup": True},
        "asm": {
            # Attack-Surface Management. Named scopes are defined here and
            # referenced by name (e.g. `clearwing asm scan acme`):
            #   scopes:
            #     acme:
            #       domains: [acme.com, acme.io]
            #       exclusions: [legacy.acme.com]
            "scopes": {},
            # Passive discovery is always available. These enrich it when set;
            # keys conventionally come from env vars (see below).
            "shodan_api_key_env": "SHODAN_API_KEY",
            "censys_api_id_env": "CENSYS_API_ID",
            "censys_api_secret_env": "CENSYS_API_SECRET",
            "github_api_key_env": "GITHUB_API_KEY",
            # Continuous monitor.
            "poll_interval_seconds": 86400,  # daily
            "scan_new_assets": True,  # run port/service/vuln scans on new hosts
            # Outbound notifications (only active when a URL is set). The env
            # var is checked first, then this literal.
            "slack_webhook_env": "CLEARWING_SLACK_WEBHOOK",
            "slack_webhook_url": "",
            "webhook_url": "",
            # Threat-intel prioritization (CISA KEV + EPSS, both public feeds).
            "threat_intel": True,
        },
    }

    #: Default path searched when no explicit config_file is passed.
    #: Users can put provider / scan / exploitation settings here and
    #: they persist across sessions.
    DEFAULT_CONFIG_PATH = clearwing_home() / "config.yaml"

    #: The user's personal config in ~/.clearwing/, which always holds
    #: provider credentials regardless of CLEARWING_HOME overrides.
    _USER_CONFIG_PATH = Path.home() / ".clearwing" / "config.yaml"

    def __init__(self, config_file: str | None = None):
        self.config = self.DEFAULT_CONFIG.copy()
        # Load from CLEARWING_HOME (or ~/.clearwing) first.
        if self.DEFAULT_CONFIG_PATH.exists():
            self.load(str(self.DEFAULT_CONFIG_PATH))
        # When CLEARWING_HOME points elsewhere (e.g. a blind-test
        # sandbox), still load the user's personal config for provider
        # credentials — scan isolation shouldn't lock out LLM access.
        if self.DEFAULT_CONFIG_PATH != self._USER_CONFIG_PATH and self._USER_CONFIG_PATH.exists():
            self.load(str(self._USER_CONFIG_PATH))
        if config_file:
            self.load(config_file)

    # ---- Provider section accessors --------------------------------------

    def get_provider_section(self) -> dict[str, Any]:
        """Return the `provider:` section of the config, or {}.

        Shape (all fields optional):
            provider:
              base_url: https://openrouter.ai/api/v1
              api_key: ${OPENROUTER_API_KEY}
              model: anthropic/claude-opus-4
        """
        section = self.config.get("provider")
        return dict(section) if isinstance(section, dict) else {}

    def get_providers_config(self) -> dict[str, Any]:
        """Return the full multi-provider routing config.

        Shape (all fields optional):
            providers:
              openrouter:
                base_url: https://openrouter.ai/api/v1
                api_key: ${OPENROUTER_API_KEY}
              local_llama:
                base_url: http://localhost:11434/v1
                api_key: ollama
            routes:
              default: openrouter
              hunter: openrouter
              verifier: local_llama
            task_models:
              hunter: anthropic/claude-opus-4
              verifier: qwen2.5-coder:32b

        Or the role-based shape (see docs/model-roles.md), which
        ``ProviderManager.from_config`` expands into per-task routes:
            model_roles:
              providers: [deepseek, anthropic]
              overrides:
                frontier: {model: claude-opus-4-7, reasoning: max}
        """
        out: dict[str, Any] = {}
        if "provider" in self.config:
            out["provider"] = self.config["provider"]
        if "providers" in self.config:
            out["providers"] = self.config["providers"]
        if "routes" in self.config:
            out["routes"] = self.config["routes"]
        if "task_models" in self.config:
            out["task_models"] = self.config["task_models"]
        if "model_roles" in self.config:
            out["model_roles"] = self.config["model_roles"]
        return out

    def load(self, config_file: str) -> None:
        """Load configuration from a YAML file."""
        path = Path(config_file)
        if path.exists():
            with open(path) as f:
                file_config = yaml.safe_load(f)
                self._merge_config(file_config)

    def _merge_config(self, new_config: dict[str, Any]) -> None:
        """Merge new configuration with existing configuration."""
        for key, value in new_config.items():
            if isinstance(value, dict) and key in self.config:
                self.config[key].update(value)
            else:
                self.config[key] = value

    def save(self, config_file: str) -> None:
        """Save current configuration to a YAML file."""
        path = Path(config_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        _write_private_file(path, yaml.dump(self.config, default_flow_style=False))

    def get(self, *keys: str, default: Any = None) -> Any:
        """Get a configuration value by nested keys."""
        value = self.config
        for key in keys:
            if isinstance(value, dict):
                value = value.get(key, default)
            else:
                return default
        return value

    def set(self, *keys: str, value: Any) -> None:
        """Set a configuration value by nested keys."""
        config: dict[str, Any] = self.config
        for key in keys[:-1]:
            if key not in config:
                config[key] = {}
            config = config[key]
        config[keys[-1]] = value
