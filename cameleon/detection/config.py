"""Detection and capture settings: defaults, validation, load/save (config/rules.yaml)."""
from copy import deepcopy
from pathlib import Path

import yaml

CONFIG_PATH = Path(__file__).resolve().parents[2] / "config" / "rules.yaml"

# Every tunable value lives here. The type of each default decides how a
# new value is validated (bool, whole number >= 1, ratio 0..1, or text).
DEFAULTS = {
    "port_scan": {"enabled": True, "window_seconds": 10, "min_ports": 15},
    "syn_flood": {"enabled": True, "window_seconds": 5, "min_syn": 100,
                  "max_completion": 0.3},
    "icmp_sweep": {"enabled": True, "window_seconds": 10, "min_hosts": 10},
    "arp_spoofing": {"enabled": True, "min_macs": 2},
    "spoofed_source": {"enabled": True, "ttl_spread": 32, "min_packets": 10},
    "backscatter": {"enabled": True, "min_unsolicited": 5},
    "capture": {"default_interface": "", "default_filter": ""},
}


def _coerce(default, value, label: str):
    """Convert `value` to the type of `default`, or raise ValueError."""
    if isinstance(default, bool):  # bool first: bool is a subclass of int
        if isinstance(value, bool):
            return value
        text = str(value).strip().lower()
        if text in ("true", "1", "yes", "on"):
            return True
        if text in ("false", "0", "no", "off"):
            return False
        raise ValueError(f"{label}: expected true or false")
    if isinstance(default, int):
        try:
            number = int(float(value))
        except (TypeError, ValueError):
            raise ValueError(f"{label}: expected a whole number") from None
        if number < 1:
            raise ValueError(f"{label}: must be at least 1")
        return number
    if isinstance(default, float):
        try:
            number = float(value)
        except (TypeError, ValueError):
            raise ValueError(f"{label}: expected a number") from None
        if not 0 <= number <= 1:
            raise ValueError(f"{label}: must be between 0 and 1")
        return number
    return str(value).strip()


def merge_config(base: dict, incoming: dict) -> dict:
    """Return `base` updated with `incoming`. Unknown keys are ignored."""
    result = deepcopy(base)
    for section, values in (incoming or {}).items():
        if section not in DEFAULTS or not isinstance(values, dict):
            continue
        for key, value in values.items():
            if key in DEFAULTS[section]:
                result[section][key] = _coerce(
                    DEFAULTS[section][key], value, f"{section}.{key}")
    return result


def load_config() -> dict:
    """Defaults overlaid with config/rules.yaml (a damaged file is ignored)."""
    cfg = deepcopy(DEFAULTS)
    try:
        saved = yaml.safe_load(CONFIG_PATH.read_text()) or {}
        cfg = merge_config(cfg, saved)
    except (OSError, ValueError, yaml.YAMLError):
        pass
    return cfg


def save_config(cfg: dict) -> None:
    """Write the settings to config/rules.yaml."""
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(yaml.safe_dump(cfg, sort_keys=False))
