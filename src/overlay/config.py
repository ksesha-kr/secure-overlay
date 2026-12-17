from dataclasses import dataclass, field
from pathlib import Path
import yaml


@dataclass
class Config:
    node_id_bits: int = 256
    state_dir: Path = Path("/var/lib/overlay")

    listen_host: str = "0.0.0.0"
    listen_port: int = 7000
    max_frame_payload: int = 65536

    k_bucket_size: int = 4
    alpha: int = 3
    replication_factor: int = 3

    bootstrap_peers: list[dict] = field(default_factory=list)

    require_secure_channel: bool = True

    lookup_timeout_s: float = 3
    build_timeout_s: float = 10
    message_timeout_s: float = 15
    ttl_default: int = 240
    republish_interval: float = 120
    refresh_interval: float = 60
    purge_interval: float = 30
    min_relays: int = 3
    pool_size: int = 3
    max_file_bytes: int = 16 * 1024 * 1024
    file_timeout_s: float = 30
    tunnel_ttl_s: int = 300

    def __post_init__(self):
        if self.node_id_bits != 256 or self.max_frame_payload != 65536:
            raise ValueError("v1 uses 256-bit identifiers and 65536-byte frames")
        if not (
            120 <= self.ttl_default <= 300
            and 0 < self.republish_interval <= self.ttl_default / 2
        ):
            raise ValueError("invalid TTL or republish interval")
        if not (
            3 <= self.min_relays <= 6
            and self.pool_size >= 1
            and 2 <= self.replication_factor <= self.k_bucket_size
        ):
            raise ValueError("invalid path or replication settings")
        if (
            min(
                self.alpha,
                self.max_file_bytes,
                self.lookup_timeout_s,
                self.build_timeout_s,
                self.message_timeout_s,
                self.file_timeout_s,
                self.tunnel_ttl_s,
                self.refresh_interval,
                self.purge_interval,
            )
            <= 0
        ):
            raise ValueError("limits and timers must be positive")

    @classmethod
    def from_mapping(cls, raw, **overrides):
        from dataclasses import fields

        values = {f.name: raw[f.name] for f in fields(cls) if f.name in raw}
        values.update(overrides)
        if "state_dir" in values:
            values["state_dir"] = Path(values["state_dir"])
        return cls(**values)


def load_config(path: Path | None = None) -> Config:
    if path is None:
        return Config()
    return Config.from_mapping(yaml.safe_load(path.read_text()) or {})
