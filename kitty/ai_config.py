"""Validated local configuration for the optional synthetic AI worker."""
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import tempfile
import math


PRESETS = {
    "Adaptive": {"model": "qwen3-1.7b", "ram_budget_gb": 3.0, "cpu_threads": 2, "context_tokens": 4096, "idle_unload_seconds": 0, "gpu_acceleration": False, "gpu_offload_layers": 0},
    "Eco": {"model": "qwen3-1.7b", "ram_budget_gb": 2.5, "cpu_threads": 1, "context_tokens": 1024, "idle_unload_seconds": 0, "gpu_acceleration": False, "gpu_offload_layers": 0},
    "Balanced": {"model": "qwen3-1.7b", "ram_budget_gb": 2.5, "cpu_threads": 2, "context_tokens": 2048, "idle_unload_seconds": 0, "gpu_acceleration": False, "gpu_offload_layers": 0},
    "Performance": {"model": "qwen3-1.7b", "ram_budget_gb": 3.0, "cpu_threads": 4, "context_tokens": 4096, "idle_unload_seconds": 0, "gpu_acceleration": False, "gpu_offload_layers": 0},
}
MODELS = frozenset(("qwen3-1.7b", "qwen3-4b-instruct-2507"))
GPU_CPU_ONLY = (False, 0)
GPU_FULL_METAL = (True, -1)


def _finite_number(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(value)
    except (OverflowError, TypeError):
        return False


def model_layer_count(model):
    return {"qwen3-1.7b": 28, "qwen3-4b-instruct-2507": 36}.get(model)


def default_config_path():
    return Path.home() / "Library" / "Application Support" / "CursorKitty" / "ai-resources.json"


@dataclass(frozen=True)
class AIResourceConfig:
    enabled: bool = False
    security_lockout: bool = False
    preset: str = "Adaptive"
    model: str = "qwen3-1.7b"
    ram_budget_gb: float = 3.0
    cpu_threads: int = 2
    gpu_acceleration: bool = False
    gpu_offload_layers: int = 0
    context_tokens: int = 4096
    max_generated_tokens: int = 512
    request_timeout_seconds: float = 15.0
    idle_unload_seconds: float = 0.0
    restrict_low_power_mode: bool = True
    restrict_system_memory_pressure: bool = True

    def validate(self):
        if not isinstance(self.enabled, bool):
            raise ValueError("enabled must be boolean")
        if not isinstance(self.security_lockout, bool):
            raise ValueError("security_lockout must be boolean")
        if not isinstance(self.preset, str):
            raise ValueError("preset must be a string")
        if self.preset not in (*PRESETS, "Custom"):
            raise ValueError("unknown operating preset")
        if not isinstance(self.model, str):
            raise ValueError("model must be a string")
        if self.model not in MODELS:
            raise ValueError("unsupported model")
        if not _finite_number(self.ram_budget_gb) or not 1 <= self.ram_budget_gb <= 64:
            raise ValueError("RAM budget must be between 1 and 64 GB")
        if type(self.cpu_threads) is not int or not 1 <= self.cpu_threads <= 64:
            raise ValueError("CPU threads must be between 1 and 64")
        if not isinstance(self.gpu_acceleration, bool) or type(self.gpu_offload_layers) is not int:
            raise ValueError("invalid GPU settings")
        if ((not self.gpu_acceleration and self.gpu_offload_layers != 0)
                or (self.gpu_acceleration and self.gpu_offload_layers == 0)
                or self.gpu_offload_layers < -1):
            raise ValueError("GPU settings must be CPU-only (0), full Metal (-1), or a positive partial layer count")
        if type(self.context_tokens) is not int or not 256 <= self.context_tokens <= 131072:
            raise ValueError("context length must be between 256 and 131072 tokens")
        if type(self.max_generated_tokens) is not int or not 1 <= self.max_generated_tokens <= self.context_tokens:
            raise ValueError("generated token limit must fit within context")
        if not _finite_number(self.request_timeout_seconds) or not 0.1 <= self.request_timeout_seconds <= 3600:
            raise ValueError("request timeout must be between 0.1 and 3600 seconds")
        if not _finite_number(self.idle_unload_seconds) or not 0 <= self.idle_unload_seconds <= 86400:
            raise ValueError("idle unload must be between 0 and 86400 seconds")
        if not isinstance(self.restrict_low_power_mode, bool) or not isinstance(self.restrict_system_memory_pressure, bool):
            raise ValueError("restriction settings must be boolean")
        return self

    def validate_hardware(self, *, metal_available, max_gpu_layers=None, cpu_thread_limit=None):
        """Apply host-specific GPU limits separately from portable config validation."""
        self.validate()
        if cpu_thread_limit is not None:
            if type(cpu_thread_limit) is not int or cpu_thread_limit < 1 or self.cpu_threads > cpu_thread_limit:
                raise ValueError("CPU threads exceed the host hardware limit")
        if not self.gpu_acceleration:
            return self
        if metal_available is not True:
            raise ValueError("Metal acceleration is unavailable on this host")
        layers = model_layer_count(self.model)
        requested = layers if self.gpu_offload_layers == -1 else self.gpu_offload_layers
        if requested > layers:
            raise ValueError("GPU offload exceeds the selected model's layer count")
        if max_gpu_layers is not None:
            if type(max_gpu_layers) is not int or max_gpu_layers < 0:
                raise ValueError("invalid hardware GPU layer limit")
            if requested > max_gpu_layers:
                raise ValueError("GPU offload exceeds the host's supported layer limit")
        return self

    @classmethod
    def from_preset(cls, name, **overrides):
        if name != "Custom" and name not in PRESETS:
            raise ValueError("unknown operating preset")
        values = {"preset": name}
        values.update(PRESETS.get(name, {}))
        values.update(overrides)
        return cls(**values).validate()

    @classmethod
    def cpu_only(cls, **values):
        return cls(**{**values, "gpu_acceleration": False, "gpu_offload_layers": 0}).validate()

    @classmethod
    def full_metal(cls, **values):
        return cls(**{**values, "gpu_acceleration": True, "gpu_offload_layers": -1}).validate()

    @classmethod
    def partial_metal(cls, layers, **values):
        if type(layers) is not int or layers <= 0:
            raise ValueError("partial Metal offload requires a positive integer layer count")
        return cls(**{**values, "gpu_acceleration": True, "gpu_offload_layers": layers}).validate()


def load_config(path=None):
    path = Path(path or default_config_path())
    if not path.exists():
        return AIResourceConfig()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("configuration root must be an object")
        return AIResourceConfig(**raw).validate()
    except (OSError, TypeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"Could not load AI resource configuration: {exc}") from exc


def save_config(config, path=None):
    config.validate()
    path = Path(path or default_config_path())
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path.parent, 0o700)
    fd, temp_name = tempfile.mkstemp(prefix=".ai-resources-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(asdict(config), stream, sort_keys=True, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temp_name, 0o600)
        os.replace(temp_name, path)
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass
    return path
