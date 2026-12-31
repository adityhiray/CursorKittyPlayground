"""Portable adaptive resource-profile selection and bounded retry policy.

Pure Python (no PyObjC). Preserves manual RAM/CPU limits as hard maximums,
preserves the 1.5 GiB system memory reserve, and never silently truncates
security instructions or required document context.
"""
from dataclasses import dataclass
import math
import time


MEMORY_RESERVE_GB = 1.5
ADAPTIVE_MODES = frozenset({"Adaptive", "Eco", "Balanced", "Performance"})


@dataclass(frozen=True)
class AdaptiveProfile:
    name: str
    cpu_threads: int
    context_tokens: int
    ram_budget_gb: float
    measured_peak_footprint_mib: float
    measured_peak_rss_mib: float
    max_rss_budget_gb: float = 0.0

    @property
    def effective_rss_budget_gb(self) -> float:
        return self.max_rss_budget_gb if self.max_rss_budget_gb > 0 else self.ram_budget_gb


# Measured on Apple M3 16 GiB unified memory (CPU-only Qwen3 1.7B Q4_K_M, n_batch <= 512).
# RSS budgets keep >= 2.5 GiB because mmap'd model pages raise RSS to 2118-2463 MiB.
# Physical footprint (actual private dirty+compressed memory) is 1172-1565 MiB.
VERIFIED_PROFILES: tuple[AdaptiveProfile, ...] = (
    AdaptiveProfile("Eco-1T-1024", cpu_threads=1, context_tokens=1024, ram_budget_gb=2.5,
                    measured_peak_footprint_mib=1228.2, measured_peak_rss_mib=2200.4, max_rss_budget_gb=2.5),
    AdaptiveProfile("Eco-2T-1024", cpu_threads=2, context_tokens=1024, ram_budget_gb=2.5,
                    measured_peak_footprint_mib=1228.2, measured_peak_rss_mib=2230.2, max_rss_budget_gb=2.5),
    AdaptiveProfile("Balanced-2T-2048", cpu_threads=2, context_tokens=2048, ram_budget_gb=2.5,
                    measured_peak_footprint_mib=1340.3, measured_peak_rss_mib=2312.4, max_rss_budget_gb=2.7),
    AdaptiveProfile("Performance-4T-2048", cpu_threads=4, context_tokens=2048, ram_budget_gb=2.5,
                    measured_peak_footprint_mib=1340.4, measured_peak_rss_mib=2270.1, max_rss_budget_gb=2.7),
    AdaptiveProfile("Extended-2T-4096", cpu_threads=2, context_tokens=4096, ram_budget_gb=3.0,
                    measured_peak_footprint_mib=1564.5, measured_peak_rss_mib=2463.1, max_rss_budget_gb=3.0),
)

# Physical-footprint-based profiles (footprint budget = measured peak footprint + >= 0.35 GiB headroom;
# max_rss_budget_gb = separate mmap-inclusive RSS ceiling). Always paired with the full 1.5 GiB system reserve.
FOOTPRINT_VERIFIED_PROFILES: tuple[AdaptiveProfile, ...] = (
    AdaptiveProfile("Compact-1T-512", cpu_threads=1, context_tokens=512, ram_budget_gb=1.5,
                    measured_peak_footprint_mib=1172.2, measured_peak_rss_mib=2118.4, max_rss_budget_gb=2.5),
    AdaptiveProfile("Eco-1T-1024", cpu_threads=1, context_tokens=1024, ram_budget_gb=1.6,
                    measured_peak_footprint_mib=1228.2, measured_peak_rss_mib=2200.4, max_rss_budget_gb=2.5),
    AdaptiveProfile("Balanced-2T-2048", cpu_threads=2, context_tokens=2048, ram_budget_gb=1.7,
                    measured_peak_footprint_mib=1340.3, measured_peak_rss_mib=2312.4, max_rss_budget_gb=2.7),
    AdaptiveProfile("Extended-2T-4096", cpu_threads=2, context_tokens=4096, ram_budget_gb=2.0,
                    measured_peak_footprint_mib=1564.5, measured_peak_rss_mib=2463.1, max_rss_budget_gb=3.0),
)


def select_adaptive_footprint_profile(
    *,
    max_ram_budget_gb: float | None = None,
    max_cpu_threads: int = 2,
    max_context_tokens: int = 4096,
    system_available_gb: float | None,
    prompt_tokens: int,
    max_generated_tokens: int,
    host_cpu_count: int = 8,
    reserve_gb: float = MEMORY_RESERVE_GB,
    profiles: tuple[AdaptiveProfile, ...] = FOOTPRINT_VERIFIED_PROFILES,
) -> AdaptiveProfile | None:
    """Select a safe measured physical-footprint profile within the 1.5 GiB reserve.

    Prefers Balanced-2T-2048 for ordinary conversations when safely possible,
    stepping down to Eco-1T-1024 / Compact-1T-512 under memory pressure, and
    stepping up to Extended-2T-4096 only when required for prompt+response length.
    """
    if system_available_gb is None or not math.isfinite(system_available_gb) or system_available_gb < 0:
        return None
    avail_budget_cap = float(system_available_gb) - float(reserve_gb)
    if max_ram_budget_gb is not None:
        if not math.isfinite(max_ram_budget_gb) or max_ram_budget_gb < 1.0:
            return None
        avail_budget_cap = min(avail_budget_cap, float(max_ram_budget_gb))
    cpu_cap = min(int(max_cpu_threads), max(1, int(host_cpu_count)))
    required_ctx = max(1, int(prompt_tokens) + int(max_generated_tokens))
    eligible = [
        p for p in profiles
        if p.cpu_threads <= cpu_cap
        and p.ram_budget_gb <= avail_budget_cap
        and p.context_tokens <= int(max_context_tokens)
        and p.context_tokens >= required_ctx
    ]
    if not eligible:
        return None
    # Prefer Balanced-2T-2048 for ordinary conversations when eligible.
    for p in eligible:
        if p.name == "Balanced-2T-2048":
            return p
    # Otherwise pick the smallest context >= required_ctx (or largest affordable if stepping down).
    return max(eligible, key=lambda p: (p.context_tokens <= 2048, p.context_tokens, p.cpu_threads, -p.ram_budget_gb))


def estimate_prompt_tokens(text: str) -> int:
    """Conservative upper-bound token estimate (~3.2 chars/token + chat wrapper)."""
    utf8_len = len((text or "").encode("utf-8"))
    return max(1, math.ceil(utf8_len / 3.0) + 96)


def select_adaptive_profile(
    *,
    mode: str = "Adaptive",
    max_ram_budget_gb: float,
    max_cpu_threads: int,
    max_context_tokens: int = 4096,
    min_context_tokens: int = 0,
    system_available_gb: float | None,
    prompt_tokens: int,
    max_generated_tokens: int,
    host_cpu_count: int = 8,
    reserve_gb: float = MEMORY_RESERVE_GB,
    profiles: tuple[AdaptiveProfile, ...] = VERIFIED_PROFILES,
) -> AdaptiveProfile | None:
    """Pick the best benchmark-verified profile within all hard limits, or None."""
    if mode not in ADAPTIVE_MODES:
        raise ValueError(f"Unsupported adaptive mode: {mode}")
    if system_available_gb is None or not math.isfinite(system_available_gb) or system_available_gb < 0:
        return None
    if not math.isfinite(max_ram_budget_gb) or max_ram_budget_gb < 1.0:
        return None
    if max_cpu_threads < 1 or max_context_tokens < 256:
        return None

    cpu_cap = min(int(max_cpu_threads), max(1, int(host_cpu_count)))
    avail_budget_cap = min(float(max_ram_budget_gb), float(system_available_gb) - float(reserve_gb))
    required_ctx = max(int(prompt_tokens) + int(max_generated_tokens), int(min_context_tokens))

    eligible = [
        p for p in profiles
        if p.cpu_threads <= cpu_cap
        and p.ram_budget_gb <= avail_budget_cap
        and p.context_tokens <= int(max_context_tokens)
        and p.context_tokens >= required_ctx
    ]
    if not eligible:
        return None

    if mode == "Eco":
        # Smallest memory footprint and fewest threads first.
        return min(eligible, key=lambda p: (p.ram_budget_gb, p.cpu_threads, p.context_tokens))
    if mode == "Balanced":
        # Prefer 2-thread 2048-ctx profile if eligible, otherwise largest affordable up to 2 threads.
        two_t = [p for p in eligible if p.cpu_threads <= 2]
        pool = two_t or eligible
        return max(pool, key=lambda p: (p.context_tokens <= 2048, p.cpu_threads, -p.ram_budget_gb))
    if mode == "Performance":
        # Highest throughput (most threads, then larger context) within manual caps.
        return max(eligible, key=lambda p: (p.cpu_threads, p.context_tokens, -p.ram_budget_gb))
    # Adaptive: prefer smallest memory budget that fits required context cleanly with good CPU.
    return max(eligible, key=lambda p: (-p.ram_budget_gb, p.cpu_threads, -p.context_tokens))


@dataclass(frozen=True)
class AdaptiveRetryPolicy:
    max_attempts: int = 3
    initial_delay_s: float = 0.5
    max_delay_s: float = 4.0
    stable_samples_required: int = 2
    sample_interval_s: float = 0.1

    def wait_for_stable_memory(self, sample_available_fn, required_gb: float,
                               cancel_event=None, sleep_fn=time.sleep) -> tuple[bool, int]:
        """Wait with bounded backoff until ``stable_samples_required`` consecutive
        samples meet ``required_gb``. Never loops forever; returns ``(ready, attempts)``."""
        delay = self.initial_delay_s
        for attempt in range(1, self.max_attempts + 1):
            if cancel_event is not None and cancel_event.is_set():
                return False, attempt
            stable = 0
            for _ in range(self.stable_samples_required):
                if cancel_event is not None and cancel_event.is_set():
                    return False, attempt
                avail = sample_available_fn()
                if avail is None or not math.isfinite(avail) or avail < required_gb:
                    stable = 0
                    break
                stable += 1
                if stable < self.stable_samples_required:
                    sleep_fn(self.sample_interval_s)
            if stable >= self.stable_samples_required:
                return True, attempt
            if attempt < self.max_attempts:
                if cancel_event is not None:
                    if cancel_event.wait(delay):
                        return False, attempt
                else:
                    sleep_fn(delay)
                delay = min(self.max_delay_s, delay * 2.0)
        return False, self.max_attempts
