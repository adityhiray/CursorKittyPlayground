"""Read-only macOS resource sampler. Values state whether they are measured or estimated."""
import ctypes
import fcntl
import os
from pathlib import Path
import stat
import sys
import time


GIB = 1024 ** 3
DOCUMENT_ASSISTANT_LOCK_PATH = (
    Path.home()
    / "Library"
    / "Containers"
    / "local.cursorkitty.documentassistant"
    / "Data"
    / "Library"
    / "Application Support"
    / "CursorKittyDocumentAssistant"
    / "model-load.lock"
)


class _RUsageInfoV4(ctypes.Structure):
    """Darwin libproc rusage_info_v4 fields in SDK-declared order."""
    _fields_ = [("uuid", ctypes.c_uint8 * 16)] + [
        (name, ctypes.c_uint64) for name in (
            "user_time", "system_time", "pkg_idle_wakeups", "interrupt_wakeups",
            "pageins", "wired_size", "resident_size", "physical_footprint",
            "process_start_abstime", "process_exit_abstime", "child_user_time",
            "child_system_time", "child_pkg_idle_wakeups", "child_interrupt_wakeups",
            "child_pageins", "child_elapsed_abstime", "disk_bytes_read", "disk_bytes_written",
            "cpu_time_qos_default", "cpu_time_qos_maintenance", "cpu_time_qos_background",
            "cpu_time_qos_utility", "cpu_time_qos_legacy", "cpu_time_qos_user_initiated",
            "cpu_time_qos_user_interactive", "billed_system_time", "serviced_system_time",
            "logical_writes", "lifetime_max_physical_footprint", "instructions", "cycles",
            "billed_energy", "serviced_energy", "interval_max_physical_footprint",
            "runnable_time",
        )
    ]


class NativeMacResourceSampler:
    def __init__(self, process_info=None, process_lookup=None):
        if sys.platform != "darwin":
            raise RuntimeError("Native macOS resource sampling requires macOS")
        if process_info is None:
            from Foundation import NSProcessInfo
            process_info = NSProcessInfo.processInfo()
        self.process_info = process_info
        self.process_lookup = process_lookup or self._lookup_process
        self._libsystem = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        self._libsystem.os_proc_available_memory.restype = ctypes.c_uint64
        self._libproc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        self._libproc.proc_pid_rusage.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.POINTER(_RUsageInfoV4)]
        self._libproc.proc_pid_rusage.restype = ctypes.c_int
        self._libproc.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
        self._libproc.proc_pidinfo.restype = ctypes.c_int
        self._libproc.proc_listallpids.argtypes = [ctypes.c_void_p, ctypes.c_int]
        self._libproc.proc_listallpids.restype = ctypes.c_int
        self._libproc.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        self._libproc.proc_pidpath.restype = ctypes.c_int
        self.total_memory_bytes = int(process_info.physicalMemory())
        try:
            import psutil
            self._psutil = psutil
        except ImportError:
            self._psutil = None
        try:
            import Metal
            self.metal_device = Metal.MTLCreateSystemDefaultDevice()
        except Exception:
            self.metal_device = None
        self._thermal_names = {0: "Nominal", 1: "Fair", 2: "Serious", 3: "Critical"}
        self._cpu_samples = {}
        self._model_lock_fd = None
        self.PROC_PIDTASKINFO = 4

    def other_worker_pids(self, exclude_pid=None):
        """Return PIDs of any other running KittyAIWorker process (chat or XPC)."""
        count = self._libproc.proc_listallpids(None, 0)
        if count <= 0:
            return []
        capacity = max(count + 64, 512)
        buf = (ctypes.c_int * capacity)()
        nbytes = self._libproc.proc_listallpids(buf, ctypes.sizeof(buf))
        if nbytes <= 0:
            return []
        actual = min(capacity, nbytes // ctypes.sizeof(ctypes.c_int))
        path_buf = ctypes.create_string_buffer(4096)
        found = []
        for idx in range(actual):
            pid = int(buf[idx])
            if pid <= 0 or (exclude_pid is not None and pid == int(exclude_pid)):
                continue
            length = self._libproc.proc_pidpath(pid, path_buf, ctypes.sizeof(path_buf))
            if length <= 0:
                continue
            path = path_buf.value.decode("utf-8", errors="ignore")
            if path.endswith("/KittyAIWorker.app/Contents/MacOS/KittyAIWorker"):
                found.append(pid)
        return found

    def other_model_active(self, exclude_pid=None):
        return bool(self.other_worker_pids(exclude_pid=exclude_pid))

    @property
    def model_lock_held(self):
        return self._model_lock_fd is not None

    def try_acquire_model_lock(self, lock_path=None):
        """Fail-closed shared advisory lock preventing concurrent chat & doc-assistant loads."""
        if self._model_lock_fd is not None:
            return True
        path = Path(lock_path) if lock_path is not None else DOCUMENT_ASSISTANT_LOCK_PATH
        try:
            if not path.parent.is_dir():
                return False
            flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(path), flags, 0o600)
        except OSError:
            return False
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                os.close(fd)
                return False
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            try:
                os.close(fd)
            except OSError:
                pass
            return False
        self._model_lock_fd = fd
        return True

    def release_model_lock(self):
        fd = self._model_lock_fd
        self._model_lock_fd = None
        if fd is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass

    def validate_config(self, config):
        from .ai_config import model_layer_count
        return config.validate_hardware(
            metal_available=self.metal_device is not None,
            max_gpu_layers=model_layer_count(config.model) if self.metal_device is not None else 0,
            cpu_thread_limit=max(1, os.cpu_count() or 1),
        )

    def _lookup_process(self, pid):
        class TaskInfo(ctypes.Structure):
            _fields_ = [("virtual_size", ctypes.c_uint64), ("resident_size", ctypes.c_uint64),
                        ("user_time", ctypes.c_uint64), ("system_time", ctypes.c_uint64),
                        ("threads_user", ctypes.c_uint64), ("threads_system", ctypes.c_uint64),
                        ("policy", ctypes.c_int32), ("faults", ctypes.c_int32),
                        ("pageins", ctypes.c_int32), ("cow_faults", ctypes.c_int32),
                        ("messages_sent", ctypes.c_int32), ("messages_received", ctypes.c_int32),
                        ("mach_syscalls", ctypes.c_int32), ("unix_syscalls", ctypes.c_int32),
                        ("context_switches", ctypes.c_int32), ("thread_count", ctypes.c_int32),
                        ("running_threads", ctypes.c_int32), ("priority", ctypes.c_int32)]
        info = TaskInfo()
        size = self._libproc.proc_pidinfo(int(pid), self.PROC_PIDTASKINFO, 0, ctypes.byref(info), ctypes.sizeof(info))
        if size != ctypes.sizeof(info):
            raise OSError("proc_pidinfo did not return task metrics")
        footprint = None
        source = None
        usage = _RUsageInfoV4()
        if self._libproc.proc_pid_rusage(int(pid), 4, ctypes.byref(usage)) == 0:
            footprint = int(usage.physical_footprint)
            source = "Darwin rusage_info_v4.phys_footprint"
        now = time.monotonic()
        total_cpu = info.user_time + info.system_time
        previous = self._cpu_samples.get(int(pid))
        cpu = None
        if previous is not None and now > previous[1]:
            cpu = max(0.0, (total_cpu - previous[0]) / (now - previous[1]) / 1e9 * 100)
        self._cpu_samples[int(pid)] = (total_cpu, now)
        try:
            os.kill(int(pid), 0)
            status = "running"
        except OSError:
            status = "unavailable"
        return {"rss_bytes": int(info.resident_size), "physical_footprint_bytes": footprint,
                "footprint_source": source,
                "cpu_percent": cpu, "status": status}

    def low_power_mode(self):
        value = getattr(self.process_info, "isLowPowerModeEnabled", None)
        return bool(value() if callable(value) else value) if value is not None else False

    def memory_pressure(self):
        if self._psutil is not None:
            available = int(self._psutil.virtual_memory().available)
            fraction = available / self.total_memory_bytes if self.total_memory_bytes else 0
            return fraction < 0.08
        available = int(self._libsystem.os_proc_available_memory())
        fraction = available / self.total_memory_bytes if self.total_memory_bytes else 0
        return fraction < 0.08

    def snapshot(self, worker_pid=None):
        available = int(self._libsystem.os_proc_available_memory())
        system_available = None
        system_available_kind = "unavailable; not inferred from process allowance"
        if self._psutil is not None:
            try:
                system_available = int(self._psutil.virtual_memory().available)
                system_available_kind = "psutil available estimate (system-wide reclaimable memory)"
            except Exception:
                pass
        thermal = getattr(self.process_info, "thermalState", None)
        thermal_value = int(thermal() if callable(thermal) else thermal) if thermal is not None else None
        worker = None
        if worker_pid:
            try:
                worker = self.process_lookup(worker_pid)
            except Exception:
                worker = {"status": "unavailable", "rss_bytes": None,
                          "physical_footprint_bytes": None, "footprint_source": None, "cpu_percent": None}
        return {
            "total_physical_memory_bytes": self.total_memory_bytes,
            "process_available_memory_bytes": available,
            "process_available_memory_kind": "os_proc_available_memory estimate (process-specific)",
            "system_available_memory_bytes": system_available,
            "system_available_memory_kind": system_available_kind,
            "memory_pressure": self.memory_pressure(),
            "memory_pressure_kind": "estimated from process-available memory",
            "low_power_mode": self.low_power_mode(),
            "thermal_state": self._thermal_names.get(thermal_value, "Unknown"),
            "worker_pid": worker_pid,
            "worker": worker,
            "sampled_at_monotonic": time.monotonic(),
        }

    def __call__(self, worker_pid=None):
        result = self.snapshot(worker_pid)
        worker = result["worker"] or {}
        return {
            "system_available_gb": result["system_available_memory_bytes"] / GIB if result["system_available_memory_bytes"] is not None else None,
            "process_available_gb": result["process_available_memory_bytes"] / GIB,
            "process_rss_gb": worker.get("rss_bytes") / GIB if worker.get("rss_bytes") is not None else None,
            "process_footprint_gb": worker.get("physical_footprint_bytes") / GIB if worker.get("physical_footprint_bytes") is not None else None,
        }
