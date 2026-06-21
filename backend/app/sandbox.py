import docker
import time
import uuid
import os
import json
import threading
import signal as _signal
from typing import Optional, Tuple, List, Dict, Any
from datetime import datetime
from pathlib import Path

from .config import settings, SUPPORTED_LANGUAGES
from .schemas import SandboxExecution, SandboxLogEntry


# ---------------------------------------------------------------------------
# Python专用wrapper（已验证的抗DoS版本）
# ---------------------------------------------------------------------------
SANDBOX_WRAPPER_PYTHON = r'''
import sys
import os
import traceback
import faulthandler
import signal
import time
import resource
import gc

faulthandler.enable()

SANDBOX_TIMEOUT = int(os.environ.get("SANDBOX_TIMEOUT", "30"))
MAX_CPU_SECONDS = int(os.environ.get("MAX_CPU_SECONDS", "15"))
MAX_VIRTUAL_MEM = 256 * 1024 * 1024
MAX_DATA_MEM = 192 * 1024 * 1024
MAX_STACK = 32 * 1024 * 1024
MAX_FILE_SIZE = 8 * 1024 * 1024
MAX_PROCESSES = 16
MAX_OPEN_FILES = 64

start_wall = time.time()

try:
    resource.setrlimit(resource.RLIMIT_CPU, (MAX_CPU_SECONDS, MAX_CPU_SECONDS + 2))
    resource.setrlimit(resource.RLIMIT_AS, (MAX_VIRTUAL_MEM, MAX_VIRTUAL_MEM))
    resource.setrlimit(resource.RLIMIT_DATA, (MAX_DATA_MEM, MAX_DATA_MEM))
    resource.setrlimit(resource.RLIMIT_STACK, (MAX_STACK, MAX_STACK))
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_FILE_SIZE, MAX_FILE_SIZE))
    resource.setrlimit(resource.RLIMIT_NOFILE, (MAX_OPEN_FILES, MAX_OPEN_FILES))
    try:
        resource.setrlimit(resource.RLIMIT_NPROC, (MAX_PROCESSES, MAX_PROCESSES))
    except (ValueError, OSError):
        pass
    try:
        resource.setrlimit(resource.RLIMIT_MEMLOCK, (65536, 65536))
    except (ValueError, OSError):
        pass
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
except Exception as _rlim_err:
    print(f"[SANDBOX] rlimit warn: {_rlim_err}", file=sys.stderr)

def _sig_alarm(signum, frame):
    print(f"[SANDBOX] WALL-CLOCK TIMEOUT after {time.time()-start_wall:.2f}s (killed by SIGALRM)", file=sys.stderr)
    try:
        os.killpg(os.getpgrp(), _signal.SIGKILL)
    except Exception:
        pass
    os._exit(124)

def _sig_xcpu(signum, frame):
    print(f"[SANDBOX] CPU-TIME LIMIT exceeded after {time.time()-start_wall:.2f}s (killed by SIGXCPU)", file=sys.stderr)
    try:
        os.killpg(os.getpgrp(), _signal.SIGKILL)
    except Exception:
        pass
    os._exit(137)

def _sig_segv(signum, frame):
    print(f"[SANDBOX] MEMORY FAULT SIGSEGV at {time.time()-start_wall:.2f}s", file=sys.stderr)
    os._exit(139)

signal.signal(signal.SIGALRM, _sig_alarm)
signal.signal(signal.SIGXCPU, _sig_xcpu)
signal.signal(signal.SIGSEGV, _sig_segv)
signal.signal(signal.SIGABRT, _sig_segv)

try:
    os.setpgrp()
except Exception:
    pass

signal.alarm(SANDBOX_TIMEOUT)

_blacklist_builtins = {
    "breakpoint", "compile", "eval", "exec", "exit", "quit",
    "__import__", "input", "open",
}
_safe_builtins = {}
_real_builtins = __builtins__ if isinstance(__builtins__, dict) else __builtins__.__dict__
for _k, _v in _real_builtins.items():
    if _k in _blacklist_builtins:
        def _blocked(*args, **kwargs):
            raise PermissionError(f"[SANDBOX] builtin '{_k}' is disabled in sandbox")
        _safe_builtins[_k] = _blocked
    else:
        _safe_builtins[_k] = _v

_module_blacklist = [
    "os", "subprocess", "sys", "ctypes", "cffi", "shutil", "multiprocessing",
    "socket", "http.client", "urllib", "urllib.request", "urllib3", "requests",
    "pickle", "marshal", "shelve", "dbm", "sqlite3", "posix", "pty", "tty",
    "signal", "resource", "gc", "inspect", "builtins", "threading", "_thread",
    "importlib", "zipimport", "pkgutil",
]

_original_import = __builtins__.__import__ if isinstance(__builtins__, dict) else __builtins__.__import__

def _safe_import(name, globals=None, locals=None, fromlist=(), level=0):
    base = name.split(".")[0].lower()
    if base in _module_blacklist:
        raise ImportError(f"[SANDBOX] module '{name}' is blocked for security")
    if level > 0:
        raise ImportError(f"[SANDBOX] relative imports are blocked")
    return _original_import(name, globals, locals, fromlist, level)

_safe_builtins["__import__"] = _safe_import

print(f"[SANDBOX] Python {sys.version.split()[0]} | PID={os.getpid()} | PGID={os.getpgrp()}", file=sys.stderr)
print(f"[SANDBOX] rlimit: CPU={MAX_CPU_SECONDS}s MEM={MAX_VIRTUAL_MEM//1048576}M WALL={SANDBOX_TIMEOUT}s", file=sys.stderr)

result = {"status": "pending", "error": "", "duration": 0}

code_globals = {"__name__": "__sandbox_main__", "__builtins__": _safe_builtins}

try:
    with open("/sandbox/code/user_code.py", "r", encoding="utf-8", errors="replace") as _f:
        _src = _f.read()
    compiled = compile(_src, "/sandbox/code/user_code.py", "exec")
    exec(compiled, code_globals)
    result["status"] = "success"
except MemoryError:
    result["status"] = "oom"
    result["error"] = "MemoryError: sandbox memory limit exceeded"
    print(f"[SANDBOX] OOM killed at wall {time.time()-start_wall:.2f}s", file=sys.stderr)
except SystemExit as e:
    result["status"] = "exit"
    result["error"] = f"SystemExit({e.code})"
except PermissionError as e:
    result["status"] = "blocked"
    result["error"] = str(e)
    print(f"[SANDBOX] Blocked: {e}", file=sys.stderr)
except Exception as e:
    result["status"] = "error"
    result["error"] = traceback.format_exc(limit=8)
    print(f"[SANDBOX] EXCEPTION: {type(e).__name__}: {e}", file=sys.stderr)
finally:
    result["duration"] = time.time() - start_wall
    print(f"[SANDBOX] Finished wall={result['duration']:.2f}s status={result['status']}", file=sys.stderr)
    try:
        sys.stdout.flush()
        sys.stderr.flush()
    except Exception:
        pass

try:
    os.killpg(os.getpgrp(), _signal.SIGTERM)
except Exception:
    pass
'''


# ---------------------------------------------------------------------------
# 编译型语言通用 bash wrapper（C++/Java/Go 通用）
#   - ulimit 限制 CPU / 虚拟内存 / 文件大小 / 进程数
#   - timeout 墙钟限制
#   - 先编译后执行，分离编译错误和运行时错误
# ---------------------------------------------------------------------------
SANDBOX_WRAPPER_BASH = r'''#!/bin/bash
# 通用编译型语言沙箱 wrapper
# 通过环境变量 LANG_BUILD_CMD 和 LANG_RUN_CMD 控制具体语言的编译和执行

set -u
SANDBOX_TIMEOUT=${SANDBOX_TIMEOUT:-30}
MAX_CPU=${MAX_CPU_SECONDS:-15}
MAX_MEM_KB=$(( 256 * 1024 ))
MAX_FILE_KB=$(( 8 * 1024 ))
MAX_PROCS=16
MAX_FDS=64

cd /sandbox/code

echo "[SANDBOX] starting compile+run, wall limit=${SANDBOX_TIMEOUT}s cpu=${MAX_CPU}s mem=${MAX_MEM_KB}KB" >&2

# ---------- 内核级资源硬限制 ----------
ulimit -t $MAX_CPU            2>/dev/null || true   # CPU时间(秒)
ulimit -v $MAX_MEM_KB         2>/dev/null || true   # 虚拟内存(KB)
ulimit -d $(( 192 * 1024 ))   2>/dev/null || true   # 数据段
ulimit -s $(( 32 * 1024 ))    2>/dev/null || true   # 栈
ulimit -f $MAX_FILE_KB        2>/dev/null || true   # 文件大小(KB)
ulimit -n $MAX_FDS            2>/dev/null || true   # 文件句柄
ulimit -u $MAX_PROCS          2>/dev/null || true   # 进程数
ulimit -c 0                   2>/dev/null || true   # 禁止core dump

# ---------- 编译阶段 ----------
echo "[SANDBOX] ====== BUILD PHASE ======" >&2
BUILD_START=$(date +%s%N)
BUILD_EXIT=0
if [ -n "${LANG_BUILD_CMD:-}" ]; then
    timeout --kill-after=2 $(( SANDBOX_TIMEOUT / 2 + 5 )) bash -c "$LANG_BUILD_CMD" > /tmp/build.stdout 2> /tmp/build.stderr
    BUILD_EXIT=$?
    cat /tmp/build.stdout
    if [ -s /tmp/build.stderr ]; then
        cat /tmp/build.stderr >&2
    fi
fi
BUILD_END=$(date +%s%N)
BUILD_MS=$(( (BUILD_END - BUILD_START) / 1000000 ))

if [ $BUILD_EXIT -ne 0 ]; then
    echo "[SANDBOX] BUILD FAILED exit=$BUILD_EXIT time=${BUILD_MS}ms" >&2
    exit $BUILD_EXIT
fi
echo "[SANDBOX] BUILD OK in ${BUILD_MS}ms" >&2

# ---------- 运行阶段 ----------
echo "[SANDBOX] ====== RUN PHASE ======" >&2
if [ -z "${LANG_RUN_CMD:-}" ]; then
    echo "[SANDBOX] No run command, exiting" >&2
    exit 0
fi

RUN_START=$(date +%s%N)
timeout --kill-after=2 $(( SANDBOX_TIMEOUT / 2 + 5 )) bash -c "$LANG_RUN_CMD"
RUN_EXIT=$?
RUN_END=$(date +%s%N)
RUN_MS=$(( (RUN_END - RUN_START) / 1000000 ))

if [ $RUN_EXIT -eq 124 ] || [ $RUN_EXIT -eq 137 ]; then
    echo "[SANDBOX] RUN TIMEOUT or KILLED exit=$RUN_EXIT time=${RUN_MS}ms" >&2
else
    echo "[SANDBOX] RUN FINISHED exit=$RUN_EXIT time=${RUN_MS}ms" >&2
fi

exit $RUN_EXIT
'''


# ---------------------------------------------------------------------------
# 语言配置表：定义每种语言的镜像、源文件名、编译命令、执行命令、wrapper
# ---------------------------------------------------------------------------
LANGUAGE_CONFIGS: Dict[str, Dict[str, Any]] = {
    "python": {
        "image": SUPPORTED_LANGUAGES["python"]["image"],
        "source_file": "user_code.py",
        "wrapper_file": "wrapper.py",
        "wrapper_content": SANDBOX_WRAPPER_PYTHON,
        "wrapper_exec": ["python3", "-S", "-s", "-E", "/sandbox/code/wrapper.py"],
        "build_cmd": None,
        "run_cmd": None,
        "env_extra": {
            "PYTHONUNBUFFERED": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
            "PYTHONSAFEPATH": "1",
        },
    },
    "cpp": {
        "image": SUPPORTED_LANGUAGES["cpp"]["image"],
        "source_file": "user_code.cpp",
        "wrapper_file": "wrapper.sh",
        "wrapper_content": SANDBOX_WRAPPER_BASH,
        "wrapper_exec": ["bash", "/sandbox/code/wrapper.sh"],
        "build_cmd": "g++ -std=c++17 -O0 -o /sandbox/code/user_code.bin /sandbox/code/user_code.cpp 2>&1",
        "run_cmd": "/sandbox/code/user_code.bin",
        "env_extra": {},
    },
    "java": {
        "image": SUPPORTED_LANGUAGES["java"]["image"],
        "source_file": "Main.java",
        "wrapper_file": "wrapper.sh",
        "wrapper_content": SANDBOX_WRAPPER_BASH,
        "wrapper_exec": ["bash", "/sandbox/code/wrapper.sh"],
        "build_cmd": "cd /sandbox/code && javac -encoding UTF-8 Main.java 2>&1",
        "run_cmd": "cd /sandbox/code && java -Xmx128m -Xss256k -Djava.security.egd=file:/dev/./urandom Main",
        "env_extra": {
            "_JAVA_OPTIONS": "-XX:+UseSerialGC -Xms16m -Xmx128m -XX:MaxMetaspaceSize=64m",
        },
    },
    "go": {
        "image": SUPPORTED_LANGUAGES["go"]["image"],
        "source_file": "main.go",
        "wrapper_file": "wrapper.sh",
        "wrapper_content": SANDBOX_WRAPPER_BASH,
        "wrapper_exec": ["bash", "/sandbox/code/wrapper.sh"],
        "build_cmd": "cd /sandbox/code && go build -o /sandbox/code/user_code.bin -buildvcs=false /sandbox/code/main.go 2>&1",
        "run_cmd": "/sandbox/code/user_code.bin",
        "env_extra": {
            "GOCACHE": "/tmp/go-cache",
            "GOPATH": "/tmp/go-path",
            "GOFLAGS": "-mod=mod",
        },
    },
}


class SandboxManager:
    """多语言安全沙箱管理器：多层超时、资源限制、进程组强杀"""

    def __init__(self):
        self.client: Optional[docker.DockerClient] = None
        self._lock = threading.Lock()
        self._active_containers: Dict[str, docker.models.containers.Container] = {}
        self._zombie_cleanup_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

        self._connect_docker_safe()
        self._ensure_network()
        self._ensure_directories()
        self._purge_orphan_sandboxes()
        self._start_zombie_reaper()

    # ------------------------------------------------------------------
    # 语言与镜像工具
    # ------------------------------------------------------------------
    def is_language_supported(self, lang: str) -> bool:
        return lang.lower() in LANGUAGE_CONFIGS

    def get_language_config(self, lang: str) -> Dict[str, Any]:
        lang = lang.lower()
        if lang not in LANGUAGE_CONFIGS:
            raise ValueError(f"不支持的编程语言: {lang}")
        return LANGUAGE_CONFIGS[lang]

    def list_supported_languages(self) -> List[Dict[str, str]]:
        out = []
        for key, meta in SUPPORTED_LANGUAGES.items():
            out.append({
                "key": key,
                "name": meta["name"],
                "description": meta["description"],
                "file_ext": meta["file_ext"],
            })
        return out

    # ------------------------------------------------------------------
    # Docker连接：带重试和优雅降级
    # ------------------------------------------------------------------
    def _connect_docker_safe(self) -> bool:
        for attempt in range(3):
            try:
                self.client = docker.from_env(timeout=15)
                self.client.ping()
                return True
            except Exception as e:
                print(f"[SANDBOX] Docker connect attempt {attempt+1} failed: {e}")
                if attempt < 2:
                    time.sleep(2)
        print("[SANDBOX] CRITICAL: Docker is unreachable! Sandbox functionality disabled.")
        self.client = None
        return False

    def _ensure_network(self):
        if not self.client:
            return
        try:
            self.client.networks.get(settings.SANDBOX_NETWORK)
        except docker.errors.NotFound:
            try:
                self.client.networks.create(
                    settings.SANDBOX_NETWORK,
                    driver="bridge",
                    internal=True,
                    check_duplicate=True,
                )
            except Exception as e:
                print(f"[SANDBOX] network create error (non-fatal): {e}")
        except Exception as e:
            print(f"[SANDBOX] network check error: {e}")

    def _ensure_directories(self):
        try:
            Path(settings.SHARED_CODE_DIR).mkdir(parents=True, exist_ok=True)
            Path(settings.REPORT_OUTPUT_DIR).mkdir(parents=True, exist_ok=True)
        except Exception as e:
            print(f"[SANDBOX] directory init error: {e}")

    # ------------------------------------------------------------------
    # 僵尸进程清理：周期性扫描并强杀遗留沙箱
    # ------------------------------------------------------------------
    def _start_zombie_reaper(self):
        def _loop():
            while not self._stop_event.is_set():
                try:
                    self._purge_orphan_sandboxes()
                except Exception:
                    pass
                self._stop_event.wait(30)

        self._zombie_cleanup_thread = threading.Thread(target=_loop, daemon=True, name="sandbox-zombie-reaper")
        self._zombie_cleanup_thread.start()

    def _purge_orphan_sandboxes(self):
        if not self.client:
            return
        try:
            cutoff = time.time() - (settings.SANDBOX_TIMEOUT + 60)
            for c in self.client.containers.list(all=True, filters={"name": "audit-sandbox-"}):
                try:
                    created = c.attrs.get("Created", "")
                    name = c.name
                    parts = name.rsplit("-", 1)
                    if len(parts) == 2 and parts[1].isdigit():
                        ts = int(parts[1])
                        if ts < cutoff:
                            print(f"[SANDBOX] purging orphan container {c.short_id} ({name})")
                            self._force_kill_container(c)
                except Exception:
                    continue
        except Exception as e:
            print(f"[SANDBOX] purge error: {e}")

    def _force_kill_container(self, container):
        try:
            container.kill(signal="SIGKILL")
        except Exception:
            pass
        try:
            container.remove(force=True, v=True)
        except Exception:
            pass
        self._active_containers.pop(container.short_id, None)

    # ------------------------------------------------------------------
    # 代码写入
    # ------------------------------------------------------------------
    def _static_dos_scan(self, code: str) -> Optional[str]:
        if len(code) > settings.MAX_CODE_SIZE:
            return "代码长度超过上限"
        depth = 0; max_depth = 0
        for ch in code:
            if ch in "([{": depth += 1; max_depth = max(max_depth, depth)
            elif ch in ")]}": depth -= 1
        if max_depth > 400:
            return f"检测到极深嵌套 ({max_depth}层)，疑似栈溢出DoS攻击"
        return None

    def _write_code_file(self, code: str, language: str, session_id: str) -> Tuple[str, Dict[str, Any]]:
        cfg = self.get_language_config(language)
        code_dir = Path(settings.SHARED_CODE_DIR) / session_id
        try:
            code_dir.mkdir(parents=True, exist_ok=True)
            (code_dir / cfg["source_file"]).write_text(code, encoding="utf-8")
            (code_dir / cfg["wrapper_file"]).write_text(cfg["wrapper_content"], encoding="utf-8")
            try:
                os.chmod(code_dir / cfg["source_file"], 0o444)
                os.chmod(code_dir / cfg["wrapper_file"], 0o555)
            except Exception:
                pass
        except Exception as e:
            raise RuntimeError(f"写入沙箱代码失败: {e}")
        return str(code_dir), cfg

    # ------------------------------------------------------------------
    # 主执行入口：根据 language 选择不同镜像和命令
    # ------------------------------------------------------------------
    def run_code(self, code: str, language: str = "python", session_id: Optional[str] = None) -> SandboxExecution:
        lang = language.lower()
        if not self.is_language_supported(lang):
            raise ValueError(f"不支持的编程语言: {language}")

        cfg = self.get_language_config(lang)

        if session_id is None:
            session_id = uuid.uuid4().hex[:12]

        result = SandboxExecution(
            container_id=session_id,
            image=cfg["image"],
            language=lang,
            command=" ".join(cfg["wrapper_exec"]),
            duration_ms=0,
        )

        # Docker不可用时的优雅降级
        if not self.client:
            self._append_err(result, "[SANDBOX] Docker服务不可用，沙箱执行已跳过（仅静态模式）")
            self._analyze_syscalls(result, code)
            return result

        # 静态预扫描
        warn = self._static_dos_scan(code)
        if warn:
            self._append_err(result, f"[SANDBOX] STATIC SCAN WARN: {warn}")

        container = None
        watchdog = None
        watchdog_killed = threading.Event()
        start_time = time.time()

        try:
            code_path, cfg = self._write_code_file(code, lang, session_id)
            container_name = f"audit-sandbox-{session_id}-{int(time.time())}"

            # 检查镜像是否存在
            try:
                self.client.images.get(cfg["image"])
            except docker.errors.ImageNotFound:
                self._append_err(result, f"[SANDBOX] 镜像 {cfg['image']} 不存在，跳过沙箱执行。请先构建对应语言的沙箱镜像。")
                self._analyze_syscalls(result, code)
                return result
            except Exception as e:
                print(f"[SANDBOX] image check warn: {e}")

            mem_bytes = self._parse_mem_limit(settings.SANDBOX_MEM_LIMIT)

            # 组装环境变量
            env = {
                "HOME": "/tmp",
                "TMPDIR": "/tmp",
                "SANDBOX_TIMEOUT": str(settings.SANDBOX_TIMEOUT),
                "MAX_CPU_SECONDS": str(max(settings.SANDBOX_TIMEOUT - 5, 5)),
            }
            env.update(cfg.get("env_extra", {}))
            if cfg.get("build_cmd"):
                env["LANG_BUILD_CMD"] = cfg["build_cmd"]
            if cfg.get("run_cmd"):
                env["LANG_RUN_CMD"] = cfg["run_cmd"]

            host_config = self.client.api.create_host_config(
                mem_limit=mem_bytes,
                memswap_limit=mem_bytes,
                mem_swappiness=0,
                nano_cpus=int(settings.SANDBOX_CPU_LIMIT * 1e9),
                pids_limit=settings.SANDBOX_PIDS_LIMIT,
                binds={code_path: {"bind": "/sandbox/code", "mode": "ro"}},
                tmpfs={"/tmp": "size=64m,mode=1777,noexec,nosuid,nodev",
                       "/var/tmp": "size=16m,mode=1777,noexec,nosuid,nodev",
                       "/dev/shm": "size=16m,mode=1777,noexec,nosuid,nodev"},
                readonly_rootfs=True,
                network_mode=settings.SANDBOX_NETWORK,
                cap_drop=["ALL"],
                security_opt=["no-new-privileges:true"],
                ulimits=[
                    docker.types.Ulimit(name="cpu", hard=15, soft=12),
                    docker.types.Ulimit(name="as", hard=mem_bytes, soft=mem_bytes),
                    docker.types.Ulimit(name="fsize", hard=8*1024*1024, soft=4*1024*1024),
                    docker.types.Ulimit(name="nofile", hard=64, soft=32),
                    docker.types.Ulimit(name="nproc", hard=settings.SANDBOX_PIDS_LIMIT, soft=settings.SANDBOX_PIDS_LIMIT // 2),
                ],
                init=True,
                log_config=docker.types.LogConfig(
                    type="json-file",
                    config={"max-size": "4m", "max-file": "2"}
                ),
            )

            container = self.client.containers.create(
                image=cfg["image"],
                command=cfg["wrapper_exec"],
                name=container_name,
                hostname="sandbox",
                user="1000:1000",
                detach=True,
                environment=env,
                working_dir="/sandbox/code",
                host_config=host_config,
                network_disabled=False,
                labels={"audit-sandbox": "true", "session": session_id, "lang": lang},
            )

            container_id = container.short_id
            result.container_id = container_id
            self._active_containers[container_id] = container

            # 看门狗
            hard_timeout = settings.SANDBOX_TIMEOUT + 8
            def _watchdog():
                slept = 0.0
                tick = 0.2
                while slept < hard_timeout:
                    if watchdog_killed.is_set():
                        return
                    try:
                        c = self.client.containers.get(container_id)
                        if c.status not in ("created", "running", "paused"):
                            return
                    except Exception:
                        return
                    time.sleep(tick)
                    slept += tick
                print(f"[SANDBOX] WATCHDOG: container {container_id} exceeded HARD timeout {hard_timeout}s, FORCE KILL")
                result.timeout = True
                result.killed = True
                try:
                    self._append_err(result, f"[SANDBOX] WATCHDOG: 强制杀死超时容器 (>{hard_timeout}s)")
                    container.kill(signal="SIGKILL")
                    time.sleep(0.5)
                    container.remove(force=True, v=True)
                except Exception:
                    pass

            watchdog = threading.Thread(target=_watchdog, daemon=True, name=f"sandbox-watchdog-{session_id}")
            watchdog.start()

            try:
                container.start()
            except Exception as e:
                raise RuntimeError(f"容器启动失败 (可能是内存不足或资源冲突): {e}")

            try:
                wait_result = container.wait(timeout=settings.SANDBOX_TIMEOUT + 5)
                result.exit_code = wait_result.get("StatusCode")
            except (docker.errors.APIError, TimeoutError, Exception) as e:
                result.timeout = True
                result.killed = True
                self._append_err(result, f"[SANDBOX] wait超时或异常: {type(e).__name__}")
                try:
                    container.kill(signal="SIGKILL")
                except Exception:
                    pass

            watchdog_killed.set()
            if watchdog.is_alive():
                watchdog.join(timeout=1.0)

            elapsed = time.time() - start_time
            result.duration_ms = int(elapsed * 1000)

            if elapsed >= settings.SANDBOX_TIMEOUT:
                result.timeout = True
                result.killed = True

            stdout_raw, stderr_raw = "", ""
            try:
                stdout_raw = container.logs(stdout=True, stderr=False, tail=1500).decode("utf-8", errors="replace")
                stderr_raw = container.logs(stdout=False, stderr=True, tail=1500).decode("utf-8", errors="replace")
            except Exception as e:
                self._append_err(result, f"[SANDBOX] logs拉取失败: {e}")

            # 编译型语言编译失败识别
            if result.exit_code not in (0, None) and lang != "python":
                stderr_lower = stderr_raw.lower()
                compile_indicators = [
                    "error:", "compile", "syntax", "undeclared", "undefined reference",
                    "compilation", "cannot find", "class, interface, or enum expected",
                    "build failed", "javac", "g++", "go build",
                ]
                if any(ind in stderr_lower for ind in compile_indicators) or "[SANDBOX] BUILD FAILED" in stderr_raw:
                    compile_err_lines = [l for l in stderr_raw.splitlines() if not l.startswith("[SANDBOX]")][:30]
                    result.compile_error = "\n".join(compile_err_lines).strip() or f"编译失败 (exit={result.exit_code})"
                    self._append_err(result, f"[SANDBOX] COMPILE ERROR (lang={lang}): {result.compile_error[:200]}")

            now = datetime.utcnow().isoformat() + "Z"
            result.stdout = [
                SandboxLogEntry(timestamp=now, type="stdout", content=line)
                for line in stdout_raw.splitlines() if line.strip()
            ]
            result.stderr = [
                SandboxLogEntry(timestamp=now, type="stderr", content=line)
                for line in stderr_raw.splitlines() if line.strip()
            ]

            if result.exit_code in (124, 137, 139, 143):
                if result.exit_code == 124:
                    self._append_err(result, f"[SANDBOX] 墙钟超时 (exit=124)，死循环或长耗时任务已被杀")
                elif result.exit_code == 137:
                    self._append_err(result, f"[SANDBOX] OOM或SIGKILL (exit=137)，代码超出内存或CPU限制")
                elif result.exit_code == 139:
                    self._append_err(result, f"[SANDBOX] SIGSEGV段错误 (exit=139)，内存越界或栈溢出")
                result.killed = True

            self._analyze_syscalls(result, stdout_raw + "\n" + stderr_raw + "\n" + code)

        except MemoryError:
            self._append_err(result, "[SANDBOX] HOST OOM: 宿主机内存不足，无法创建沙箱，请稍后重试")
            result.duration_ms = int((time.time() - start_time) * 1000)
        except Exception as e:
            self._append_err(result, f"[SANDBOX] FATAL: {type(e).__name__}: {e}")
            result.duration_ms = int((time.time() - start_time) * 1000)
        finally:
            watchdog_killed.set()
            if watchdog and watchdog.is_alive():
                try:
                    watchdog.join(timeout=2.0)
                except Exception:
                    pass
            if container is not None:
                try:
                    self._force_kill_container(container)
                except Exception:
                    pass
            try:
                code_dir = Path(settings.SHARED_CODE_DIR) / session_id
                if code_dir.exists():
                    for f in code_dir.glob("*"):
                        try:
                            f.unlink()
                        except Exception:
                            pass
                    try:
                        code_dir.rmdir()
                    except Exception:
                        pass
            except Exception:
                pass

        return result

    # ------------------------------------------------------------------
    # 工具函数
    # ------------------------------------------------------------------
    @staticmethod
    def _append_err(result: SandboxExecution, msg: str):
        now = datetime.utcnow().isoformat() + "Z"
        result.stderr.append(SandboxLogEntry(timestamp=now, type="error", content=msg))
        print(msg)

    @staticmethod
    def _parse_mem_limit(s: str) -> int:
        s = s.strip().lower()
        mult = 1
        if s.endswith("g"):
            mult = 1024 ** 3; s = s[:-1]
        elif s.endswith("m"):
            mult = 1024 ** 2; s = s[:-1]
        elif s.endswith("k"):
            mult = 1024; s = s[:-1]
        try:
            return int(float(s) * mult)
        except Exception:
            return 512 * 1024 * 1024

    @staticmethod
    def _analyze_syscalls(result: SandboxExecution, log_text: str):
        import re
        dangerous_patterns = {
            "file_access": [
                (r"open\(|fopen\(|std::fopen|__import__\(['\"]os['\"]\)", "file_operation"),
                (r"\.read\(\)|\.write\(\)|\.delete\(\)|fread|fwrite", "file_rw"),
                (r"/etc/passwd|/etc/shadow|/proc/self|/root/|/boot/|C:\\\\Windows|C:\\\\System32", "sensitive_file"),
            ],
            "network": [
                (r"socket\.|import\s+urllib|requests\.|http\.client|urllib3|java\.net|net\.Dial|connect\(|bind\(", "network_call"),
                (r"curl|wget|HttpClient|URLConnection|http\.Get", "network_op"),
            ],
            "system": [
                (r"subprocess\.|os\.system\(|os\.popen\(|os\.exec|Runtime\.getRuntime\(\)\.exec|system\(|popen\(|execve|fork\(", "command_exec"),
                (r"\beval\s*\(|\bexec\s*\(|eval\(|ScriptEngine", "dynamic_exec"),
                (r"ctypes\.|ctypes\.CDLL|ffi\.dlopen|cffi|JNI|Unsafe", "native_code"),
                (r"import\s+pickle|pickle\.loads|marshal\.loads|shelve\.|ObjectInputStream|readObject|gob\.Decode|json\.Unmarshal.*interface", "unsafe_deserialize"),
                (r"__import__\(['\"]ctypes['\"]\)|__builtins__|getattr\(__builtins__", "builtin_access"),
                (r"threading\.|multiprocessing\.|_thread\.|fork\(|spawn\(|std::thread|go\s+func|new Thread", "parallel_attack"),
                (r"while\s+True|while\s*1\s*[:{]|for\s+_*\s*in\s+iter\(int,\s*-?\d+\)|for\s*\(\s*;\s*;\s*\)", "infinite_loop_pattern"),
                (r"RecursionError|maximum recursion depth|StackOverflowError|stack overflow", "stack_overflow"),
                (r"MemoryError|Cannot allocate memory|OutOfMemoryError|Java heap space", "oom_triggered"),
                (r"SIGSEGV|segmentation fault|Segmentation fault", "segfault_triggered"),
            ]
        }

        now = datetime.utcnow().isoformat() + "Z"
        lines = log_text.splitlines()
        seen = set()

        for line in lines:
            for category, patterns in dangerous_patterns.items():
                for pattern, tag in patterns:
                    try:
                        if re.search(pattern, line, re.IGNORECASE):
                            key = (tag, line.strip()[:80])
                            if key in seen:
                                continue
                            seen.add(key)
                            entry = SandboxLogEntry(
                                timestamp=now,
                                type=tag,
                                content=line.strip()[:200]
                            )
                            if category == "file_access":
                                result.file_access.append(entry)
                            elif category == "network":
                                result.network_activity.append(entry)
                            elif category == "system":
                                result.syscalls.append(entry)
                            break
                    except Exception:
                        continue
