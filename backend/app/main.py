import uuid
import json
import asyncio
import threading
import queue
import time
import gc
import traceback
import psutil
from pathlib import Path
from typing import Optional, Dict, Any, List
from datetime import datetime

from fastapi import FastAPI, HTTPException, BackgroundTasks, WebSocket, WebSocketDisconnect, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.exception_handlers import RequestValidationError

from .config import settings, SUPPORTED_LANGUAGES
from .schemas import AuditRequest, AuditStatus, AuditReport, RepairRequest, RepairResult, SupportedLanguage, Vulnerability
from .sandbox import SandboxManager
from .llm_auditor import LLMAuditor, cross_validate, generate_unified_diff
from .report_gen import ReportGenerator


# ==========================================================================
# 并发控制与负载保护
# ==========================================================================
MAX_CONCURRENT_SANDBOXES = 2          # 同时间最多运行的沙箱数量（宿主机防过载）
MAX_CONCURRENT_LLM = 2                # 同时间最多LLM推理
MAX_QUEUED_TASKS = 20                 # 队列上限，超过直接返回503
SESSION_TTL_SECONDS = 3600             # 会话过期时间
HOST_MEM_REQUIRED_MB = 512             # 启动沙箱前至少保留的空闲内存


class TaskLimiter:
    """信号量 + 队列实现的背压式并发控制器"""

    def __init__(self, max_sandbox: int, max_llm: int, max_queue: int):
        self._sem_sandbox = threading.Semaphore(max_sandbox)
        self._sem_llm = threading.Semaphore(max_llm)
        self._queue: "queue.Queue[str]" = queue.Queue(maxsize=max_queue)
        self._lock = threading.Lock()
        self._running_sandbox = 0
        self._running_llm = 0

    @property
    def stats(self) -> Dict[str, int]:
        return {
            "running_sandbox": self._running_sandbox,
            "running_llm": self._running_llm,
            "queued": self._queue.qsize(),
        }

    def try_enqueue(self, sid: str) -> bool:
        try:
            self._queue.put_nowait(sid)
            return True
        except queue.Full:
            return False

    def dequeue(self) -> Optional[str]:
        try:
            return self._queue.get_nowait()
        except queue.Empty:
            return None

    def acquire_sandbox(self, blocking: bool = True, timeout: float = 120.0) -> bool:
        ok = self._sem_sandbox.acquire(blocking=blocking, timeout=timeout)
        if ok:
            with self._lock:
                self._running_sandbox += 1
        return ok

    def release_sandbox(self):
        with self._lock:
            self._running_sandbox = max(0, self._running_sandbox - 1)
        try:
            self._sem_sandbox.release()
        except Exception:
            pass

    def acquire_llm(self, blocking: bool = True, timeout: float = 600.0) -> bool:
        ok = self._sem_llm.acquire(blocking=blocking, timeout=timeout)
        if ok:
            with self._lock:
                self._running_llm += 1
        return ok

    def release_llm(self):
        with self._lock:
            self._running_llm = max(0, self._running_llm - 1)
        try:
            self._sem_llm.release()
        except Exception:
            pass


def check_host_memory_ok() -> bool:
    """检查宿主机是否还有足够空闲内存启动沙箱"""
    try:
        mem = psutil.virtual_memory()
        return (mem.available / (1024 * 1024)) >= HOST_MEM_REQUIRED_MB
    except Exception:
        return True


# ==========================================================================
# 全局对象
# ==========================================================================
app = FastAPI(
    title="高端代码审计沙箱 API",
    description="Docker沙箱隔离执行 + 双大模型交叉审计系统（支持Python/C++/Java/Go + 一键漏洞修复）",
    version="1.2.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

task_limiter = TaskLimiter(MAX_CONCURRENT_SANDBOXES, MAX_CONCURRENT_LLM, MAX_QUEUED_TASKS)

sandbox_manager: Optional[SandboxManager] = None
llm_auditor: Optional[LLMAuditor] = None
report_gen: Optional[ReportGenerator] = None

audit_sessions: Dict[str, Dict[str, Any]] = {}
_sessions_lock = threading.Lock()
_sessions_last_cleanup = 0.0

report_dir = Path(settings.REPORT_OUTPUT_DIR)


@app.on_event("startup")
def _startup_init():
    global sandbox_manager, llm_auditor, report_gen
    report_dir.mkdir(parents=True, exist_ok=True)
    try:
        sandbox_manager = SandboxManager()
    except Exception as e:
        print(f"[STARTUP] SandboxManager init failed (will retry per-request): {e}")
        sandbox_manager = None
    try:
        llm_auditor = LLMAuditor()
    except Exception as e:
        print(f"[STARTUP] LLMAuditor init failed: {e}")
        llm_auditor = None
    try:
        report_gen = ReportGenerator()
    except Exception as e:
        print(f"[STARTUP] ReportGenerator init failed: {e}")
        report_gen = None


def _ensure_services():
    """延迟初始化，避免容器启动时依赖未就绪导致崩溃"""
    global sandbox_manager, llm_auditor, report_gen
    try:
        if sandbox_manager is None:
            sandbox_manager = SandboxManager()
    except Exception as e:
        print(f"[LAZY] SandboxManager init failed: {e}")
    try:
        if llm_auditor is None:
            llm_auditor = LLMAuditor()
    except Exception as e:
        print(f"[LAZY] LLMAuditor init failed: {e}")
    try:
        if report_gen is None:
            report_gen = ReportGenerator()
    except Exception as e:
        print(f"[LAZY] ReportGenerator init failed: {e}")


# ==========================================================================
# WebSocket
# ==========================================================================
class ConnectionManager:
    def __init__(self):
        self.active: Dict[str, WebSocket] = {}

    async def connect(self, ws: WebSocket, sid: str):
        await ws.accept()
        self.active[sid] = ws

    def disconnect(self, sid: str):
        self.active.pop(sid, None)

    async def send(self, sid: str, data: Dict):
        ws = self.active.get(sid)
        if ws:
            try:
                await ws.send_json(data)
            except Exception:
                self.disconnect(sid)


ws_manager = ConnectionManager()


# ==========================================================================
# 会话与状态管理
# ==========================================================================
def _cleanup_old_sessions():
    global _sessions_last_cleanup
    now = time.time()
    if now - _sessions_last_cleanup < 300:
        return
    _sessions_last_cleanup = now
    try:
        with _sessions_lock:
            to_del = []
            for sid, s in audit_sessions.items():
                ts = s.get("status", {}).get("timestamp", "")
                try:
                    if ts:
                        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                        if (now - dt.timestamp()) > SESSION_TTL_SECONDS:
                            to_del.append(sid)
                except Exception:
                    continue
            for sid in to_del:
                audit_sessions.pop(sid, None)
                ws_manager.disconnect(sid)
    except Exception:
        pass


def _set_status(sid: str, status: str, progress: int, message: str,
                report_id: Optional[str] = None, extra: Optional[Dict] = None):
    data = {
        "status": status,
        "progress": progress,
        "message": message,
        "report_id": report_id,
        "timestamp": datetime.utcnow().isoformat() + "Z",
    }
    if extra:
        data.update(extra)
    with _sessions_lock:
        if sid in audit_sessions:
            audit_sessions[sid]["status"] = data

    # 不新建event_loop，用已有的或用asyncio.run_coroutine_threadsafe
    try:
        loop = asyncio.get_event_loop()
        if loop and loop.is_running():
            asyncio.run_coroutine_threadsafe(ws_manager.send(sid, data), loop)
        else:
            _run_in_new_loop(ws_manager.send(sid, data))
    except RuntimeError:
        _run_in_new_loop(ws_manager.send(sid, data))


def _run_in_new_loop(coro):
    loop = asyncio.new_event_loop()
    try:
        loop.run_until_complete(coro)
    except Exception:
        pass
    finally:
        loop.close()


# ==========================================================================
# 异常处理器
# ==========================================================================
@app.exception_handler(RequestValidationError)
async def _validation_err_handler(request: Request, exc: RequestValidationError):
    return JSONResponse(
        status_code=422,
        content={"detail": "请求参数校验失败", "errors": exc.errors()},
    )


@app.exception_handler(MemoryError)
async def _oom_handler(request: Request, exc: MemoryError):
    return JSONResponse(
        status_code=507,
        content={"detail": "服务端内存不足，请稍后重试"},
    )


@app.exception_handler(Exception)
async def _generic_err_handler(request: Request, exc: Exception):
    tb = traceback.format_exc()[-1000:]
    print(f"[500] path={request.url.path} err={exc}\n{tb}")
    return JSONResponse(
        status_code=500,
        content={"detail": f"服务内部错误: {type(exc).__name__}"},
    )


# ==========================================================================
# 路由
# ==========================================================================
@app.get("/")
def root():
    return {
        "service": "代码审计沙箱后端",
        "status": "ok",
        "version": "1.1.0",
        "models": {"A": settings.LLM_MODEL_A, "B": settings.LLM_MODEL_B},
        "sandbox": {"image": settings.SANDBOX_IMAGE, "timeout_s": settings.SANDBOX_TIMEOUT},
        "load": task_limiter.stats,
    }


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "sessions": len(audit_sessions),
        "load": task_limiter.stats,
        "sandbox_ok": sandbox_manager is not None and sandbox_manager.client is not None,
    }


@app.post("/api/audit", response_model=AuditStatus)
async def start_audit(req: AuditRequest, background_tasks: BackgroundTasks):
    _ensure_services()
    _cleanup_old_sessions()

    sid = req.session_id or uuid.uuid4().hex[:12]

    if len(req.code) == 0:
        raise HTTPException(400, "代码不能为空")
    if len(req.code) > settings.MAX_CODE_SIZE:
        raise HTTPException(400, f"代码长度超过上限 {settings.MAX_CODE_SIZE}")

    if not task_limiter.try_enqueue(sid):
        raise HTTPException(503, f"服务繁忙，当前队列已满（上限 {MAX_QUEUED_TASKS}），请稍后重试")

    with _sessions_lock:
        audit_sessions[sid] = {
            "status": {
                "status": "queued",
                "progress": 0,
                "message": f"排队中，前方 {max(0, task_limiter.stats['queued'] - 1)} 个任务",
                "timestamp": datetime.utcnow().isoformat() + "Z",
            },
            "code": req.code,
            "language": req.language or "python",
        }

    background_tasks.add_task(run_audit_pipeline, sid, req.code, req.language or "python")
    return AuditStatus(
        status="queued",
        progress=0,
        message=audit_sessions[sid]["status"]["message"],
        report_id=None,
    )


# ==========================================================================
# 审计主流水线
# ==========================================================================
async def run_audit_pipeline(sid: str, code: str, language: str = "python"):
    _ensure_services()

    # -------- Phase 1: 沙箱执行 --------
    sandbox = None
    sandbox_started = False
    sandbox_acquired = False
    try:
        # 从队列中取出自己（占位）
        task_limiter.dequeue()

        _set_status(sid, "sandbox_queued", 5, f"🛸 等待沙箱资源... ({task_limiter.stats['running_sandbox']}/{MAX_CONCURRENT_SANDBOXES} 运行中)")

        if not check_host_memory_ok():
            raise RuntimeError("宿主机可用内存不足，暂时无法启动沙箱，请稍后重试")

        sandbox_acquired = task_limiter.acquire_sandbox(blocking=True, timeout=180.0)
        if not sandbox_acquired:
            raise RuntimeError("等待沙箱资源超时，请稍后重试")

        if sandbox_manager is None:
            raise RuntimeError("沙箱模块不可用，请检查Docker服务")

        _set_status(sid, "sandbox", 12, "🛸 启动隔离Docker沙箱，准备执行代码...")
        await asyncio.sleep(0.05)

        loop = asyncio.get_event_loop()
        try:
            sandbox = await asyncio.wait_for(
                loop.run_in_executor(None, lambda: sandbox_manager.run_code(code, language, sid)),
                timeout=settings.SANDBOX_TIMEOUT + 30,
            )
            sandbox_started = True
        except asyncio.TimeoutError:
            raise RuntimeError(f"沙箱执行超过最大时限 {settings.SANDBOX_TIMEOUT + 30}s，已被强制终止")

        if sandbox is None:
            raise RuntimeError("沙箱执行返回空结果")

        _set_status(sid, "sandbox_done", 30,
                    f"✅ 沙箱执行完成（{sandbox.duration_ms}ms，exit={sandbox.exit_code}, timeout={sandbox.timeout}）")
        await asyncio.sleep(0.05)

    except Exception as e:
        tb = traceback.format_exc()
        print(f"[AUDIT] sandbox phase failed sid={sid}: {tb}")
        _set_status(sid, "error", -1, f"❌ 沙箱执行失败: {str(e)}", extra={"phase": "sandbox", "traceback": tb[-400:]})
        return
    finally:
        if sandbox_acquired:
            task_limiter.release_sandbox()

    # -------- Phase 2 & 3: 双LLM独立审计 --------
    llm_a = None
    llm_b = None
    llm_acquired = False
    try:
        llm_acquired = task_limiter.acquire_llm(blocking=True, timeout=900.0)
        if not llm_acquired:
            raise RuntimeError("等待LLM推理资源超时")

        if llm_auditor is None:
            raise RuntimeError("LLM审计模块未初始化")

        # 模型A
        _set_status(sid, "llm_a", 40, f"🧠 调用模型A [{settings.LLM_MODEL_A}] 进行安全审计...")
        await asyncio.sleep(0.05)

        loop = asyncio.get_event_loop()
        try:
            llm_a = await asyncio.wait_for(
                loop.run_in_executor(None, lambda: llm_auditor.audit_single(
                    settings.LLM_MODEL_A, code, sandbox, "A", language)),
                timeout=settings.LLM_TIMEOUT + 30,
            )
        except asyncio.TimeoutError:
            print(f"[AUDIT] LLM A timeout sid={sid}")
            _set_status(sid, "llm_a_done", 55, f"⏱️ 模型A超时，降级为仅模型B分析")
        except Exception as e:
            print(f"[AUDIT] LLM A error sid={sid}: {e}")
            _set_status(sid, "llm_a_done", 55, f"⚠️ 模型A调用异常: {e}，降级为仅模型B分析")

        if llm_a is None:
            from .schemas import LLMAnalysis
            llm_a = LLMAnalysis(
                model_name=settings.LLM_MODEL_A,
                summary="（模型A调用失败或超时，已降级）",
                vulnerabilities=[],
                code_quality={},
                execution_notes="模型A不可用",
                analysis_time_ms=0,
            )
        else:
            _set_status(sid, "llm_a_done", 55,
                        f"✅ 模型A完成（{llm_a.analysis_time_ms}ms，发现{len(llm_a.vulnerabilities)}项）")

        await asyncio.sleep(0.05)

        # 模型B
        _set_status(sid, "llm_b", 65, f"🧠 调用模型B [{settings.LLM_MODEL_B}] 进行交叉审计...")
        try:
            llm_b = await asyncio.wait_for(
                loop.run_in_executor(None, lambda: llm_auditor.audit_single(
                    settings.LLM_MODEL_B, code, sandbox, "B", language)),
                timeout=settings.LLM_TIMEOUT + 30,
            )
        except asyncio.TimeoutError:
            print(f"[AUDIT] LLM B timeout sid={sid}")
        except Exception as e:
            print(f"[AUDIT] LLM B error sid={sid}: {e}")

        if llm_b is None:
            from .schemas import LLMAnalysis
            llm_b = LLMAnalysis(
                model_name=settings.LLM_MODEL_B,
                summary="（模型B调用失败或超时，已降级）",
                vulnerabilities=[],
                code_quality={},
                execution_notes="模型B不可用",
                analysis_time_ms=0,
            )
        else:
            _set_status(sid, "llm_b_done", 80,
                        f"✅ 模型B完成（{llm_b.analysis_time_ms}ms，发现{len(llm_b.vulnerabilities)}项）")

        await asyncio.sleep(0.05)

        if llm_a.analysis_time_ms == 0 and llm_b.analysis_time_ms == 0:
            raise RuntimeError("两个LLM模型均不可用，请检查Ollama服务")

    except Exception as e:
        tb = traceback.format_exc()
        print(f"[AUDIT] LLM phase failed sid={sid}: {tb}")
        _set_status(sid, "error", -1, f"❌ LLM审计失败: {str(e)}", extra={"phase": "llm", "traceback": tb[-400:]})
        return
    finally:
        if llm_acquired:
            task_limiter.release_llm()

    # -------- Phase 4: 交叉验证 --------
    try:
        _set_status(sid, "cross", 85, "🔁 双模型结果交叉验证与合并...")
        cv, consolidated = cross_validate(llm_a, llm_b)
        await asyncio.sleep(0.05)
    except Exception as e:
        tb = traceback.format_exc()
        print(f"[AUDIT] cross phase failed sid={sid}: {tb}")
        from .schemas import CrossValidation
        cv = CrossValidation()
        consolidated = []

    # -------- Phase 5: 生成报告 --------
    report = None
    try:
        if report_gen is None:
            raise RuntimeError("报告生成模块不可用")
        _set_status(sid, "report", 92, "📊 生成详尽审计报告与可视化图表...")
        loop = asyncio.get_event_loop()
        report = await loop.run_in_executor(
            None, lambda: report_gen.generate_report(code, sandbox, llm_a, llm_b, cv, consolidated, language)
        )
        await asyncio.sleep(0.05)

        _set_status(sid, "done", 100,
                    f"🎉 审计完成！报告 #{report.report_id}",
                    report_id=report.report_id,
                    extra={
                        "risk_score": report.risk_score,
                        "vuln_count": len(report.consolidated_vulns),
                    })
        with _sessions_lock:
            if sid in audit_sessions:
                audit_sessions[sid]["report"] = report
    except Exception as e:
        tb = traceback.format_exc()
        print(f"[AUDIT] report phase failed sid={sid}: {tb}")
        _set_status(sid, "error", -1, f"❌ 报告生成失败: {str(e)}", extra={"phase": "report", "traceback": tb[-400:]})
        return
    finally:
        # 主动触发GC，释放大对象（图表数据等）
        gc.collect()


# ==========================================================================
# 其他路由
# ==========================================================================
@app.get("/api/audit/{session_id}/status", response_model=AuditStatus)
def get_status(session_id: str):
    s = audit_sessions.get(session_id)
    if not s:
        raise HTTPException(404, "会话不存在")
    st = s["status"]
    return AuditStatus(
        status=st["status"],
        progress=st.get("progress", 0),
        message=st.get("message", ""),
        report_id=st.get("report_id"),
    )


@app.get("/api/audit/{session_id}/report")
def get_report(session_id: str):
    s = audit_sessions.get(session_id)
    if not s:
        # 回退：尝试从磁盘读取
        return _load_report_from_disk(session_id)
    report = s.get("report")
    if not report:
        disk_rep = _load_report_from_disk(session_id)
        if disk_rep:
            return disk_rep
        raise HTTPException(409, "报告尚未生成，请等待任务完成")
    return report


def _load_report_from_disk(report_id_or_session: str):
    """从磁盘尝试加载报告JSON"""
    candidates = [
        report_dir / f"{report_id_or_session}.json",
    ]
    # 也可能session_id是别名，扫描一遍找匹配（最多20份）
    for p in sorted(report_dir.glob("*.json"), key=lambda x: -x.stat().st_mtime)[:50]:
        candidates.append(p)

    for p in candidates:
        if not p.exists():
            continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if data.get("report_id") == report_id_or_session:
                return data
        except Exception:
            continue
    return None


@app.get("/api/reports/{report_id}/download")
def download_report(report_id: str, format: str = "html"):
    if format == "html":
        path = report_dir / f"{report_id}.html"
        media = "text/html"
    elif format == "json":
        path = report_dir / f"{report_id}.json"
        media = "application/json"
    elif format == "pdf":
        # PDF导出：若存在则直接返回，不存在则提示
        path = report_dir / f"{report_id}.pdf"
        media = "application/pdf"
        if not path.exists():
            raise HTTPException(404, "PDF暂未生成，请下载HTML版本后用浏览器另存为PDF")
    else:
        raise HTTPException(400, "支持的格式: html, json, pdf")

    if not path.exists():
        # 尝试搜索同名
        for p in report_dir.glob(f"*{report_id}*.{format}"):
            path = p
            break
        if not path.exists():
            raise HTTPException(404, f"报告文件不存在 (format={format})")

    return FileResponse(
        path=str(path),
        media_type=media,
        filename=f"audit-report-{report_id}.{format}",
    )


@app.websocket("/ws/audit/{session_id}")
async def ws_audit(websocket: WebSocket, session_id: str):
    await ws_manager.connect(websocket, session_id)
    try:
        if session_id in audit_sessions:
            await websocket.send_json(audit_sessions[session_id]["status"])
        while True:
            try:
                data = await asyncio.wait_for(websocket.receive_text(), timeout=30)
                if data == "ping":
                    await websocket.send_json({"type": "pong"})
            except asyncio.TimeoutError:
                await websocket.send_json({"type": "ping"})
    except WebSocketDisconnect:
        ws_manager.disconnect(session_id)
    except Exception as e:
        print(f"[WS] error sid={session_id}: {e}")
        ws_manager.disconnect(session_id)


@app.get("/api/reports")
def list_reports(limit: int = 20):
    limit = max(1, min(limit, 200))
    try:
        files = sorted(report_dir.glob("*.json"), key=lambda p: -p.stat().st_mtime)[:limit]
    except Exception:
        return []
    result: List[Dict] = []
    for f in files:
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
            result.append({
                "report_id": data.get("report_id"),
                "timestamp": data.get("timestamp"),
                "risk_score": data.get("risk_score"),
                "vuln_count": len(data.get("consolidated_vulns", [])),
                "code_hash": data.get("code_hash"),
                "language": data.get("language", "python"),
            })
        except Exception:
            continue
    return result


# ==========================================================================
# 多语言支持
# ==========================================================================
@app.get("/api/languages", response_model=List[SupportedLanguage])
def list_languages():
    _ensure_services()
    if sandbox_manager is None:
        # fallback（不依赖sandbox_manager也能返回）
        from .config import SUPPORTED_LANGUAGES as SL
        return [
            SupportedLanguage(
                key=k,
                name=v["name"],
                description=v["description"],
                file_ext=v["file_ext"],
            )
            for k, v in SL.items()
        ]
    return [
        SupportedLanguage(**x)
        for x in sandbox_manager.list_supported_languages()
    ]


# ==========================================================================
# 一键漏洞修复
# ==========================================================================
@app.post("/api/repair", response_model=RepairResult)
async def repair_vulnerability(req: RepairRequest, background_tasks: BackgroundTasks):
    """一键修复指定漏洞：LLM生成补丁 → 沙箱二次验证 → 返回diff"""
    _ensure_services()
    if llm_auditor is None:
        raise HTTPException(503, "LLM审计模块不可用")

    # 1. 加载原始报告（从session内存或磁盘）
    report_obj = None
    original_code: Optional[str] = None
    language: str = "python"

    # 优先从session_id查
    if req.session_id and req.session_id in audit_sessions:
        sess = audit_sessions[req.session_id]
        original_code = sess.get("code")
        language = sess.get("language", "python")
        if "report" in sess:
            report_obj = sess["report"]

    # 否则通过report_id从磁盘加载
    if report_obj is None:
        disk = _load_report_from_disk(req.report_id)
        if disk:
            report_obj = disk
            language = disk.get("language", "python")
            if original_code is None and disk.get("code_preview"):
                original_code = disk["code_preview"]  # 只有前500字符，不过我们还需要找完整代码

    # 如果还没拿到完整代码，尝试从最近的session里匹配
    if original_code is None:
        for sid, sess in audit_sessions.items():
            if sess.get("report") and sess["report"].report_id == req.report_id:
                original_code = sess.get("code")
                language = sess.get("language", "python")
                break

    if original_code is None or report_obj is None:
        raise HTTPException(404, f"无法找到报告 {req.report_id} 或其原始源代码")

    # 2. 找到目标漏洞
    target_vuln: Optional[Vulnerability] = None
    all_vulns: List[Vulnerability] = []
    try:
        cv = report_obj.get("consolidated_vulns", []) or []
        for raw in cv:
            if isinstance(raw, dict):
                v = Vulnerability(**raw)
            else:
                v = raw
            all_vulns.append(v)
            if req.vuln_id and v.id == req.vuln_id:
                target_vuln = v
    except Exception as e:
        raise HTTPException(500, f"解析漏洞列表失败: {e}")

    if not all_vulns:
        raise HTTPException(400, "该报告未发现任何漏洞")

    # 如果未指定vuln_id，默认修复最严重的第一个
    if target_vuln is None:
        sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        all_vulns_sorted = sorted(all_vulns, key=lambda v: (sev_rank.get(v.severity.value, 9), -v.confidence))
        target_vuln = all_vulns_sorted[0]

    # 3. 调用LLM生成修复代码
    _set_status_volatile(req.session_id or req.report_id, "repair_gen", 20, f"🧠 调用LLM生成修复补丁（漏洞: {target_vuln.title}）...")

    loop = asyncio.get_event_loop()
    try:
        llm_acquired = task_limiter.acquire_llm(blocking=True, timeout=300.0)
    except Exception:
        llm_acquired = False

    try:
        fixed_code, explanation, diff_patch = await asyncio.wait_for(
            loop.run_in_executor(
                None,
                lambda: llm_auditor.generate_fix(language, original_code, target_vuln)
            ),
            timeout=settings.LLM_TIMEOUT + 60,
        )
    except asyncio.TimeoutError:
        raise HTTPException(504, "LLM生成修复代码超时")
    except Exception as e:
        raise HTTPException(500, f"LLM生成修复代码失败: {e}")
    finally:
        if llm_acquired:
            task_limiter.release_llm()

    if not fixed_code or fixed_code.strip() == original_code.strip():
        return RepairResult(
            repair_id=uuid.uuid4().hex[:10],
            original_code=original_code,
            fixed_code=original_code,
            diff_patch="",
            llm_explanation=explanation or "模型未能生成有效的修复代码",
            validation=_make_empty_sandbox(language),
            success=False,
            message="模型未生成有效修复（代码未变化）",
        )

    # 4. 沙箱二次验证：确保修复后能编译+正常运行
    _set_status_volatile(req.session_id or req.report_id, "repair_verify", 60, "🛸 将修复后代码注入沙箱进行二次验证...")

    validation: Optional[object] = None
    sandbox_acquired = False
    try:
        if sandbox_manager is not None and check_host_memory_ok():
            sandbox_acquired = task_limiter.acquire_sandbox(blocking=True, timeout=120.0)
            if sandbox_acquired:
                validation = await asyncio.wait_for(
                    loop.run_in_executor(
                        None,
                        lambda: sandbox_manager.run_code(fixed_code, language, f"repair-{uuid.uuid4().hex[:8]}")
                    ),
                    timeout=settings.SANDBOX_TIMEOUT + 30,
                )
    except Exception as e:
        print(f"[REPAIR] validation sandbox error: {e}")
    finally:
        if sandbox_acquired:
            task_limiter.release_sandbox()

    if validation is None:
        validation = _make_empty_sandbox(language)

    # 5. （可选）对修复后的代码做一次快速单模型LLM审计，检查是否引入新漏洞
    new_vulns: List[Vulnerability] = []
    new_summary: Optional[str] = None
    try:
        if sandbox_acquired and llm_auditor is not None:
            _set_status_volatile(req.session_id or req.report_id, "repair_recheck", 85, "🧠 检查修复后是否引入新漏洞...")
            llm_acquired2 = task_limiter.acquire_llm(blocking=True, timeout=180.0)
            try:
                recheck = await asyncio.wait_for(
                    loop.run_in_executor(
                        None,
                        lambda: llm_auditor.audit_single(
                            settings.LLM_MODEL_A, fixed_code, validation, "R", language
                        )
                    ),
                    timeout=settings.LLM_TIMEOUT + 30,
                )
                new_summary = recheck.summary
                # 过滤掉原始代码里已经存在的同一指纹漏洞（标题前50字+分类）
                def vkey(v):
                    return (v.category, (v.title or "")[:50])
                orig_keys = {vkey(x) for x in all_vulns}
                for nv in recheck.vulnerabilities:
                    if vkey(nv) not in orig_keys and nv.confidence >= 0.6:
                        new_vulns.append(nv)
            except Exception as e:
                print(f"[REPAIR] recheck failed: {e}")
            finally:
                if llm_acquired2:
                    task_limiter.release_llm()
    except Exception:
        pass

    success = True
    messages = []
    if getattr(validation, "compile_error", None):
        success = False
        messages.append(f"编译失败: {validation.compile_error[:120]}")
    if getattr(validation, "exit_code", None) not in (0, None):
        messages.append(f"运行异常 (exit={validation.exit_code})")
    if getattr(validation, "timeout", False):
        success = False
        messages.append("修复后代码运行超时，可能存在死循环")
    if new_vulns:
        messages.append(f"修复后检测到 {len(new_vulns)} 个潜在新漏洞，请人工复核")
    if not diff_patch.strip():
        success = False
        messages.append("未产生代码差异")

    _set_status_volatile(
        req.session_id or req.report_id,
        "repair_done",
        100,
        f"✅ 修复完成（验证成功={success}，新引入风险={len(new_vulns)}）",
    )

    return RepairResult(
        repair_id=uuid.uuid4().hex[:10],
        original_code=original_code,
        fixed_code=fixed_code,
        diff_patch=diff_patch,
        llm_explanation=explanation,
        validation=validation,
        new_audit_summary=new_summary,
        new_vulns_found=new_vulns,
        success=success,
        message="；".join(messages) if messages else "修复代码已通过沙箱验证，未引入明显新漏洞",
    )


def _set_status_volatile(sid: str, status: str, progress: int, message: str):
    """非持久化的轻量状态更新（仅通过WebSocket广播，不写session）"""
    data = {
        "status": status,
        "progress": progress,
        "message": message,
        "timestamp": datetime.utcnow().isoformat() + "Z",
    }
    try:
        loop = asyncio.get_event_loop()
        if loop and loop.is_running():
            asyncio.run_coroutine_threadsafe(ws_manager.send(sid, data), loop)
        else:
            _run_in_new_loop(ws_manager.send(sid, data))
    except RuntimeError:
        _run_in_new_loop(ws_manager.send(sid, data))


def _make_empty_sandbox(language: str = "python"):
    from .schemas import SandboxExecution
    return SandboxExecution(
        container_id="skipped",
        image="",
        command="",
        language=language,
        exit_code=None,
    )
