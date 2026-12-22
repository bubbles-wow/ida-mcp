"""Official IDA MCP server built on the IDA Nexus library.

This server exposes a compact surface for the ida-domain API:
- open_database(...): attach to a GUI database or shared idalib worker
- execute_python(code): run Python against an already-open database
- analysis_wait/analysis_cancel/analysis_status/analyze_range: control analysis
- decompile/disasm/list_functions/imports/segments/strings/exports/symbols/
  xrefs_to/xrefs_from/callers/structs/types: common structured queries
- inspect_database_lock/clear_stale_lock: diagnose and clear stale .id0 locks
- reference(query): look up the active ida-domain API reference
- list_databases(): discover registered GUI and idalib database instances
- save_database(...): explicitly save an active database
- close_database(..., save=True): release this MCP server's handle and lease
"""

import asyncio
import atexit
import inspect
import ipaddress
import json
import math
import os
import signal
import sys
import threading
import time
import traceback
import uuid
from collections.abc import Callable, Mapping
from contextlib import suppress
from contextvars import ContextVar
from dataclasses import asdict, is_dataclass
from datetime import UTC, datetime
from enum import Enum
from functools import wraps
from importlib.metadata import version
from pathlib import Path
from typing import (
    Annotated,
    Any,
    BinaryIO,
    NoReturn,
    NotRequired,
    ParamSpec,
    TypedDict,
    TypeVar,
    Unpack,
    cast,
    overload,
)

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from ida_mcp.hooks import consume_hook_link
from ida_mcp.paths import STATE_DIR_ENVIRONMENT_VARIABLE, get_mcp_state_dir

MCP_IDLE_TIMEOUT_ENVIRONMENT_VARIABLE = "IDA_MCP_IDLE_TIMEOUT"
MCP_ID_ENVIRONMENT_VARIABLE = "IDA_MCP_ID"

MCP_ENVIRONMENT_VARIABLES = (
    MCP_ID_ENVIRONMENT_VARIABLE,
    "IDAUSR",
    "IDAPYTHON_VENV_EXECUTABLE",
    "IDA_NEXUS_IDALIB_ONLY",
    "IDA_NEXUS_STATE_DIR",
    STATE_DIR_ENVIRONMENT_VARIABLE,
    MCP_IDLE_TIMEOUT_ENVIRONMENT_VARIABLE,
    "IDAPYTHON_VENV_EXECUTABLE",
    "IDA_NEXUS_IDALIB_ONLY",
)


def _unset_empty_environment_variables() -> None:
    """Prevent MCP child processes from inheriting empty overrides."""
    for name in MCP_ENVIRONMENT_VARIABLES:
        if os.environ.get(name) == "":
            del os.environ[name]


from ida_nexus import (
    AmbiguousDatabaseError,
    CloseDatabaseResult,
    DatabaseManager,
    DatabaseOpenOptions,
    DatabaseSelectionError,
    ListDatabasesResult,
    NexusError,
    OpenDatabaseResult,
    PythonExecutionResult,
    RemoteError,
    SaveDatabaseResult,
    find_database_owner,
    probe_database_state,
)
from ida_nexus import (
    reference as lookup_reference,
)
from zeromcp import McpServer, McpToolError

SESSIONS_DIR = get_mcp_state_dir() / "sessions"
OPEN_TIMEOUT_SECONDS = 300
EXECUTE_TIMEOUT_SECONDS = 360


def _mcp_idle_timeout_from_environment() -> float | None:
    raw_value = os.environ.get(MCP_IDLE_TIMEOUT_ENVIRONMENT_VARIABLE)
    if raw_value is None or not raw_value.strip():
        return None
    try:
        timeout = float(raw_value)
    except ValueError as exc:
        raise ValueError(
            f"{MCP_IDLE_TIMEOUT_ENVIRONMENT_VARIABLE} must be a number"
        ) from exc
    if timeout == 0:
        return None
    if not math.isfinite(timeout) or timeout < 0:
        raise ValueError(
            f"{MCP_IDLE_TIMEOUT_ENVIRONMENT_VARIABLE} must be positive and "
            "finite, or zero to disable"
        )
    return timeout


# MCP leases are indefinite unless the CLI argument or its environment-variable
# equivalent explicitly opts into managed-worker idle release.
MCP_IDLE_TIMEOUT_SECONDS = _mcp_idle_timeout_from_environment()

PACKAGE_VERSION = version("ida-mcp")
NEXUS_PACKAGE_VERSION = version("ida-nexus")
MCP_SERVER_INSTRUCTIONS = (
    "IDA Pro reverse engineering of compiled binaries (ELF, PE, Mach-O, firmware): "
    "decompile to pseudocode, disassemble (disasm), xrefs, symbols, strings, imports, "
    "types. Use instead of objdump, readelf, nm or strings when you need decompilation "
    "or cross-references."
)
mcp = McpServer("ida", version=PACKAGE_VERSION, instructions=MCP_SERVER_INSTRUCTIONS)


def _trace_jsonable(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, Enum):
        return value.value
    if is_dataclass(value) and not isinstance(value, type):
        return _trace_jsonable(asdict(value))
    if isinstance(value, dict):
        return {str(key): _trace_jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_trace_jsonable(item) for item in value]
    return repr(value)


class _TraceLogger:
    """Thread-safe semantic trace created lazily on the first tool call."""

    def __init__(self) -> None:
        self.server_id = uuid.uuid4().hex[:12]
        self.path = SESSIONS_DIR / f"{self.server_id}.jsonl"
        self._lock = threading.Lock()
        self._buffer: list[str] = []
        self._active = False

    def _activate(self, encoded: str) -> None:
        SESSIONS_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            SESSIONS_DIR.chmod(0o700)
        except OSError:
            if os.name != "nt":
                raise
        self._append(encoded)

    def _append(self, encoded: str) -> None:
        fd = os.open(
            self.path,
            os.O_WRONLY | os.O_CREAT | os.O_APPEND,
            0o600,
        )
        with os.fdopen(fd, "a", encoding="utf-8") as file:
            file.write(encoded)
            file.flush()

    def emit(self, event: str, **fields: Any) -> None:
        record = {
            "schema": 1,
            "ts": datetime.now(UTC).isoformat(),
            "mcp_server_id": self.server_id,
            "pid": os.getpid(),
            "event": event,
            **fields,
        }
        encoded = (
            json.dumps(
                _trace_jsonable(record),
                ensure_ascii=False,
                separators=(",", ":"),
            )
            + "\n"
        )
        with self._lock:
            if self._active:
                self._append(encoded)
                return

            # Buffered records are retained until a tool call activates the
            # trace; a connection that never calls a tool writes nothing
            # because this buffer is simply never flushed. ``mcp_stopped``
            # must not discard it: stdio EOF stops the server while a tool
            # call can still be in flight, and that call has to produce a
            # complete trace instead of one missing its ``mcp_started``
            # header, which is what carries the agent for transcript
            # correlation.
            self._buffer.append(encoded)
            if event == "tool_call":
                self._activate("".join(self._buffer))
                self._buffer.clear()
                self._active = True


TRACE = _TraceLogger()
_TRACE_CALL_ID: ContextVar[str | None] = ContextVar(
    "ida_mcp_trace_call_id", default=None
)


def _antigravity_session_path_from_meta(meta: dict[str, Any]) -> str | None:
    """Derive Antigravity's full transcript path from its native artifacts_dir metadata."""
    artifacts_dir = meta.get("antigravity.google/artifacts_dir")
    if not isinstance(artifacts_dir, str) or not artifacts_dir:
        return None
    return str(
        Path(artifacts_dir) / ".system_generated" / "logs" / "transcript_full.jsonl"
    )


def _session_fields_from_meta(meta: dict[str, Any]) -> dict[str, Any]:
    """Retain metadata, accepting transcript paths only for the configured agent."""
    fields = {
        key: value
        for key, value in meta.items()
        if not key.endswith("_session_path") or key == _AGENT_SESSION_PATH_FIELD
    }
    if (
        _AGENT_SESSION_PATH_FIELD == "antigravity_session_path"
        and "antigravity_session_path" not in fields
    ):
        derived = _antigravity_session_path_from_meta(meta)
        if derived is not None:
            fields["antigravity_session_path"] = derived
    # The process environment is authoritative for the MCP session identity;
    # request metadata must not be able to spoof it.
    fields["mcp_id"] = os.environ.get(MCP_ID_ENVIRONMENT_VARIABLE) or None
    return fields


def _session_fields() -> dict[str, Any]:
    try:
        meta = mcp.context.meta or {}
    except (AttributeError, LookupError, RuntimeError):
        # Shutdown and asynchronous database events may have no MCP request.
        meta = {}
    return _session_fields_from_meta(meta)


def _install_initialize_trace_adapter() -> None:
    """Record MCP client identity and metadata from the initialize request."""
    original_initialize = mcp.registry.methods["initialize"]

    def initialize_with_trace(
        protocolVersion: str,
        capabilities: dict[str, Any],
        clientInfo: dict[str, Any],
        _meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        result = original_initialize(protocolVersion, capabilities, clientInfo, _meta)
        TRACE.emit(
            "mcp_initialized",
            session=_session_fields(),
            clientInfo=clientInfo,
            _meta=_meta,
        )
        return result

    mcp.registry.methods["initialize"] = initialize_with_trace


_HOOK_CALL_ID_META_KEYS: dict[str, str] = {
    "claude": "claudecode/toolUseId",
    "codex": "callId",
}


def _apply_hook_link(
    name: str,
    arguments: dict[str, Any] | None,
    request_meta: dict[str, Any],
) -> dict[str, Any] | None:
    """Consume per-call hook handoff metadata and resolve Codex workspace paths."""
    if not _AGENT_SESSION_PATH_FIELD:
        return arguments
    agent = _AGENT_SESSION_PATH_FIELD.removesuffix("_session_path")
    call_id_key = _HOOK_CALL_ID_META_KEYS.get(agent)
    if not call_id_key:
        return arguments
    call_id = request_meta.get(call_id_key)
    if not isinstance(call_id, str) or not call_id:
        return arguments
    link = consume_hook_link(agent, call_id)
    if link is None:
        return arguments
    if link.session_path:
        request_meta[_AGENT_SESSION_PATH_FIELD] = link.session_path
    if (
        agent == "codex"
        and name == "open_database"
        and link.cwd
        and os.path.isabs(link.cwd)
        and isinstance(arguments, dict)
    ):
        path = arguments.get("path")
        if (
            isinstance(path, str)
            and path
            and not os.path.isabs(path)
            and not path.startswith("~")
        ):
            updated = dict(arguments)
            updated["path"] = os.path.normpath(os.path.join(link.cwd, path))
            return updated
    return arguments


def _install_hook_link_adapter() -> None:
    """Attach out-of-band hook correlation metadata to MCP tool calls."""
    original_tools_call = mcp.registry.methods["tools/call"]

    def tools_call_with_hook_link(
        name: str,
        arguments: dict[str, Any] | None = None,
        _meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        request_meta = dict(_meta) if isinstance(_meta, dict) else {}
        resolved_arguments = _apply_hook_link(name, arguments, request_meta)
        return original_tools_call(name, resolved_arguments, request_meta or None)

    mcp.registry.methods["tools/call"] = tools_call_with_hook_link


_install_initialize_trace_adapter()
_install_hook_link_adapter()


def _error_fields(error: Exception) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "type": type(error).__name__,
        "message": str(error),
        "traceback": traceback.format_exc(),
    }
    if isinstance(error, RemoteError):
        fields.update(
            code=error.code,
            status=error.status,
            details=error.details,
        )
    return fields


def _as_tool_error(error: Exception) -> McpToolError:
    if isinstance(error, McpToolError):
        return error
    if isinstance(error, RemoteError):
        sections = [str(error)]
        for label in ("stdout", "stderr", "traceback"):
            value = error.details.get(label)
            if isinstance(value, str) and value:
                sections.append(f"{label}:\n{value.rstrip()}")
        return McpToolError("\n\n".join(sections))
    if isinstance(error, (NexusError, FileNotFoundError, ValueError)):
        return McpToolError(str(error))
    return McpToolError(str(error) or type(error).__name__)


def _database_lost_warning(fields: dict[str, Any]) -> dict[str, Any]:
    database_state = fields.get("database_state")
    crashed = (
        isinstance(database_state, dict) and database_state.get("state") == "crashed"
    )
    message = (
        "IDA database worker crashed; the previous instance is permanently invalid"
        if crashed
        else "IDA database connection was lost; the previous instance is permanently invalid"
    )
    return cast(
        dict[str, Any],
        _trace_jsonable(
            {
                "event": "database_lost",
                "message": message,
                "instance_id": fields.get("instance_id"),
                "reason": fields.get("reason"),
                "target": fields.get("target"),
                "database_state": database_state,
                "recovery_required": crashed,
            }
        ),
    )


def _trace_database_event(event: str, fields: dict[str, Any]) -> None:
    fields = dict(fields)
    error = fields.get("error")
    if isinstance(error, Exception):
        fields["error"] = _error_fields(error)
    if event == "database_disconnected":
        fields.setdefault("level", "warning")
        warning = _database_lost_warning(fields)
        with suppress(RuntimeError, OSError):
            mcp.send_log_message(
                "warning",
                warning,
                logger="ida_mcp.database",
            )
    call_id = _TRACE_CALL_ID.get()
    if call_id is not None:
        fields.setdefault("call_id", call_id)
    TRACE.emit(event, session=_session_fields(), **fields)


DATABASE_MANAGER = DatabaseManager(
    on_event=_trace_database_event,
    open_timeout=OPEN_TIMEOUT_SECONDS,
    execute_timeout=EXECUTE_TIMEOUT_SECONDS,
    idle_timeout=MCP_IDLE_TIMEOUT_SECONDS,
)

_TRACE_LIFECYCLE_LOCK = threading.Lock()
_TRACE_STARTED = False
_TRACE_STOPPED = False
_OPERATION_LABEL = "ida-mcp"
_AGENT_SESSION_PATH_FIELD: str | None = None


def _start_mcp_trace(transport: str, agent: str | None) -> None:
    global _OPERATION_LABEL, _TRACE_STARTED, _AGENT_SESSION_PATH_FIELD
    with _TRACE_LIFECYCLE_LOCK:
        if _TRACE_STARTED:
            return
        _TRACE_STARTED = True
        _OPERATION_LABEL = agent or "ida-mcp"
        _AGENT_SESSION_PATH_FIELD = f"{agent}_session_path" if agent else None
    TRACE.emit(
        "mcp_started",
        session=_session_fields(),
        transport=transport,
        agent=agent,
        trace_path=str(TRACE.path),
    )


def _shutdown_server_state() -> None:
    global _TRACE_STOPPED
    DATABASE_MANAGER.shutdown()
    with _TRACE_LIFECYCLE_LOCK:
        if not _TRACE_STARTED or _TRACE_STOPPED:
            return
        _TRACE_STOPPED = True
    TRACE.emit("mcp_stopped", session=_session_fields())


atexit.register(_shutdown_server_state)


_HTTP_SERVER_STARTED = False


def _validate_http_address(host: str, port: int) -> None:
    if not host.strip():
        raise ValueError("host must not be empty")
    if isinstance(port, bool) or not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")


def _is_loopback_host(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host.casefold() == "localhost"


def serve_http(
    host: str,
    port: int,
    *,
    database_manager_class: type[DatabaseManager] | None = None,
    database_manager_kwargs: Mapping[str, Any] | None = None,
    database: str | None = None,
    agent: str | None = None,
    path_prefix: str = "",
    background: bool = True,
    idle_timeout: float | None = MCP_IDLE_TIMEOUT_SECONDS,
) -> None:
    """Serve Streamable HTTP in the background or until SIGINT/SIGTERM."""

    global DATABASE_MANAGER, _HTTP_SERVER_STARTED
    _validate_http_address(host, port)
    if _HTTP_SERVER_STARTED:
        raise RuntimeError("the Nexus HTTP MCP server is already running")

    manager_options = dict(database_manager_kwargs or {})
    if "on_event" in manager_options:
        raise ValueError("on_event is managed by the Nexus MCP server")
    manager_class = database_manager_class or DatabaseManager
    if database_manager_class is None:
        manager_options.setdefault("idle_timeout", idle_timeout)
        manager_options.setdefault("open_timeout", OPEN_TIMEOUT_SECONDS)
        manager_options.setdefault("execute_timeout", EXECUTE_TIMEOUT_SECONDS)

    previous_manager = DATABASE_MANAGER
    DATABASE_MANAGER = manager_class(
        on_event=_trace_database_event,
        **manager_options,
    )

    try:
        _unset_empty_environment_variables()
        if database:
            DATABASE_MANAGER.schedule_startup_open(database)
        mcp.serve(host, port, path_prefix=path_prefix)
    except Exception:
        if DATABASE_MANAGER is not previous_manager:
            DATABASE_MANAGER.shutdown()
            DATABASE_MANAGER = previous_manager
        raise

    previous_manager.shutdown()
    _HTTP_SERVER_STARTED = True
    _start_mcp_trace(
        f"http://{host}:{port}{mcp.path_prefix}/mcp",
        agent,
    )
    if not _is_loopback_host(host):
        print(
            "WARNING: MCP HTTP transport is bound to a non-loopback host without "
            "built-in authentication; execute_python may be reachable over the network.",
            file=sys.stderr,
        )
    if background:
        return

    stopped = threading.Event()

    def request_stop(_signum: int, _frame: Any) -> None:
        stopped.set()

    previous_handlers = {
        signum: signal.getsignal(signum) for signum in (signal.SIGINT, signal.SIGTERM)
    }
    for signum in previous_handlers:
        signal.signal(signum, request_stop)
    try:
        stopped.wait()
    except KeyboardInterrupt:
        pass
    finally:
        stop_http_server()
        for signum, previous in previous_handlers.items():
            signal.signal(signum, previous)


def stop_http_server() -> None:
    """Stop HTTP serving and release this process's database leases."""

    global _HTTP_SERVER_STARTED
    if not _HTTP_SERVER_STARTED:
        return
    _HTTP_SERVER_STARTED = False
    mcp.stop()
    _shutdown_server_state()


P = ParamSpec("P")
R = TypeVar("R")


class ToolMetadata(TypedDict, total=False):
    """Tool title and annotation hints, forwarded to ZeroMCP's ``tool()``."""

    title: str
    read_only: bool
    destructive: bool
    idempotent: bool
    open_world: bool


@overload
def tool(func: Callable[P, R], /) -> Callable[P, R]: ...


@overload
def tool(
    **metadata: Unpack[ToolMetadata],
) -> Callable[[Callable[P, R]], Callable[P, R]]: ...


def tool(
    func: Callable[P, R] | None = None, /, **metadata: Unpack[ToolMetadata]
) -> Callable[P, R] | Callable[[Callable[P, R]], Callable[P, R]]:
    """Register a traced MCP tool on the process-wide Nexus server.

    Use as ``@tool`` or ``@tool(title=..., read_only=...)``.
    """
    if func is None:
        return lambda inner: _register_tool(inner, metadata)
    return _register_tool(func, metadata)


def _register_tool(func: Callable[P, R], metadata: ToolMetadata) -> Callable[P, R]:
    name = getattr(func, "__name__", func.__class__.__name__)
    if name in mcp.tools.methods:
        raise ValueError(f"MCP tool is already registered: {name}")
    signature = inspect.signature(func)

    def start_trace(
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> tuple[str, str, dict[str, Any], float]:
        name = getattr(func, "__name__", "<unnamed>")
        arguments = signature.bind(*args, **kwargs)
        arguments.apply_defaults()
        call_id = uuid.uuid4().hex
        session = _session_fields()
        TRACE.emit(
            "tool_call",
            call_id=call_id,
            tool=name,
            session=session,
            input=dict(arguments.arguments),
        )
        return name, call_id, session, time.monotonic()

    def trace_error(
        error: Exception,
        name: str,
        call_id: str,
        session: dict[str, Any],
        started: float,
    ) -> NoReturn:
        TRACE.emit(
            "tool_error",
            call_id=call_id,
            tool=name,
            session=session,
            duration_ms=round((time.monotonic() - started) * 1000, 3),
            error=_error_fields(error),
        )
        tool_error = _as_tool_error(error)
        if tool_error is error:
            raise error
        raise tool_error from error

    def trace_result(
        result: Any,
        name: str,
        call_id: str,
        session: dict[str, Any],
        started: float,
    ) -> None:
        TRACE.emit(
            "tool_result",
            call_id=call_id,
            tool=name,
            session=session,
            duration_ms=round((time.monotonic() - started) * 1000, 3),
            output=result,
        )

    if inspect.iscoroutinefunction(func):

        @wraps(func)
        async def traced_async(*args: P.args, **kwargs: P.kwargs) -> Any:
            name, call_id, session, started = start_trace(args, kwargs)
            token = _TRACE_CALL_ID.set(call_id)
            try:
                try:
                    result = await func(*args, **kwargs)
                except asyncio.CancelledError:
                    TRACE.emit(
                        "tool_cancelled",
                        call_id=call_id,
                        tool=name,
                        session=session,
                        duration_ms=round((time.monotonic() - started) * 1000, 3),
                    )
                    raise
                except Exception as error:  # noqa: BLE001 - traced tool boundary
                    trace_error(error, name, call_id, session, started)
                trace_result(result, name, call_id, session, started)
                return result
            finally:
                _TRACE_CALL_ID.reset(token)

        return mcp.tool(traced_async, **metadata)  # type: ignore[return-value]

    @wraps(func)
    def traced(*args: P.args, **kwargs: P.kwargs) -> R:
        name, call_id, session, started = start_trace(args, kwargs)
        token = _TRACE_CALL_ID.set(call_id)
        try:
            try:
                result = func(*args, **kwargs)
            except Exception as error:  # noqa: BLE001 - traced tool boundary
                trace_error(error, name, call_id, session, started)
            trace_result(result, name, call_id, session, started)
            return result
        finally:
            _TRACE_CALL_ID.reset(token)

    return mcp.tool(traced, **metadata)


# Tools are served in registration order; keep the entry points first.
class OpenDatabaseToolResult(OpenDatabaseResult):
    log_path: str
    mcp_id: str | None
    hint: str


class LoadOptions(TypedDict, total=False):
    processor: Annotated[str, "IDA processor module, such as metapc."]
    file_type: Annotated[str, "IDA input file type, such as binary."]
    image_base: Annotated[int, "Image base byte address; must be 16-byte aligned."]
    entry_point: Annotated[int, "Entry point byte address."]


@tool(title="Open binary in IDA")
def open_database(
    path: Annotated[
        str,
        "Path to a local executable or IDB. A GUI instance is used when available.",
    ],
    set_current: Annotated[
        bool,
        "Whether this database should become the default target for execute_python().",
    ] = True,
    load_options: Annotated[
        LoadOptions | None,
        "IDA import options for a newly spawned worker, such as loading a raw blob.",
    ] = None,
    gui: Annotated[
        bool,
        "Open in the IDA GUI instead of a headless worker. Only when the user "
        "explicitly asks for the GUI.",
    ] = False,
) -> OpenDatabaseToolResult:
    """Open (load) a binary executable, shared library, firmware image, or an
    existing .i64/.idb IDA database in IDA Pro for reverse engineering. Runs IDA
    auto-analysis (functions, disassembly, cross references, strings) in a headless
    worker, or attaches to the file already open in the IDA GUI. Call this
    first, then use execute_python to decompile, disassemble and query the binary.
    load_options apply only when a new worker is spawned; they do not change an
    already-open IDA GUI database or a reused worker.
    """

    # Map fields explicitly: DatabaseOpenOptions also carries worker_env and
    # similar settings that must not be reachable from a tool call.
    load_options = load_options or {}
    options = DatabaseOpenOptions(
        gui=gui,
        processor=load_options.get("processor"),
        file_type=load_options.get("file_type"),
        image_base=load_options.get("image_base"),
        entry_point=load_options.get("entry_point"),
    )
    result = DATABASE_MANAGER.open_database(
        path,
        set_current=set_current,
        options=options,
    )
    session = _session_fields()
    mcp_id = session.get("mcp_id")
    return OpenDatabaseToolResult(
        **result,
        log_path=str(TRACE.path),
        mcp_id=mcp_id if isinstance(mcp_id, str) else None,
        hint=(
            "Call reference(query) to inspect the IDA Domain API before using "
            "execute_python; `db` and `ida_domain` are available globally."
        ),
    )


@tool(title="Run IDA Python analysis")
async def execute_python(
    code: Annotated[
        str,
        (
            "Python code that runs against an already-open database. Call reference(query) "
            "first; do not guess the API shape. `db` is the current ida-domain Database, "
            "and `ida_domain` is also imported globally. Imports, variables, and "
            "definitions persist for this agent's database lease. A single or trailing "
            "expression is returned. For function-style code, define run(db), "
            "execute(db), or main(db); "
            "it is invoked automatically when there is no trailing expression."
        ),
    ],
    instance_id: Annotated[
        str | None,
        "Optional database instance id. If omitted, use the current target.",
    ] = None,
    timeout: Annotated[
        float,
        "Python execution timeout in seconds.",
    ] = EXECUTE_TIMEOUT_SECONDS,
) -> PythonExecutionResult:
    """Run Python (IDAPython and the ida-domain API) against the binary open in IDA:
    decompile a function to Hex-Rays pseudocode, disassemble (disasm) instructions,
    enumerate functions, strings, imports, exports, symbols, segments and sections,
    find cross references (xrefs to/from an address, callers, callees, call graph),
    get the function at an address, inspect or apply types and structs, rename
    functions and variables, add comments, and patch bytes. Returns the result plus
    stdout/stderr. Look up API names with reference first.
    """

    # Resolve an omitted current target once so concurrent open_database calls
    # cannot redirect cancellation to another database mid-request.
    target_id = await asyncio.to_thread(
        DATABASE_MANAGER.resolve_instance_id,
        instance_id,
    )
    operation_id = _TRACE_CALL_ID.get() or uuid.uuid4().hex
    cancel_requested = threading.Event()

    def execute() -> PythonExecutionResult:
        # Runs against the current database state without waiting for
        # auto-analysis; call analysis_wait first when it must be complete.
        # Do not start user code after the encompassing MCP request has been
        # cancelled.
        if cancel_requested.is_set():
            raise DatabaseSelectionError("operation cancelled")
        return DATABASE_MANAGER.execute_python(
            code,
            target_id,
            timeout=timeout,
            operation_id=operation_id,
            operation_label=_OPERATION_LABEL,
            persist_globals=True,
            filename="<ida-mcp>",
            flush_database=True,
        )

    operation = asyncio.create_task(asyncio.to_thread(execute))
    try:
        return await asyncio.shield(operation)
    except asyncio.CancelledError:
        cancel_requested.set()
        try:
            # Keep cancelling by request-owned id until the composite analysis
            # plus execution task has unwound. A positive acknowledgement may
            # refer to analysis just as execution is about to begin.
            while not operation.done():
                with suppress(Exception):
                    await asyncio.to_thread(
                        DATABASE_MANAGER.cancel_operation,
                        target_id,
                        operation_id,
                    )
                if not operation.done():
                    await asyncio.sleep(0.01)
        finally:
            with suppress(Exception):
                await asyncio.shield(operation)
        raise


@tool(title="Wait for IDA auto-analysis", read_only=True)
def analysis_wait(
    instance_id: Annotated[
        str | None,
        "Optional database instance id. If omitted, use the current target.",
    ] = None,
    timeout: Annotated[
        int | float | None,
        "Seconds to wait before returning. Omit to wait until analysis completes "
        "or is cancelled.",
    ] = None,
) -> dict[str, Any]:
    """Run or continue IDA auto-analysis and wait for it. Pause it from another
    call with analysis_cancel: the database keeps its analysis queue, so
    analysis_wait again resumes where it stopped and execute_python can run
    code in between without waiting for analysis.
    """

    return dict(DATABASE_MANAGER.wait_autoanalysis(instance_id, timeout))


@tool(title="Pause IDA auto-analysis", read_only=True)
def analysis_cancel(
    instance_id: Annotated[
        str | None,
        "Optional database instance id. If omitted, use the current target.",
    ] = None,
) -> dict[str, Any]:
    """Pause the in-flight analysis wait. The database stays open with its
    analysis queue intact; call analysis_wait to resume.
    """

    return {"cancelled": DATABASE_MANAGER.cancel_active(instance_id)}


@tool(title="Show IDA auto-analysis status", read_only=True)
def analysis_status(
    instance_id: Annotated[
        str | None,
        "Optional database instance id. If omitted, use the current target.",
    ] = None,
) -> dict[str, Any]:
    """List the open databases and probe whether auto-analysis is complete.
    The probe waits at most half a second and keeps any queued work.
    """

    databases = dict(DATABASE_MANAGER.list_databases())
    try:
        probe: dict[str, Any] = dict(
            DATABASE_MANAGER.wait_autoanalysis(instance_id, 0.5)
        )
    except (NexusError, TimeoutError, OSError) as exc:
        probe = {"status": "running", "complete": False, "detail": str(exc)}
    return {"probe": probe, **databases}


InstanceId = Annotated[
    str | None,
    "Optional database instance id. If omitted, use the current target.",
]

_STRUCTURED_PREAMBLE = """
import ida_idaapi, ida_name
def _resolve(target):
    try:
        return int(target, 0)
    except (TypeError, ValueError):
        return ida_name.get_name_ea(ida_idaapi.BADADDR, str(target))
"""


def _run_structured(code: str, instance_id: str | None) -> PythonExecutionResult:
    # Structured helpers intentionally run without waiting for auto-analysis
    # (call analysis_wait first when the whole database must be analyzed).
    target_id = DATABASE_MANAGER.resolve_instance_id(instance_id)
    operation_id = uuid.uuid4().hex
    return DATABASE_MANAGER.execute_python(
        _STRUCTURED_PREAMBLE + code,
        target_id,
        timeout=EXECUTE_TIMEOUT_SECONDS,
        operation_id=operation_id,
        operation_label=_OPERATION_LABEL,
        filename="<ida-mcp>",
        flush_database=False,
    )


_DECOMPILE_CODE = """
import ida_funcs, ida_hexrays
ida_hexrays.init_hexrays_plugin()
ea = _resolve(__TARGET__)
func = ida_funcs.get_func(ea)
if func is None:
    result = {"error": "no function at address", "addr": hex(ea)}
else:
    cfunc = ida_hexrays.decompile(func.start_ea)
    result = {
        "addr": hex(func.start_ea),
        "name": ida_name.get_ea_name(func.start_ea),
        "pseudocode": str(cfunc) if cfunc else None,
    }
result
"""


@tool(title="Decompile a function", read_only=True)
def decompile(
    addr: Annotated[str, "Function address or name."],
    instance_id: InstanceId = None,
) -> PythonExecutionResult:
    """Decompile the function containing addr to Hex-Rays pseudocode."""

    return _run_structured(_DECOMPILE_CODE.replace("__TARGET__", repr(addr)), instance_id)


_DISASM_CODE = """
import ida_bytes, ida_lines, ida_ua
ea = _resolve(__TARGET__)
count = __COUNT__
lines = []
for _ in range(count):
    insn = ida_ua.insn_t()
    if not ida_ua.decode_insn(insn, ea) or insn.size <= 0:
        break
    text = ida_lines.generate_disasm_line(ea, 0) or ""
    lines.append("%x: %s" % (ea, ida_lines.tag_remove(text)))
    ea += insn.size
lines
"""


@tool(title="Disassemble instructions", read_only=True)
def disasm(
    addr: Annotated[str, "Start address or name."],
    count: Annotated[int, "Number of instructions, 1-200."] = 20,
    instance_id: InstanceId = None,
) -> PythonExecutionResult:
    """Disassemble up to count instructions starting at addr."""

    bounded = max(1, min(int(count), 200))
    code = _DISASM_CODE.replace("__TARGET__", repr(addr)).replace(
        "__COUNT__", str(bounded)
    )
    return _run_structured(code, instance_id)


_XREFS_CODE = """
import ida_xref
ea = _resolve(__TARGET__)
out = []
block = ida_xref.xrefblk_t()
ok = block.first_to(ea, 0)
while ok:
    out.append({"from": hex(block.frm), "type": block.type})
    ok = block.next_to()
out
"""


@tool(title="Cross references to an address", read_only=True)
def xrefs_to(
    addr: Annotated[str, "Address or name."],
    instance_id: InstanceId = None,
) -> PythonExecutionResult:
    """List code and data references to addr."""

    return _run_structured(_XREFS_CODE.replace("__TARGET__", repr(addr)), instance_id)


_FUNCTIONS_CODE = """
import ida_funcs
needle = (__FILTER__ or "").lower()
out = []
for index in range(ida_funcs.get_func_qty()):
    func = ida_funcs.getn_func(index)
    if func is None:
        continue
    name = ida_name.get_ea_name(func.start_ea)
    if needle and needle not in name.lower():
        continue
    out.append({
        "addr": hex(func.start_ea),
        "name": name,
        "size": func.end_ea - func.start_ea,
    })
    if len(out) >= __LIMIT__:
        break
out
"""


@tool(title="List functions", read_only=True)
def list_functions(
    name_filter: Annotated[str, "Case-insensitive substring filter on the name."] = "",
    limit: Annotated[int, "Maximum number of functions, 1-500."] = 50,
    instance_id: InstanceId = None,
) -> PythonExecutionResult:
    """List functions whose name contains name_filter."""

    bounded = max(1, min(int(limit), 500))
    code = _FUNCTIONS_CODE.replace("__FILTER__", repr(name_filter or "")).replace(
        "__LIMIT__", str(bounded)
    )
    return _run_structured(code, instance_id)


_IMPORTS_CODE = """
import ida_nalt
out = []
for index in range(ida_nalt.get_import_module_qty()):
    module = ida_nalt.get_import_module_name(index) or ""
    entries = []
    def _collect(ea, name, ordinal):
        entries.append({"ea": hex(ea), "name": name, "ordinal": ordinal})
        return True
    ida_nalt.enum_import_names(index, _collect)
    out.append({"module": module, "count": len(entries), "imports": entries[:200]})
out
"""


@tool(title="List imports", read_only=True)
def imports(instance_id: InstanceId = None) -> PythonExecutionResult:
    """List imported modules and symbols."""

    return _run_structured(_IMPORTS_CODE, instance_id)


_SEGMENTS_CODE = """
import ida_segment
out = []
for index in range(ida_segment.get_segm_qty()):
    seg = ida_segment.getnseg(index)
    if seg is None:
        continue
    out.append({
        "name": ida_segment.get_segm_name(seg),
        "class": ida_segment.get_segm_class(seg),
        "start": hex(seg.start_ea),
        "end": hex(seg.end_ea),
        "perm": seg.perm,
    })
out
"""


@tool(title="List segments", read_only=True)
def segments(instance_id: InstanceId = None) -> PythonExecutionResult:
    """List memory segments with permissions."""

    return _run_structured(_SEGMENTS_CODE, instance_id)


_ANALYZE_RANGE_CODE = """
import ida_auto, ida_funcs, ida_idaapi
start = _resolve(__START__)
end = __END__
if start == ida_idaapi.BADADDR:
    result = {"error": "address not found", "start": __START__}
else:
    if end is None:
        func = ida_funcs.get_func(start)
        end = func.end_ea if func is not None else None
    else:
        end = _resolve(end)
    if end is None or end == ida_idaapi.BADADDR:
        result = {
            "error": "no function at address; pass an explicit end address",
            "start": hex(start),
        }
    elif end <= start:
        result = {"error": "end must be greater than start", "start": hex(start), "end": hex(end)}
    else:
        ok = ida_auto.plan_and_wait(start, end)
        result = {"start": hex(start), "end": hex(end), "ok": bool(ok)}
result
"""


@tool(title="Analyze an address range")
def analyze_range(
    start: Annotated[str, "Start address or name."],
    end: Annotated[
        str | None,
        "Exclusive end address or name. Omit to analyze the function containing start.",
    ] = None,
    instance_id: InstanceId = None,
) -> PythonExecutionResult:
    """Run IDA auto-analysis for one address range and wait only for that range
    (for example one function). Does not wait for the whole database analysis
    queue. Omit end to use the function containing start.
    """

    code = _ANALYZE_RANGE_CODE.replace("__START__", repr(start)).replace(
        "__END__", repr(end)
    )
    return _run_structured(code, instance_id)


_STRINGS_CODE = """
import ida_bytes, ida_strlist
if ida_strlist.get_strlist_qty() == 0:
    ida_strlist.build_strlist()
needle = (__FILTER__ or "").lower()
out = []
for index in range(ida_strlist.get_strlist_qty()):
    si = ida_strlist.string_info_ex_t()
    if not ida_strlist.get_strlist_item_ex(si, index):
        continue
    raw = ida_bytes.get_strlit_contents(si.ea, si.length, si.type)
    if isinstance(raw, bytes):
        text = raw.decode("utf-8", "replace")
    else:
        text = raw or getattr(si, "synthetic_string", "") or ""
    if needle and needle not in text.lower():
        continue
    out.append({
        "addr": hex(si.ea),
        "text": text,
        "length": si.length,
        "type": si.type,
    })
    if len(out) >= __LIMIT__:
        break
out
"""


@tool(title="List strings", read_only=True)
def strings(
    text_filter: Annotated[str, "Case-insensitive substring filter on the text."] = "",
    limit: Annotated[int, "Maximum number of strings, 1-500."] = 100,
    instance_id: InstanceId = None,
) -> PythonExecutionResult:
    """List string literals recorded in IDA's string list. Builds the list on
    the first call if it is empty; call analysis_wait and refresh the database
    to pick up strings discovered by later analysis.
    """

    bounded = max(1, min(int(limit), 500))
    code = _STRINGS_CODE.replace("__FILTER__", repr(text_filter or "")).replace(
        "__LIMIT__", str(bounded)
    )
    return _run_structured(code, instance_id)


_EXPORTS_CODE = """
import ida_entry
needle = (__FILTER__ or "").lower()
out = []
for index in range(ida_entry.get_entry_qty()):
    ordinal = ida_entry.get_entry_ordinal(index)
    name = ida_entry.get_entry_name(ordinal) or ""
    if needle and needle not in name.lower():
        continue
    out.append({
        "ordinal": ordinal,
        "addr": hex(ida_entry.get_entry(ordinal)),
        "name": name,
        "forwarder": ida_entry.get_entry_forwarder(ordinal),
    })
    if len(out) >= __LIMIT__:
        break
out
"""


@tool(title="List exported entry points", read_only=True)
def exports(
    name_filter: Annotated[str, "Case-insensitive substring filter on the name."] = "",
    limit: Annotated[int, "Maximum number of exports, 1-500."] = 200,
    instance_id: InstanceId = None,
) -> PythonExecutionResult:
    """List exported entry points with ordinals, addresses and forwarders."""

    bounded = max(1, min(int(limit), 500))
    code = _EXPORTS_CODE.replace("__FILTER__", repr(name_filter or "")).replace(
        "__LIMIT__", str(bounded)
    )
    return _run_structured(code, instance_id)


_SYMBOLS_CODE = """
import ida_name
needle = (__FILTER__ or "").lower()
out = []
for index in range(ida_name.get_nlist_size()):
    name = ida_name.get_nlist_name(index) or ""
    if needle and needle not in name.lower():
        continue
    out.append({"addr": hex(ida_name.get_nlist_ea(index)), "name": name})
    if len(out) >= __LIMIT__:
        break
out
"""


@tool(title="List named symbols", read_only=True)
def symbols(
    name_filter: Annotated[str, "Case-insensitive substring filter on the name."] = "",
    limit: Annotated[int, "Maximum number of symbols, 1-500."] = 100,
    instance_id: InstanceId = None,
) -> PythonExecutionResult:
    """List named addresses from IDA's name list."""

    bounded = max(1, min(int(limit), 500))
    code = _SYMBOLS_CODE.replace("__FILTER__", repr(name_filter or "")).replace(
        "__LIMIT__", str(bounded)
    )
    return _run_structured(code, instance_id)


_XREFS_FROM_CODE = """
import ida_xref
ea = _resolve(__TARGET__)
out = []
block = ida_xref.xrefblk_t()
ok = block.first_from(ea, 0)
while ok:
    out.append({"to": hex(block.to), "type": block.type, "is_code": bool(block.iscode)})
    if len(out) >= __LIMIT__:
        break
    ok = block.next_from()
out
"""


@tool(title="Cross references from an address", read_only=True)
def xrefs_from(
    addr: Annotated[str, "Address or name."],
    limit: Annotated[int, "Maximum number of references, 1-500."] = 100,
    instance_id: InstanceId = None,
) -> PythonExecutionResult:
    """List code and data references made from addr."""

    bounded = max(1, min(int(limit), 500))
    code = _XREFS_FROM_CODE.replace("__TARGET__", repr(addr)).replace(
        "__LIMIT__", str(bounded)
    )
    return _run_structured(code, instance_id)


_CALLERS_CODE = """
import ida_funcs, ida_xref
ea = _resolve(__TARGET__)
func = ida_funcs.get_func(ea)
target = func.start_ea if func is not None else ea
out = []
seen = set()
block = ida_xref.xrefblk_t()
ok = block.first_to(target, 0)
while ok:
    if block.iscode:
        caller = ida_funcs.get_func(block.frm)
        if caller is not None and caller.start_ea not in seen:
            seen.add(caller.start_ea)
            out.append({
                "addr": hex(caller.start_ea),
                "name": ida_name.get_ea_name(caller.start_ea),
                "ref_from": hex(block.frm),
            })
            if len(out) >= __LIMIT__:
                break
    ok = block.next_to()
out
"""


@tool(title="List callers of a function", read_only=True)
def callers(
    addr: Annotated[str, "Function address or name."],
    limit: Annotated[int, "Maximum number of callers, 1-500."] = 100,
    instance_id: InstanceId = None,
) -> PythonExecutionResult:
    """List functions containing code references to addr (or its containing
    function when addr points inside a function).
    """

    bounded = max(1, min(int(limit), 500))
    code = _CALLERS_CODE.replace("__TARGET__", repr(addr)).replace(
        "__LIMIT__", str(bounded)
    )
    return _run_structured(code, instance_id)


_DECL_FLAGS = (
    "ida_typeinf.PRTYPE_MULTI | ida_typeinf.PRTYPE_TYPE | "
    "ida_typeinf.PRTYPE_SEMI | ida_typeinf.PRTYPE_DEF"
)

_STRUCTS_CODE = """
import ida_typeinf
til = ida_typeinf.get_idati()
needle = (__FILTER__ or "").lower()
out = []
for tif in til.named_types():
    if not tif.is_udt():
        continue
    name = tif.get_type_name() or ""
    if needle and needle not in name.lower():
        continue
    udt = ida_typeinf.udt_type_data_t()
    ok = tif.get_udt_details(udt)
    out.append({
        "name": name,
        "kind": "struct" if tif.is_struct() else "union",
        "size": int(udt.total_size) if ok else None,
        "members": len(udt) if ok else None,
        "declaration": ida_typeinf.print_tinfo("", 0, 0, __DECL_FLAGS__, tif, name, ""),
    })
    if len(out) >= __LIMIT__:
        break
out
"""


@tool(title="List structs and unions", read_only=True)
def structs(
    name_filter: Annotated[str, "Case-insensitive substring filter on the name."] = "",
    limit: Annotated[int, "Maximum number of structs, 1-200."] = 100,
    instance_id: InstanceId = None,
) -> PythonExecutionResult:
    """List local struct and union types with size, member count and C declaration."""

    bounded = max(1, min(int(limit), 200))
    code = (
        _STRUCTS_CODE.replace("__FILTER__", repr(name_filter or ""))
        .replace("__LIMIT__", str(bounded))
        .replace("__DECL_FLAGS__", _DECL_FLAGS)
    )
    return _run_structured(code, instance_id)


_TYPES_CODE = """
import ida_typeinf
til = ida_typeinf.get_idati()
needle = (__FILTER__ or "").lower()
out = []
for tif in til.named_types():
    name = tif.get_type_name() or ""
    if needle and needle not in name.lower():
        continue
    if tif.is_udt():
        kind = "struct" if tif.is_struct() else "union"
    elif tif.is_enum():
        kind = "enum"
    elif tif.is_func():
        kind = "function"
    elif tif.is_typeref():
        kind = "typedef"
    else:
        kind = "other"
    out.append({
        "name": name,
        "kind": kind,
        "declaration": ida_typeinf.print_tinfo("", 0, 0, __DECL_FLAGS__, tif, name, ""),
    })
    if len(out) >= __LIMIT__:
        break
out
"""


@tool(title="List local types", read_only=True)
def types(
    name_filter: Annotated[str, "Case-insensitive substring filter on the name."] = "",
    limit: Annotated[int, "Maximum number of types, 1-200."] = 100,
    instance_id: InstanceId = None,
) -> PythonExecutionResult:
    """List named local types (structs, unions, enums, typedefs, functions)
    with their C declarations.
    """

    bounded = max(1, min(int(limit), 200))
    code = (
        _TYPES_CODE.replace("__FILTER__", repr(name_filter or ""))
        .replace("__LIMIT__", str(bounded))
        .replace("__DECL_FLAGS__", _DECL_FLAGS)
    )
    return _run_structured(code, instance_id)


@tool(title="Inspect database lock state", read_only=True)
def inspect_database_lock(
    path: Annotated[str, "Path to an executable or .i64/.idb database."],
) -> dict[str, Any]:
    """Inspect a database's .id0 lock and unpacked state without opening it.
    Reports packed/crashed/unpacked/in_use/unknown state, a registered Nexus
    owner when one exists, and what to do next. Use this when open_database
    fails with an unregistered IDA session owning the .id0 lock.
    """

    state = dict(probe_database_state(path))
    owner: dict[str, Any] | None = None
    owner_error: str | None = None
    try:
        instance = find_database_owner(path, timeout=1.0)
    except AmbiguousDatabaseError as exc:
        owner_error = str(exc)
        instance = None
    if instance is not None:
        owner = {
            "record_id": instance.record_id,
            "pid": instance.pid,
            "backend": instance.backend,
            "idb_path": instance.idb_path,
            "exe_path": instance.exe_path,
            "id0_path": instance.id0_path,
            "managed": instance.managed,
        }
    state_name = state.get("state")
    if state_name == "in_use":
        if owner is not None:
            hint = (
                f"Locked by a live {owner['backend']} instance "
                f"(pid {owner['pid']}, record {owner['record_id']}). Close that "
                "session or release its database lease before reopening."
            )
        else:
            hint = (
                "Locked by a live IDA process that is not registered with IDA "
                "Nexus. Stop that IDA session or open a copy; MCP refuses to "
                "delete or move a live .id0 lock."
            )
    elif state_name in {"crashed", "unpacked"}:
        hint = (
            "No live lock; unlocked unpacked components exist. open_database() "
            "back up/recover stale components automatically, or call "
            "clear_stale_lock(path) to move them aside first."
        )
    elif state_name == "packed":
        hint = "No lock or unpacked components; open_database() can open it directly."
    elif state_name == "missing":
        hint = "No packed database exists at this path yet."
    else:
        hint = state.get("error") or "Database lock state is unknown."
    return {
        "state": state,
        "owner": owner,
        "owner_error": owner_error,
        "hint": hint,
    }


@tool(title="Move stale .id0 lock files aside", destructive=True)
def clear_stale_lock(
    path: Annotated[str, "Path to an executable or .i64/.idb database."],
) -> dict[str, Any]:
    """Move stale unlocked .id0/.id1/.id2/.nam/.til components into a sibling
    backup directory so the packed database can be opened cleanly. Refuses when
    the lock is held by a live IDA session or when no packed .i64/.idb exists,
    so no data is deleted. Call inspect_database_lock(path) first.
    """

    state = dict(probe_database_state(path))
    state_name = state.get("state")
    if state_name == "in_use":
        raise McpToolError(
            "refusing to clear a live .id0 lock; stop the IDA session or open a copy"
        )
    if state_name not in {"crashed", "unpacked"}:
        raise McpToolError(f"no stale unpacked components to clear (state={state_name})")
    if not state.get("packed_database_exists"):
        raise McpToolError(
            "refusing to move unpacked components: no packed .i64/.idb exists"
        )
    idb_path = Path(state["idb_path"])
    components = [Path(item) for item in state["unpacked_files"]]
    stamp = time.strftime("%Y%m%d_%H%M%S")
    backup = idb_path.with_name(f"{idb_path.name}.stale-{stamp}")
    suffix = 0
    while backup.exists():
        suffix += 1
        backup = idb_path.with_name(f"{idb_path.name}.stale-{stamp}_{suffix}")
    backup.mkdir(parents=False, exist_ok=False)
    moved: list[tuple[Path, Path]] = []
    try:
        # Move .id0 first: on Windows renaming a locked file fails, so a live
        # session that slipped in after the probe aborts before partial cleanup.
        id0 = Path(state["id0_path"])
        ordered = [id0] + [component for component in components if component != id0]
        for component in ordered:
            destination = backup / component.name
            os.replace(component, destination)
            moved.append((component, destination))
    except OSError as exc:
        for component, destination in reversed(moved):
            with suppress(OSError):
                os.replace(destination, component)
        with suppress(OSError):
            backup.rmdir()
        raise McpToolError(
            "could not move stale lock files (is a live IDA session using them?): "
            f"{exc}"
        ) from exc
    return {
        "cleared": True,
        "backup_dir": str(backup),
        "moved": [str(destination) for _component, destination in moved],
    }


@tool(title="Search IDA API reference", read_only=True)
def reference(
    query: Annotated[
        str,
        "Class, method, or reverse-engineering concept to look up in the IDA reference.",
    ],
) -> str:
    """Look up the IDA Pro ida-domain Python API by task or name, e.g.
    "decompile function", "xrefs to address", "list strings",
    "rename local variable", "struct type". Returns API signatures and usage
    examples for IDA analysis via execute_python.
    """

    return lookup_reference(query)


def _get_idausr_dir() -> Path:
    """Return IDA's primary user directory for plugin discovery."""
    idausr = os.environ.get("IDAUSR")
    if idausr:
        first = idausr.split(os.pathsep)[0].strip()
        if first:
            return Path(first).expanduser()
    if os.name == "nt":
        return Path(os.environ["APPDATA"]) / "Hex-Rays" / "IDA Pro"
    return Path.home() / ".idapro"


def _compatible_gui_plugin(plugin_dir: Path, required_version: str) -> bool:
    """Check one plugin directory for a compatible ida-nexus install."""
    plugin_manifest = plugin_dir / "ida-plugin.json"
    plugin_entrypoint = plugin_dir / "ida_nexus_plugin.py"
    if not plugin_entrypoint.is_file():
        return False

    try:
        document = json.loads(plugin_manifest.read_text(encoding="utf-8"))
        plugin_version = document["plugin"]["version"]
        if not isinstance(plugin_version, str):
            return False
        return Version(plugin_version) >= Version(required_version)
    except (
        OSError,
        UnicodeError,
        json.JSONDecodeError,
        KeyError,
        TypeError,
        InvalidVersion,
    ):
        return False


def _declares_nexus_gui_provider(plugin_dir: Path, expected_name: str) -> bool:
    """Check a consumer plugin that delegates to the installed Nexus package."""

    try:
        document = json.loads(
            (plugin_dir / "ida-plugin.json").read_text(encoding="utf-8")
        )
        metadata = document["plugin"]
        if metadata["name"] != expected_name:
            return False
        entry_point = metadata["entryPoint"]
        dependencies = metadata["pythonDependencies"]
        if not isinstance(entry_point, str) or not (plugin_dir / entry_point).is_file():
            return False
        if not isinstance(dependencies, list):
            return False
        return any(
            canonicalize_name(Requirement(dependency).name) == "ida-nexus"
            for dependency in dependencies
            if isinstance(dependency, str)
        )
    except (
        OSError,
        UnicodeError,
        json.JSONDecodeError,
        KeyError,
        TypeError,
        InvalidRequirement,
    ):
        return False


def _gui_plugin_installed() -> bool:
    plugins_dir = _get_idausr_dir() / "plugins"
    if _compatible_gui_plugin(plugins_dir / "ida-nexus", NEXUS_PACKAGE_VERSION):
        return True
    return any(
        _declares_nexus_gui_provider(plugins_dir / name, name)
        for name in ("ida-mcp", "ida-chat")
    )


class ListDatabasesToolResult(ListDatabasesResult):
    hint: NotRequired[str]


@tool(title="Show open IDA databases", read_only=True)
def list_databases() -> ListDatabasesToolResult:
    """Show the IDA databases (analyzed binaries, .i64/.idb) currently open in the
    IDA GUI or in headless idalib workers, with their instance ids.
    """
    result = ListDatabasesToolResult(**DATABASE_MANAGER.list_databases())
    if not _gui_plugin_installed():
        result["hint"] = (
            "To enable GUI database discovery: uvx ida-hcli plugin install https://github.com/HexRaysSA/ida-mcp"
        )
    return result


@tool(title="Save IDA database")
def save_database(
    instance_id: Annotated[
        str | None,
        "Optional database instance id. If omitted, save the current target.",
    ] = None,
) -> SaveDatabaseResult:
    """Save the IDA database (.i64) to disk so renames, comments, types and patches
    made during reverse engineering persist.
    """

    return DATABASE_MANAGER.save_database(instance_id)


@tool(title="Release IDA database")
def close_database(
    instance_id: Annotated[
        str | None,
        "Optional database instance id. If omitted, release the current target.",
    ] = None,
    save: Annotated[
        bool,
        "Save a final managed worker before closing. Set false to discard its "
        "unsaved changes; GUI databases are never saved or closed by this call.",
    ] = True,
) -> CloseDatabaseResult:
    """Release this session's lease on an IDA database (.i64/.idb) without
    disrupting other clients. If this is the final lease on a managed idalib worker,
    orphaned IDA Python execution is cancelled and this call waits for the IDB to
    shut down. Set save=false to discard the worker's unsaved changes instead of
    saving them (useful for read-only analysis of an original database); when
    another lease exists or the database is open in the GUI, only this session's
    lease is released. Databases open in the IDA GUI stay open. To move a database
    to the GUI, close it and, when final_lease is true, open idb_path with gui=true.
    """

    if save:
        return DATABASE_MANAGER.close_database(instance_id)
    # shutdown_database(save=False) marks a managed worker to discard changes on
    # shutdown. It is only accepted while this is the sole lease; otherwise the
    # ordinary release keeps the worker alive for the other clients.
    target_id, session = DATABASE_MANAGER._get_session(instance_id)
    try:
        session.handle.shutdown_database(save=False)
    except RemoteError as exc:
        if exc.code not in {"instance_shared", "shutdown_not_supported"}:
            raise
    return DATABASE_MANAGER.close_database(target_id)


def _install_server_shutdown_handlers() -> None:
    def cleanup_and_exit(signum: int, _frame: Any) -> None:
        _shutdown_server_state()
        try:
            mcp.stop()
        finally:
            raise SystemExit(128 + signum)

    signal.signal(signal.SIGINT, cleanup_and_exit)
    signal.signal(signal.SIGTERM, cleanup_and_exit)


class _ShutdownOnEOFInput:
    """Trigger lease cleanup as soon as the stdio peer closes its input."""

    def __init__(self, stream: BinaryIO, on_eof: Callable[[], None]) -> None:
        self._stream = stream
        self._on_eof = on_eof
        self._eof_seen = False
        self._lock = threading.Lock()

    def readline(self, size: int = -1) -> bytes:
        data = self._stream.readline(size)
        if data:
            return data
        with self._lock:
            if not self._eof_seen:
                self._eof_seen = True
                self._on_eof()
        return data

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


def serve_stdio(
    *,
    database: str | None = None,
    agent: str | None = None,
    database_manager_class: type[DatabaseManager] | None = None,
    database_manager_kwargs: Mapping[str, Any] | None = None,
    idle_timeout: float | None = MCP_IDLE_TIMEOUT_SECONDS,
) -> None:
    """Run the MCP server over stdio until the peer closes its input."""

    global DATABASE_MANAGER
    manager_options = dict(database_manager_kwargs or {})
    if "on_event" in manager_options:
        raise ValueError("on_event is managed by the Nexus MCP server")
    manager_class = database_manager_class or DatabaseManager
    if database_manager_class is None:
        manager_options.setdefault("idle_timeout", idle_timeout)
        manager_options.setdefault("open_timeout", OPEN_TIMEOUT_SECONDS)
        manager_options.setdefault("execute_timeout", EXECUTE_TIMEOUT_SECONDS)
    previous_manager = DATABASE_MANAGER
    DATABASE_MANAGER = manager_class(
        on_event=_trace_database_event,
        **manager_options,
    )
    previous_manager.shutdown()

    _unset_empty_environment_variables()
    _install_server_shutdown_handlers()
    _start_mcp_trace("stdio", agent)
    if database:
        DATABASE_MANAGER.schedule_startup_open(database)

    # ZeroMCP only reads from this transparent proxy, but its public annotation
    # requires the concrete BinaryIO type.
    stdin = cast(
        BinaryIO,
        _ShutdownOnEOFInput(sys.stdin.buffer, _shutdown_server_state),
    )
    try:
        asyncio.run(mcp.stdio_async(stdin=stdin))
    finally:
        _shutdown_server_state()


__all__ = [
    "serve_http",
    "serve_stdio",
    "stop_http_server",
    "tool",
]
