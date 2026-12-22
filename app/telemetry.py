"""轻量 OpenTelemetry 追踪封装：默认 no-op，零额外依赖开销。

设置 `OTEL_EXPORTER_OTLP_ENDPOINT`（或 `OTEL_TRACES_EXPORTER=otlp`）且安装了
`opentelemetry-sdk` + `opentelemetry-exporter-otlp-proto-http` 时启用 OTLP/HTTP 导出；
未配置或依赖缺失时 ``trace_span`` 退化为空上下文，不影响任何业务路径。
"""
from __future__ import annotations

import contextlib
import functools
import inspect
import logging
import os

logger = logging.getLogger("riddle.telemetry")

_TRACER = None


def _enabled() -> bool:
    return bool(
        os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT")
        or os.environ.get("OTEL_TRACES_EXPORTER", "").strip().lower() == "otlp"
    )


def init_telemetry(service_name: str = "riddle") -> bool:
    """按环境变量初始化 TracerProvider；失败/未启用返回 False（no-op）。"""
    global _TRACER
    _TRACER = None
    if not _enabled():
        return False
    try:
        from opentelemetry import trace
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor

        provider = TracerProvider(resource=Resource.create({"service.name": service_name}))
        provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
        trace.set_tracer_provider(provider)
        _TRACER = trace.get_tracer(service_name)
        return True
    except Exception as exc:  # noqa: BLE001
        logger.debug("OpenTelemetry 启用失败（按 no-op 运行）: %s", exc)
        _TRACER = None
        return False


def is_enabled() -> bool:
    return _TRACER is not None


@contextlib.contextmanager
def trace_span(name: str, **attrs):
    """追踪 span 上下文；未启用时为空操作；绝不吞没业务异常。"""
    tracer = _TRACER
    if tracer is None:
        yield None
        return
    cm = None
    span = None
    try:
        cm = tracer.start_as_current_span(name)
        span = cm.__enter__()
        for k, v in attrs.items():
            try:
                span.set_attribute(str(k), v)
            except Exception:
                pass
    except Exception:
        yield None
        return
    exc_info = (None, None, None)
    try:
        yield span
    except BaseException:
        import sys

        exc_info = sys.exc_info()
        raise
    finally:
        if cm is not None:
            try:
                cm.__exit__(*exc_info)
            except Exception:
                pass


def traced(name: str):
    """函数装饰器：为同步/异步函数包一层 trace_span。"""

    def deco(fn):
        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def aw(*args, **kwargs):
                with trace_span(name):
                    return await fn(*args, **kwargs)

            return aw

        @functools.wraps(fn)
        def w(*args, **kwargs):
            with trace_span(name):
                return fn(*args, **kwargs)

        return w

    return deco
