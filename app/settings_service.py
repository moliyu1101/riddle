"""全局系统配置：DB 持久化 + 内存缓存 + 与 env / 任务级合并解析。"""
from __future__ import annotations

import hashlib
import json
import os
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from sqlalchemy.ext.asyncio import AsyncSession

from app.config import LLMConfig
from app.agents.deepen import clamp_deepen_cap
from app.agents.prompts import normalize_worker_prompt_version
from app.db.models import SystemSettings, Task, to_cst_iso
from app.db.session import SessionLocal
from app.engines import get_engine, list_engines, get_default_engine
from app.llm.health import provider_ref, snapshot as llm_health_snapshot
from app.security import set_db_tokens
from app.ui_prefs import normalize_ui, public_ui

SETTINGS_ID = "global"
LLM_MODES = {"single", "pool"}
LLM_PROTOCOLS = {"auto", "openai_chat", "anthropic_messages"}

_cache: dict[str, Any] = {"llm": {}, "fofa": {}, "engines": {}, "defaults": {}, "ui": {}, "auth": {}}


# 统一脱敏占位：不再泄露密钥首尾字符，避免降低离线爆破成本。
_MASK_PLACEHOLDER = "••••••••"


def normalize_llm_mode(value: Any) -> str:
    mode = str(value or "single").strip().lower()
    return mode if mode in LLM_MODES else "single"


def normalize_llm_protocol(value: Any) -> str:
    protocol = str(value or "auto").strip().lower()
    aliases = {
        "detect": "auto",
        "openai": "openai_chat",
        "chat": "openai_chat",
        "completions": "openai_chat",
        "messages": "anthropic_messages",
        "anthropic": "anthropic_messages",
    }
    protocol = aliases.get(protocol, protocol)
    return protocol if protocol in LLM_PROTOCOLS else "auto"


def _normalize_llm_base_url(value: Any) -> str:
    raw = str(value or "").strip().rstrip("/")
    if not raw:
        return ""
    parts = urlsplit(raw)
    if not parts.scheme or not parts.netloc:
        return raw
    return urlunsplit((
        parts.scheme.lower(),
        parts.netloc.lower(),
        parts.path.rstrip("/"),
        parts.query,
        parts.fragment,
    ))


def _llm_identity(base_url: Any, protocol: Any) -> tuple[str, str]:
    return _normalize_llm_base_url(base_url), normalize_llm_protocol(protocol)


def _json_list(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, list):
        return [dict(item) for item in value if isinstance(item, dict)]
    raw = str(value or "").strip()
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return []
    return [dict(item) for item in data if isinstance(item, dict)] if isinstance(data, list) else []


def secret_ref(value: str) -> str:
    secret = str(value or "").strip()
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()[:16] if secret else ""


def _provider_enabled(value: Any) -> bool:
    return not (
        value is False
        or str(value).strip().lower() in {"0", "false", "no", "off", "disabled"}
    )


def _normalize_model_list(value: Any) -> list[str]:
    """把 models 配置归一成去重、去空的模型名列表（支持 JSON 数组 / 逗号分隔 / 单个字符串）。"""
    if isinstance(value, list):
        raw = value
    else:
        text = str(value or "").strip()
        if not text:
            return []
        try:
            data = json.loads(text)
        except (TypeError, ValueError):
            data = [part.strip() for part in text.split(",") if part.strip()]
        raw = data if isinstance(data, list) else [data]
    seen: list[str] = []
    for item in raw:
        name = str(item or "").strip()
        if name and name not in seen:
            seen.append(name)
    return seen


def _clean_llm_providers(items: Any) -> list[dict[str, Any]]:
    providers: list[dict[str, Any]] = []
    for index, item in enumerate(_json_list(items)):
        base_url = str(item.get("base_url") or item.get("base") or "").strip()
        api_key = str(item.get("api_key") or item.get("key") or "").strip()
        model = str(item.get("model") or "").strip()
        if not (base_url and api_key and model):
            continue
        try:
            temperature = float(item.get("temperature", 0.3))
        except (TypeError, ValueError):
            temperature = 0.3
        try:
            weight = int(item.get("weight", 1))
        except (TypeError, ValueError):
            weight = 1
        providers.append({
            "name": str(item.get("name") or f"llm-{index + 1}").strip(),
            "base_url": base_url,
            "api_key": api_key,
            "model": model,
            "protocol": normalize_llm_protocol(item.get("protocol")),
            "temperature": max(0.0, min(temperature, 2.0)),
            "weight": max(1, min(weight, 100)),
            "enabled": _provider_enabled(item.get("enabled", True)),
        })
    return providers


def _preserve_provider_keys(
    items: Any,
    old_providers: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in _json_list(items):
        row = dict(item)
        supplied = str(row.get("api_key") or row.get("key") or "").strip()
        if not supplied or is_masked_secret(supplied):
            ref = str(row.get("key_ref") or row.get("api_key_ref") or "").strip()
            identity = _llm_identity(row.get("base_url"), row.get("protocol"))
            name = str(row.get("name") or "").strip()
            old_key = ""
            for old in old_providers:
                candidate = str(old.get("api_key") or "").strip()
                if not candidate or _llm_identity(old.get("base_url"), old.get("protocol")) != identity:
                    continue
                if ref and secret_ref(candidate) != ref:
                    continue
                if not ref and str(old.get("name") or "").strip() != name:
                    continue
                old_key = candidate
                break
            if old_key:
                row["api_key"] = old_key
        out.append(row)
    return out


def _public_llm_provider(item: dict[str, Any]) -> dict[str, Any]:
    api_key = str(item.get("api_key") or "").strip()
    health_ref = provider_ref(
        item.get("base_url", ""), item.get("model", ""), api_key, item.get("protocol", "auto")
    )
    return {
        **{key: value for key, value in item.items() if key != "api_key"},
        "api_key": "",
        "api_key_set": bool(api_key),
        "api_key_masked": mask_secret(api_key),
        "key_ref": secret_ref(api_key),
        "health_ref": health_ref,
        "health": llm_health_snapshot().get(health_ref, {}),
    }


def mask_secret(value: str) -> str:
    v = str(value or "").strip()
    if not v:
        return ""
    return _MASK_PLACEHOLDER


def is_masked_secret(value: str) -> bool:
    """判断传入值是否为前端回显的脱敏占位（应视为"未修改"，不可回写覆盖真实密钥）。"""
    v = str(value or "").strip()
    if not v:
        return False
    return set(v) <= {"*", "•", "·", "●", "…", ".", "○", "◦"}


def _env_llm() -> dict[str, Any]:
    providers = _clean_llm_providers(os.environ.get("LLM_PROVIDERS_JSON", ""))
    configured_mode = os.environ.get("LLM_PROVIDER_MODE", "").strip()
    return {
        "mode": normalize_llm_mode(configured_mode or ("pool" if providers else "single")),
        "base_url": os.environ.get("LLM_BASE_URL", "https://api.deepseek.com/v1"),
        "api_key": os.environ.get("LLM_API_KEY", ""),
        "model": os.environ.get("LLM_MODEL", "deepseek-chat"),
        "models": _normalize_model_list(os.environ.get("LLM_MODELS_JSON", "")),
        "temperature": float(os.environ.get("LLM_TEMPERATURE", "0.3")),
        "protocol": normalize_llm_protocol(os.environ.get("LLM_PROTOCOL", "auto")),
        "providers": providers,
    }


def _env_fofa() -> dict[str, Any]:
    """FOFA 配置。支持多账号：FOFA_KEY 主号 + FOFA_KEY_BACKUP / FOFA_KEY_BACKUP2 备用，
    逗号拼接后由 FofaEngine 自动切换（限流/账号错误时换下一个）。"""
    keys = [k for k in (
        os.environ.get("FOFA_KEY", ""),
        os.environ.get("FOFA_KEY_BACKUP", ""),
        os.environ.get("FOFA_KEY_BACKUP2", ""),
    ) if k.strip()]
    return {
        "key": ",".join(keys),
        "base_url": os.environ.get("FOFA_BASE_URL") or "https://fofa.info",
        "max_pages": 20,
        "page_size": 100,
        "default_intent_mode": "",
    }


def _env_engines() -> dict[str, Any]:
    """从环境变量读取所有已注册引擎的 API Key 和 base_url。
    约定环境变量名为 {ENGINE_ENV_KEY}_KEY 和 {ENGINE_ENV_KEY}_BASE_URL。
    """
    result: dict[str, dict[str, str]] = {}
    for eng in list_engines():
        name = eng["name"]
        env_key = name.upper()
        key = os.environ.get(f"{env_key}_KEY", "")
        base_url = os.environ.get(f"{env_key}_BASE_URL", "")
        # FOFA 多账号：主号 + BACKUP + BACKUP2 独立字段，引擎内按逗号拆分自动切换
        if name == "fofa":
            result.setdefault(name, {})
            if key:
                result[name]["key"] = key
            for db_key, env_var in (("key_backup", "FOFA_KEY_BACKUP"), ("key_backup2", "FOFA_KEY_BACKUP2")):
                extra = os.environ.get(env_var, "").strip()
                if extra:
                    result[name][db_key] = extra
            if base_url:
                result[name]["base_url"] = base_url
            continue
        if key:
            result.setdefault(name, {})["key"] = key
        if base_url:
            result.setdefault(name, {})["base_url"] = base_url
    # 兼容旧 FOFA_KEY / FOFA_BASE_URL
    if "fofa" not in result:
        fofa_key = os.environ.get("FOFA_KEY", "")
        fofa_base = os.environ.get("FOFA_BASE_URL", "")
        if fofa_key:
            result["fofa"] = {"key": fofa_key}
            if fofa_base:
                result["fofa"]["base_url"] = fofa_base
    return result


def _env_defaults() -> dict[str, Any]:
    return {
        "concurrency": 3,
        "deepen_cap": 2,
        "skip_score_threshold": float(os.environ.get("SKIP_SCORE_THRESHOLD", "-10")),
        "worker_prompt_version": normalize_worker_prompt_version(os.environ.get("WORKER_PROMPT_VERSION", "legacy")),
        "engine": os.environ.get("SEARCH_ENGINE", get_default_engine()),
    }


def _env_auth() -> dict[str, Any]:
    """环境变量令牌（DB 未设置时的兜底来源）。"""
    return {
        "full_token": os.environ.get("RIDDLE_API_TOKEN", "").strip(),
        "read_token": os.environ.get("RIDDLE_READ_TOKEN", "").strip(),
        "observer_token": os.environ.get("RIDDLE_OBSERVER_TOKEN", "").strip(),
    }


def _merge_section(stored: dict, env: dict) -> dict[str, Any]:
    out = dict(env)
    for k, v in (stored or {}).items():
        if v is not None and v != "":
            out[k] = v
    return out


def effective_settings() -> dict[str, Any]:
    """合并 env + DB 缓存的有效配置（含明文密钥，仅服务端内部使用）。"""
    stored_llm = _cache.get("llm") or {}
    env_llm = _env_llm()
    llm = _merge_section(stored_llm, env_llm)
    if (
        not str(stored_llm.get("api_key") or "").strip()
        and any(str(stored_llm.get(key) or "").strip() for key in ("base_url", "protocol"))
        and _llm_identity(llm.get("base_url"), llm.get("protocol"))
        != _llm_identity(env_llm.get("base_url"), env_llm.get("protocol"))
    ):
        llm["api_key"] = ""
    if not str(stored_llm.get("mode") or os.environ.get("LLM_PROVIDER_MODE") or "").strip():
        llm["mode"] = "pool" if _clean_llm_providers(llm.get("providers")) else "single"
    else:
        llm["mode"] = normalize_llm_mode(llm.get("mode"))
    llm["protocol"] = normalize_llm_protocol(llm.get("protocol"))
    return {
        "llm": llm,
        "fofa": _merge_section(_cache.get("fofa"), _env_fofa()),
        "engines": _merge_section(_cache.get("engines"), _env_engines()),
        "defaults": _merge_section(_cache.get("defaults"), _env_defaults()),
        "auth": _merge_section(_cache.get("auth"), _env_auth()),
        "ui": normalize_ui(_cache.get("ui")),
    }


def _llm_config_from_provider(item: dict[str, Any], default_temperature: float) -> LLMConfig:
    return LLMConfig(
        base_url=str(item.get("base_url") or "").strip(),
        api_key=str(item.get("api_key") or "").strip(),
        model=str(item.get("model") or "").strip(),
        temperature=float(item.get("temperature", default_temperature)),
        protocol=normalize_llm_protocol(item.get("protocol")),
        weight=max(1, min(int(item.get("weight") or 1), 100)),
        enabled=_provider_enabled(item.get("enabled", True)),
        name=str(item.get("name") or "").strip()[:120],
    )


def _apply_role_routing(
    configs: list[LLMConfig], task: Task | None = None, role: str | None = None
) -> list[LLMConfig]:
    """根据融合层 role_router 为指定角色优先选路，并保留原有配置作 failover 灾备。"""
    if not role or not configs:
        return configs
    try:
        from app.fusion.config import load_config as load_fusion_config
        from app.fusion.role_router import resolve_role_model

        fcfg = load_fusion_config()
        if not fcfg.role_routing_enabled:
            return configs
        mc = (task.model_config_json or {}) if task else {}
        raw_overrides = mc.get("role_models")
        overrides = raw_overrides if isinstance(raw_overrides, dict) else None
        target_model = resolve_role_model(role, overrides=overrides)
        if not target_model:
            return configs
    except Exception:
        return configs

    top_weight = max((c.weight for c in configs), default=1) + 10
    matched = [c for c in configs if c.model == target_model]
    others = [c for c in configs if c.model != target_model]
    if matched:
        lead = matched[0].model_copy(update={"weight": top_weight, "enabled": True})
        return [lead, *matched[1:], *others]
    lead = configs[0].model_copy(update={"model": target_model, "weight": top_weight, "enabled": True})
    return [lead, *configs]


def resolve_llm_providers(
    task: Task | None = None, role: str | None = None
) -> list[LLMConfig]:
    eff = effective_settings()["llm"]
    mc = (task.model_config_json or {}) if task else {}
    inherit_setting = mc.get("inherit_global")
    inherit_global = inherit_setting is True
    if inherit_global:
        mc = {"inherit_global": True, "prompt_version": mc.get("prompt_version"), "role_models": mc.get("role_models")}
    task_providers = _clean_llm_providers(
        mc.get("providers") or mc.get("providers_json") or []
    )
    if task_providers:
        configs = [
            _llm_config_from_provider(item, float(eff["temperature"]))
            for item in task_providers
            if item.get("enabled", True)
        ]
        return _apply_role_routing(configs, task, role)

    task_has_single_override = any(
        str(mc.get(key) or "").strip()
        for key in ("base_url", "api_key", "model", "protocol")
    )
    implicit_global = inherit_setting is None and not task_has_single_override
    if (inherit_global or implicit_global) and normalize_llm_mode(eff.get("mode")) == "pool":
        providers = _clean_llm_providers(eff.get("providers") or [])
        configs = [
            _llm_config_from_provider(item, float(eff["temperature"]))
            for item in providers
            if item.get("enabled", True)
        ]
        return _apply_role_routing(configs, task, role)

    base_url = mc.get("base_url") or eff["base_url"]
    model = mc.get("model") or eff["model"]
    protocol = normalize_llm_protocol(mc.get("protocol") or eff.get("protocol"))
    api_key = str(mc.get("api_key") or "").strip()
    if not api_key:
        api_key = resolve_llm_key_for_identity(base_url, model, protocol)
    if not api_key:
        return []
    temperature = float(mc.get("temperature") or eff["temperature"])
    # 单端点多模型灾备：models = 主模型 + 灾备模型，展开成「同供应商多模型池」。
    # 主模型 weight 高优先，其余 weight 低作灾备；运行时 failover 自动顶替。
    # 灾备列表里若混入主模型名则剔除，避免池里出现重复模型。
    raw_models = _normalize_model_list(mc.get("models") or eff.get("models") or [])
    models = [model] + [m for m in raw_models if m and m != model]
    configs = []
    for index, m in enumerate(models):
        configs.append(LLMConfig(
            base_url=base_url,
            api_key=api_key,
            model=m,
            temperature=temperature,
            protocol=protocol,
            weight=10 if index == 0 else 1,
            enabled=True,
            name="主通道 (Primary)" if index == 0 else f"灾备模型 {m}",
        ))
    return _apply_role_routing(configs, task, role)


def resolve_llm_runtime_mode(task: Task | None = None) -> str:
    if task is None:
        return normalize_llm_mode(effective_settings()["llm"].get("mode"))
    mc = dict(task.model_config_json or {})
    if mc.get("inherit_global") is False or mc.get("providers") or mc.get("providers_json"):
        return "pool" if mc.get("providers") or mc.get("providers_json") else "single"
    if mc.get("inherit_global") is True or not any(
        str(mc.get(key) or "").strip()
        for key in ("base_url", "api_key", "model", "protocol")
    ):
        return normalize_llm_mode(effective_settings()["llm"].get("mode"))
    return "single"


def resolve_llm_config(task: Task | None = None, role: str | None = None) -> LLMConfig:
    providers = resolve_llm_providers(task, role=role)
    if providers:
        return providers[0]
    eff = effective_settings()["llm"]
    return LLMConfig(
        base_url=eff["base_url"],
        api_key="",
        model=eff["model"],
        temperature=float(eff["temperature"]),
        protocol=normalize_llm_protocol(eff.get("protocol")),
    )


# ── 引擎相关解析函数 ──────────────────────────────────────────

def resolve_engine_name(task: Task | None = None) -> str:
    """获取任务使用的搜索引擎名称。"""
    if task and task.engine:
        return task.engine
    eff = effective_settings()["defaults"]
    return str(eff.get("engine") or get_default_engine())


def resolve_engine_key(engine_name: str, task: Task | None = None) -> str:
    """获取指定引擎的 API Key（任务级 > DB缓存 > 环境变量）。

    FOFA 引擎额外兼容旧版 fofa section（key 保存在 row.fofa 而非 row.engines）。
    """
    eff = effective_settings()
    # 任务级 fofa_config 兼容旧版
    if engine_name == "fofa" and task:
        cfg = task.fofa_config or {}
        if cfg.get("key"):
            return str(cfg["key"])
    eng_cfg = eff.get("engines", {}).get(engine_name, {})
    key = str(eng_cfg.get("key") or "")
    # FOFA 兼容旧版 fofa section
    if not key and engine_name == "fofa":
        key = str(eff.get("fofa", {}).get("key") or "")
    # FOFA 多账号：DB 缓存只存了主号时，把 DB 的 backup/backup2 拼上；
    # DB 未配 backup 时用环境变量 FOFA_KEY_BACKUP / FOFA_KEY_BACKUP2 兜底（去重），
    # 引擎内按逗号拆分自动切换
    if engine_name == "fofa" and key:
        existing = {k.strip() for k in key.split(",") if k.strip()}
        for db_key, env_var in (("key_backup", "FOFA_KEY_BACKUP"), ("key_backup2", "FOFA_KEY_BACKUP2")):
            extra = str(eng_cfg.get(db_key) or "").strip()
            if extra and extra not in existing:
                key = f"{key},{extra}"
                existing.add(extra)
            elif not extra:
                env_extra = os.environ.get(env_var, "").strip()
                if env_extra and env_extra not in existing:
                    key = f"{key},{env_extra}"
                    existing.add(env_extra)
    return key


def resolve_engine_base_url(engine_name: str, task: Task | None = None) -> str:
    """获取指定引擎的 base_url。

    FOFA 引擎额外兼容旧版 fofa section。
    """
    engine = get_engine(engine_name)
    default = engine.get_default_base_url() if engine else ""
    eff = effective_settings()
    # 任务级 fofa_config 兼容旧版
    if engine_name == "fofa" and task:
        cfg = task.fofa_config or {}
        if cfg.get("base_url"):
            return str(cfg["base_url"])
    eng_cfg = eff.get("engines", {}).get(engine_name, {})
    base = str(eng_cfg.get("base_url") or "")
    # FOFA 兼容旧版 fofa section
    if not base and engine_name == "fofa":
        base = str(eff.get("fofa", {}).get("base_url") or "")
    return base or default


def resolve_engine_config(task: Task | None = None) -> dict[str, Any]:
    """解析任务使用的引擎完整配置。"""
    engine_name = resolve_engine_name(task)
    # 兼容旧版 fofa_config 分页设置；全局分页/意图默认仍存在 settings.fofa 段
    cfg = (task.fofa_config or {}) if task else {}
    eff = effective_settings()
    eng_cfg = (eff.get("engines") or {}).get(engine_name, {}) or {}
    fofa = eff.get("fofa") or {}
    return {
        "engine": engine_name,
        "key": resolve_engine_key(engine_name, task),
        "base_url": resolve_engine_base_url(engine_name, task),
        "max_pages": int(cfg.get("max_pages") or eng_cfg.get("max_pages") or fofa.get("max_pages") or 20),
        "page_size": int(cfg.get("page_size") or eng_cfg.get("page_size") or fofa.get("page_size") or 100),
        "intent_mode": str(cfg.get("intent_mode") or fofa.get("default_intent_mode") or ""),
    }


# ── 旧版兼容 ──────────────────────────────────────────────────

def resolve_fofa_key(task: Task | None = None) -> str:
    """兼容旧版：等价于 resolve_engine_key('fofa', task)。"""
    return resolve_engine_key("fofa", task)


def resolve_fofa_base_url(task: Task | None = None) -> str:
    """兼容旧版：等价于 resolve_engine_base_url('fofa', task)。"""
    return resolve_engine_base_url("fofa", task)


# ── 其他 ──────────────────────────────────────────────────────

def resolve_skip_score_threshold() -> float:
    return float(effective_settings()["defaults"].get("skip_score_threshold", -10))


def resolve_worker_prompt_version(task: Task | None = None) -> str:
    mc = (task.model_config_json or {}) if task else {}
    if mc.get("prompt_version"):
        return normalize_worker_prompt_version(mc.get("prompt_version"))
    return normalize_worker_prompt_version(effective_settings()["defaults"].get("worker_prompt_version"))


def public_settings_view() -> dict[str, Any]:
    """API 返回：密钥脱敏。"""
    eff = effective_settings()
    llm = eff["llm"]
    fofa = eff["fofa"]
    engines = eff.get("engines", {})
    defaults = eff["defaults"]
    auth = eff.get("auth", {})
    llm_providers = _clean_llm_providers(llm.get("providers") or [])
    llm_mode = normalize_llm_mode(llm.get("mode"))
    single_key = resolve_llm_key_for_identity(
        llm.get("base_url", ""), llm.get("model", ""), llm.get("protocol", "auto")
    )
    single_health_ref = provider_ref(
        llm.get("base_url", ""), llm.get("model", ""), single_key, llm.get("protocol", "auto")
    )
    llm_health = llm_health_snapshot()

    # 构建引擎列表视图
    # FOFA 引擎需额外合并 fofa section 的 key/base_url（旧版兼容）
    engines_view = {}
    for eng in list_engines():
        name = eng["name"]
        ecfg = engines.get(name, {})
        key = ecfg.get("key", "")
        base_url = ecfg.get("base_url", "")
        if name == "fofa":
            if not key:
                key = fofa.get("key", "")
            if not base_url:
                base_url = fofa.get("base_url", "")
        engines_view[name] = {
            "display_name": eng["display_name"],
            "key": mask_secret(key),
            "key_set": bool(key),
            "key_backup": mask_secret(ecfg.get("key_backup", "")),
            "key_backup_set": bool(ecfg.get("key_backup")),
            "key_backup2": mask_secret(ecfg.get("key_backup2", "")),
            "key_backup2_set": bool(ecfg.get("key_backup2")),
            "base_url": base_url or "",
        }

    from app.fusion import config as fusion_config
    return {
        "llm": {
            "mode": llm_mode,
            "base_url": llm["base_url"],
            "model": llm["model"],
            "models": _normalize_model_list(llm.get("models") or [llm.get("model")]),
            "temperature": llm["temperature"],
            "protocol": normalize_llm_protocol(llm.get("protocol")),
            "api_key": mask_secret(single_key),
            "api_key_set": bool(single_key),
            "key_ref": secret_ref(single_key),
            "health_ref": single_health_ref,
            "health": llm_health.get(single_health_ref, {}),
            "provider_count": len(llm_providers),
            "providers": [_public_llm_provider(item) for item in llm_providers],
        },
        "fofa": {
            "base_url": fofa.get("base_url") or "https://fofa.info",
            "max_pages": int(fofa.get("max_pages") or 20),
            "page_size": int(fofa.get("page_size") or 100),
            "default_intent_mode": fofa.get("default_intent_mode") or "",
            "key": mask_secret(fofa.get("key") or ""),
            "key_set": bool(fofa.get("key")),
        },
        "engines": engines_view,
        "defaults": {
            "concurrency": int(defaults.get("concurrency") or 3),
            "deepen_cap": clamp_deepen_cap(defaults.get("deepen_cap")),
            "skip_score_threshold": float(defaults.get("skip_score_threshold", -10)),
            "worker_prompt_version": normalize_worker_prompt_version(defaults.get("worker_prompt_version")),
            "engine": defaults.get("engine", get_default_engine()),
            "fusion": fusion_config.public_config(),
        },
        "available_engines": list_engines(),
        "auth": {
            "full_token": mask_secret(auth.get("full_token")),
            "full_token_set": bool(auth.get("full_token")),
            "read_token": mask_secret(auth.get("read_token")),
            "read_token_set": bool(auth.get("read_token")),
            "observer_token": mask_secret(auth.get("observer_token")),
            "observer_token_set": bool(auth.get("observer_token")),
            "env_full": bool(os.environ.get("RIDDLE_API_TOKEN", "").strip()),
            "env_read": bool(os.environ.get("RIDDLE_READ_TOKEN", "").strip()),
            "env_observer": bool(os.environ.get("RIDDLE_OBSERVER_TOKEN", "").strip()),
            "totp_enabled": bool(auth.get("totp_enabled")) and bool(auth.get("totp_secret")),
            "totp_secret_set": bool(auth.get("totp_secret")),
        },
        "ui": public_ui(eff.get("ui")),
        "updated_at": _cache.get("updated_at"),
    }


async def refresh_cache(session: AsyncSession) -> SystemSettings:
    global _cache
    row = await session.get(SystemSettings, SETTINGS_ID)
    if row is None:
        row = SystemSettings(id=SETTINGS_ID)
        session.add(row)
        await session.commit()
        await session.refresh(row)
    _cache = {
        "llm": dict(row.llm or {}),
        "fofa": dict(row.fofa or {}),
        "engines": dict(row.engines or {}),
        "defaults": dict(row.defaults or {}),
        "ui": dict(row.ui or {}),
        "auth": dict(row.auth or {}),
        "updated_at": to_cst_iso(row.updated_at),
    }
    # 同步 DB 令牌到 security.py（优先于环境变量），保证设置页修改即时生效
    set_db_tokens(
        full=_cache["auth"].get("full_token", ""),
        read=_cache["auth"].get("read_token", ""),
        observer=_cache["auth"].get("observer_token", ""),
    )
    return row


async def init_settings_cache() -> None:
    async with SessionLocal() as session:
        await refresh_cache(session)


def export_settings() -> dict[str, Any]:
    """导出完整配置（含明文密钥），供管理员备份/迁移。"""
    eff = effective_settings()
    llm = eff["llm"]
    fofa = eff["fofa"] or {}
    return {
        "version": 1,
        "exported_at": _cache.get("updated_at"),
        "llm": {
            "mode": normalize_llm_mode(llm.get("mode")),
            "base_url": llm.get("base_url") or "",
            "model": llm.get("model") or "",
            "models": _normalize_model_list(llm.get("models") or [llm.get("model")]),
            "protocol": normalize_llm_protocol(llm.get("protocol")),
            "temperature": llm.get("temperature", 0.3),
            "api_key": llm.get("api_key") or "",
            "providers": _clean_llm_providers(llm.get("providers") or []),
        },
        "fofa": {
            "key": fofa.get("key") or "",
            "base_url": fofa.get("base_url") or "",
            "max_pages": int(fofa.get("max_pages") or 20),
            "page_size": int(fofa.get("page_size") or 100),
            "default_intent_mode": fofa.get("default_intent_mode") or "",
        },
        "engines": eff["engines"] or {},
        "defaults": eff["defaults"] or {},
        # 访问令牌属于部署环境而非模型配置，不随导出走：否则拿到导出文件/只读令牌
        # 的任何人都等于拿到 full_token 本体。换机部署请在目标机重新配置令牌。
        "ui": eff["ui"] or {},
    }


async def update_settings(session: AsyncSession, payload: dict[str, Any]) -> dict[str, Any]:
    row = await session.get(SystemSettings, SETTINGS_ID)
    if row is None:
        row = SystemSettings(id=SETTINGS_ID)
        session.add(row)
    if "llm" in payload and payload["llm"]:
        llm = dict(row.llm or {})
        current_llm = effective_settings()["llm"]
        llm_update = dict(payload["llm"])
        old_llm_providers = _clean_llm_providers(current_llm.get("providers") or [])
        supplied_key = str(llm_update.get("api_key") or "").strip()
        has_new_key = bool(supplied_key and not is_masked_secret(supplied_key))
        next_identity = _llm_identity(
            llm_update.get("base_url") or current_llm.get("base_url"),
            llm_update.get("protocol") or current_llm.get("protocol"),
        )
        current_identity = _llm_identity(
            current_llm.get("base_url"), current_llm.get("protocol")
        )
        if next_identity != current_identity and not has_new_key:
            llm.pop("api_key", None)
        if has_new_key:
            llm.setdefault("base_url", current_llm.get("base_url", ""))
            llm.setdefault("protocol", normalize_llm_protocol(current_llm.get("protocol")))
        for k, v in llm_update.items():
            if k == "api_key":
                if not str(v or "").strip() or is_masked_secret(v):
                    continue
            if k == "providers":
                preserved = _preserve_provider_keys(v or [], old_llm_providers)
                llm["providers"] = _clean_llm_providers(preserved)
                continue
            if k == "models":
                llm["models"] = _normalize_model_list(v)
                continue
            if k == "mode":
                llm["mode"] = normalize_llm_mode(v)
                continue
            if k == "protocol":
                llm["protocol"] = normalize_llm_protocol(v)
                continue
            if v is not None:
                llm[k] = v
        row.llm = llm

    if "fofa" in payload and payload["fofa"]:
        fofa = dict(row.fofa or {})
        for k, v in payload["fofa"].items():
            if k == "key":
                if not str(v or "").strip() or is_masked_secret(v):
                    continue
            if v is not None:
                fofa[k] = v
        row.fofa = fofa
        # 同步 FOFA key/base_url 到 engines.fofa（多引擎统一路径）
        if fofa.get("key") or fofa.get("base_url"):
            engines = dict(row.engines or {})
            eng_fofa = dict(engines.get("fofa", {}))
            if fofa.get("key"):
                eng_fofa["key"] = fofa["key"]
            if fofa.get("base_url"):
                eng_fofa["base_url"] = fofa["base_url"]
            engines["fofa"] = eng_fofa
            row.engines = engines

    # 多引擎配置
    if "engines" in payload and payload["engines"]:
        engines = dict(row.engines or {})
        for eng_name, eng_cfg in payload["engines"].items():
            if not isinstance(eng_cfg, dict):
                continue
            current = dict(engines.get(eng_name, {}))
            for k, v in eng_cfg.items():
                if k in ("key", "key_backup", "key_backup2"):
                    if not str(v or "").strip() or is_masked_secret(v):
                        continue
                if v is not None:
                    current[k] = v
            if current:
                engines[eng_name] = current
        row.engines = engines

    if "defaults" in payload and payload["defaults"]:
        defaults = dict(row.defaults or {})
        for k, v in payload["defaults"].items():
            if v is None:
                continue
            if k == "concurrency":
                try:
                    defaults[k] = max(1, min(int(v), 32))
                except (TypeError, ValueError):
                    continue
            elif k == "deepen_cap":
                defaults[k] = clamp_deepen_cap(v)
            elif k == "fusion" and isinstance(v, dict):
                from app.fusion import config as fusion_config
                old_fusion = defaults.get("fusion") if isinstance(defaults.get("fusion"), dict) else {}
                patch = fusion_config.writable_patch(v, old_fusion)
                if patch:
                    defaults["fusion"] = {**old_fusion, **patch}
            else:
                defaults[k] = v
        row.defaults = defaults

    if "auth" in payload and payload["auth"] is not None:
        auth = dict(row.auth or {})
        incoming = dict(payload["auth"] or {})
        for k, v in incoming.items():
            if k not in ("full_token", "read_token", "observer_token"):
                continue
            val = str(v or "").strip()
            if is_masked_secret(val):
                continue  # 前端回显的脱敏占位，保持原值
            if val:
                auth[k] = val
            else:
                auth.pop(k, None)  # 空串 = 清除该令牌
        row.auth = auth

    if "ui" in payload and payload["ui"] is not None:
        current = dict(row.ui or {})
        incoming = dict(payload["ui"] or {})
        merged = {**current, **incoming, "saved": True}
        row.ui = normalize_ui(merged, saved=True)

    await session.commit()
    await session.refresh(row)
    await refresh_cache(session)
    return public_settings_view()


def llm_client_for_task(
    task: Task | None = None,
    on_provider_failure=None,
    on_provider_selected=None,
    role: str | None = None,
):
    """返回 LLMClient；无 key 时抛 RuntimeError（与旧行为一致）。"""
    from app.llm.client import LLMClient

    providers = resolve_llm_providers(task, role=role)
    # 单端点多模型灾备：providers>1 时按池模式调度，失败自动切到同供应商其它模型。
    pool_mode = resolve_llm_runtime_mode(task) == "pool" or len(providers) > 1
    return LLMClient(
        providers=providers,
        pool_mode=pool_mode,
        usage_key=task.id if task else None,
        on_provider_failure=on_provider_failure,
        on_provider_selected=on_provider_selected,
    )


def llm_client_for_task_optional(
    task: Task | None = None,
    on_provider_failure=None,
    on_provider_selected=None,
    role: str | None = None,
):
    """有 key 则返回 LLMClient，否则 None（collector 降级）。"""
    from app.llm.client import LLMClient

    providers = resolve_llm_providers(task, role=role)
    if not providers:
        return None
    try:
        return LLMClient(
            providers=providers,
            pool_mode=resolve_llm_runtime_mode(task) == "pool" or len(providers) > 1,
            usage_key=task.id if task else None,
            on_provider_failure=on_provider_failure,
            on_provider_selected=on_provider_selected,
        )
    except Exception:
        return None


def _llm_key_candidates() -> list[tuple[str, str, str, str]]:
    llm = effective_settings()["llm"]
    env_llm = _env_llm()
    rows = [{
        "base_url": llm.get("base_url", ""),
        "api_key": llm.get("api_key", ""),
        "model": llm.get("model", ""),
        "protocol": llm.get("protocol", "auto"),
    }, *_clean_llm_providers(llm.get("providers") or []), {
        "base_url": env_llm.get("base_url", ""),
        "api_key": env_llm.get("api_key", ""),
        "model": env_llm.get("model", ""),
        "protocol": env_llm.get("protocol", "auto"),
    }, *_clean_llm_providers(env_llm.get("providers") or [])]
    return [
        (
            str(row.get("base_url") or ""),
            str(row.get("model") or ""),
            normalize_llm_protocol(row.get("protocol")),
            str(row.get("api_key") or "").strip(),
        )
        for row in rows
        if str(row.get("api_key") or "").strip()
    ]


def resolve_llm_key_for_identity(
    base_url: str | None,
    model: str | None = None,
    protocol: str | None = None,
) -> str:
    identity = _llm_identity(base_url, protocol)
    if not all(identity):
        return ""
    for candidate_base, _candidate_model, candidate_protocol, key in _llm_key_candidates():
        if _llm_identity(candidate_base, candidate_protocol) == identity:
            return key
    return ""


def resolve_llm_key_ref(
    key_ref: str | None,
    base_url: str | None = None,
    model: str | None = None,
    protocol: str | None = None,
) -> str:
    ref = str(key_ref or "").strip()
    identity = _llm_identity(base_url, protocol)
    if not ref or not all(identity):
        return ""
    for candidate_base, _candidate_model, candidate_protocol, key in _llm_key_candidates():
        if (
            _llm_identity(candidate_base, candidate_protocol) == identity
            and secret_ref(key) == ref
        ):
            return key
    return ""


async def list_available_models(
    base_url: str | None = None,
    api_key: str | None = None,
    protocol: str | None = None,
    key_ref: str | None = None,
    model: str | None = None,
) -> dict[str, Any]:
    """拉取模型商可用模型列表（OpenAI 兼容 GET /models）。"""
    import httpx

    eff = effective_settings()["llm"]
    resolved = resolve_llm_providers()
    fallback = resolved[0] if resolved else resolve_llm_config()
    base = (base_url or fallback.base_url or eff["base_url"] or "").strip().rstrip("/")
    resolved_protocol = normalize_llm_protocol(protocol or fallback.protocol or eff.get("protocol"))
    resolved_model = str(model or fallback.model or eff.get("model") or "").strip()
    key = str(api_key or "").strip()
    if not key or is_masked_secret(key):
        key = resolve_llm_key_ref(
            key_ref, base, resolved_model, resolved_protocol
        ) or resolve_llm_key_for_identity(base, resolved_model, resolved_protocol)
    if not base:
        return {"ok": False, "error": "未配置模型 base_url", "models": []}
    if not key:
        return {"ok": False, "error": "未配置 API Key，无法拉取模型列表", "models": []}
    from app.llm.client import llm_models_url
    url = llm_models_url(base)
    from app.tools.netguard import SsrfBlocked, pinned_outbound_request

    # 解析并绑定 IP：连接目标 = 校验通过的 IP，堵 DNS rebinding（key 在 Authorization 里）
    try:
        pinned = pinned_outbound_request(url)
    except SsrfBlocked as e:
        return {"ok": False, "error": f"base_url 不被允许：{e}", "models": []}
    headers = {"Authorization": f"Bearer {key}"}
    if resolved_protocol == "anthropic_messages":
        headers.update({
            "x-api-key": key,
            "anthropic-version": "2023-06-01",
        })
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.request(
                "GET", pinned["url"],
                headers={**headers, **pinned["headers"]},
                extensions=pinned["extensions"],
            )
        if resp.status_code != 200:
            return {"ok": False, "error": f"模型商返回 {resp.status_code}", "models": []}
        data = resp.json()
    except Exception as e:
        return {"ok": False, "error": f"拉取模型列表失败：{type(e).__name__}", "models": []}
    items = data.get("data") or data.get("models") or []
    models: list[str] = []
    for it in items:
        mid = it.get("id") if isinstance(it, dict) else str(it)
        if mid and mid not in models:
            models.append(mid)
    models.sort()
    return {"ok": True, "error": "", "models": models}
