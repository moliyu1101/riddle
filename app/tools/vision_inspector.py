"""多模态视觉取证分析工具（Multimodal Visual Evidence Inspector）。

用途（严格限定于合规防御与页面取证分析）：
1. 分析浏览器抓取快照（`capture_evidence` / `browser_action` 截图）、系统报错界面、管理后台布局与架构拓扑图；
2. 纯 Python 提取 PNG / JPEG / WebP 图像尺寸与格式元数据，编码为标准 Data URI 调用多模态大模型；
3. 安全红线硬约束：内置反滥用拦截器，严禁用于识别、求解或绕过任何图形验证码、滑块/点选验证或反爬人机挑战（CAPTCHA / Turnstile / hCaptcha / reCAPTCHA）。
"""
from __future__ import annotations

import base64
import re
import struct
from pathlib import Path
from typing import Any

MAX_VISION_IMAGE_BYTES = 5 * 1024 * 1024  # 5 MB

# 严禁用于求解或绕过验证码/人机挑战的硬拦截规则
_CAPTCHA_ABUSE_RE = re.compile(
    r"(?:captcha|recaptcha|hcaptcha|turnstile|altcha|geetest|极验"
    r"|验证码.{0,8}(?:识别|内容|是多少|是什么|求解|破解|填|输入|bypass|solve)"
    r"|(?:识别|求解|绕过|读出|破解).{0,8}(?:验证码|滑块|点选|人机验证|human\s*verification))",
    re.I,
)

_ALLOWED_SUFFIXES = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".gif": "image/gif",
}


def inspect_image_metadata(data: bytes) -> dict[str, Any]:
    """纯 Python 解析 PNG / JPEG / GIF / WebP 基础像素宽高与 MIME 类型。"""
    if len(data) >= 24 and data[:8] == b"\x89PNG\r\n\x1a\n":
        w, h = struct.unpack(">II", data[16:24])
        return {"mime": "image/png", "width": int(w), "height": int(h), "size_bytes": len(data)}
    if len(data) >= 10 and data[:6] in (b"GIF87a", b"GIF89a"):
        w, h = struct.unpack("<HH", data[6:10])
        return {"mime": "image/gif", "width": int(w), "height": int(h), "size_bytes": len(data)}
    if len(data) >= 30 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return {"mime": "image/webp", "width": 0, "height": 0, "size_bytes": len(data)}
    if len(data) >= 4 and data[:2] == b"\xff\xd8":
        # 扫描 JPEG SOF0/SOF2 段读取尺寸
        pos = 2
        w, h = 0, 0
        while pos + 9 < len(data):
            if data[pos] != 0xFF:
                pos += 1
                continue
            marker = data[pos + 1]
            if marker in (0xC0, 0xC1, 0xC2):
                h, w = struct.unpack(">HH", data[pos + 5 : pos + 9])
                break
            seg_len = struct.unpack(">H", data[pos + 2 : pos + 4])[0]
            if seg_len < 2:
                break
            pos += 2 + seg_len
        return {"mime": "image/jpeg", "width": int(w), "height": int(h), "size_bytes": len(data)}
    return {"mime": "application/octet-stream", "width": 0, "height": 0, "size_bytes": len(data)}


def check_vision_prompt_compliance(question: str) -> tuple[bool, str]:
    q = (question or "").strip()
    if _CAPTCHA_ABUSE_RE.search(q):
        return (
            False,
            "合规安全策略拦截：多模态视觉工具仅用于分析应用 UI 功能模块、异常报错截图与系统架构图，严禁用于求解、识别或绕过任何验证码/人机验证挑战。",
        )
    return True, ""


def inspect_visual_evidence_sync(
    image_path: str | Path,
    question: str = "请客观概括该页面截图中的核心功能模块、可见接口路径、组件版本或异常报错信息。",
    *,
    allowed_roots: list[Path] | None = None,
    llm_client: Any = None,
) -> dict[str, Any]:
    """对受控目录内的截图/架构图执行合规校验、元数据提取与多模态模型视觉分析。"""
    ok_prompt, block_msg = check_vision_prompt_compliance(question)
    if not ok_prompt:
        return {"ok": False, "blocked": True, "error": block_msg}

    p = Path(image_path).expanduser().resolve()
    if allowed_roots:
        in_allowed = any(
            p == root.resolve() or root.resolve() in p.parents
            for root in allowed_roots
            if root is not None
        )
        if not in_allowed:
            return {"ok": False, "blocked": True, "error": f"路径越界拦截：仅允许读取当前工作目录或存证目录下的图像文件（{p.name}）"}

    if not p.exists() or not p.is_file():
        return {"ok": False, "error": f"图像文件不存在：{image_path}"}

    suffix = p.suffix.lower()
    if suffix not in _ALLOWED_SUFFIXES:
        return {"ok": False, "error": f"不支持的图像扩展名：{suffix}（允许 png/jpg/jpeg/webp/gif）"}

    size = p.stat().st_size
    if size <= 0 or size > MAX_VISION_IMAGE_BYTES:
        return {"ok": False, "error": f"图像文件大小异常或超过 5MB 上限（{size} bytes）"}

    raw = p.read_bytes()
    meta = inspect_image_metadata(raw)
    mime = meta["mime"] if meta["mime"] != "application/octet-stream" else _ALLOWED_SUFFIXES[suffix]
    b64_uri = f"data:{mime};base64,{base64.b64encode(raw).decode('ascii')}"

    system_guard = (
        "你是知蠹（Riddle）安全评估平台的视觉取证分析助手。"
        "请仅客观提取截图中可见的应用模块、导航路由、报错栈、版本号或架构拓扑要素；"
        "若图片为验证码或反爬人机校验挑战，必须直接拒绝识别并说明原因。"
    )

    if llm_client is None:
        try:
            from app.llm.client import LLMClient

            llm_client = LLMClient()
        except Exception as exc:
            return {
                "ok": False,
                "metadata": meta,
                "error": f"未配置可用的多模态大模型客户端：{exc}",
            }

    try:
        msg = llm_client.chat(
            [
                {"role": "system", "content": system_guard},
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": question[:1000]},
                        {"type": "image_url", "image_url": {"url": b64_uri}},
                    ],
                },
            ],
            tools=None,
        )
        analysis = str(getattr(msg, "content", "") or "").strip()
        return {
            "ok": True,
            "filename": p.name,
            "metadata": meta,
            "analysis": analysis,
        }
    except Exception as exc:
        return {
            "ok": False,
            "filename": p.name,
            "metadata": meta,
            "error": f"当前所选模型端点不支持多模态图像输入或调用失败：{exc}",
        }
