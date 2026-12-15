"""C31 i18n 基础回归：ui.locale 白名单规范化与默认值。"""
from __future__ import annotations

from app.ui_prefs import normalize_ui, public_ui


def test_ui_locale_normalization():
    assert normalize_ui({})["locale"] == "zh-CN"
    for loc in ("en", "ru", "ja", "ko", "zh-CN"):
        assert normalize_ui({"locale": loc})["locale"] == loc
    assert normalize_ui({"locale": "fr"})["locale"] == "zh-CN"
    assert public_ui({"locale": "en"})["locale"] == "en"
