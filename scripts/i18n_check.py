#!/usr/bin/env python3
"""前端 i18n 缺词校验：检查 ``t("...")`` 引用与五语字典对象是否完整。

用法：
    python scripts/i18n_check.py            # 仅校验，缺失即退出码 1
    python scripts/i18n_check.py --report   # 额外输出业务页待翻译中文控件数量报告（不失败）
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FRONTEND_SRC = ROOT / "frontend" / "src"
I18N_FILE = FRONTEND_SRC / "lib" / "i18n.tsx"
LOCALES = ("en", "ru", "ja", "ko")


def _extract_used_keys() -> dict[str, set[str]]:
    used: dict[str, set[str]] = {}
    for p in FRONTEND_SRC.rglob("*.tsx"):
        if p.resolve() == I18N_FILE.resolve():
            continue
        txt = p.read_text(encoding="utf-8")
        for m in re.finditer(r'\bt\(\s*"([^"\n]+)"\s*\)', txt):
            used.setdefault(m.group(1), set()).add(str(p.relative_to(ROOT)))
    return used


def _extract_dict_blocks(i18n_text: str) -> dict[str, dict[str, set[str]]]:
    blocks: dict[str, dict[str, set[str]]] = {}
    for m in re.finditer(r"const\s+(\w+)\s*(?::[^=]+)?=\s*\{", i18n_text):
        name = m.group(1)
        if name not in ("DICT", "PAGE_I18N", "EXTRA_I18N", "CORE_I18N", "BIZ_I18N"):
            continue
        start = m.end() - 1
        depth = 0
        end = len(i18n_text)
        for i in range(start, len(i18n_text)):
            ch = i18n_text[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
        body = i18n_text[start:end]
        per_locale: dict[str, set[str]] = {}
        if name == "DICT":
            locale_re = re.compile(r'(?:"(zh-CN|en|ru|ja|ko)"|(zh-CN|en|ru|ja|ko))\s*:\s*\{')
        else:
            locale_re = re.compile(r'\b(en|ru|ja|ko)\s*:\s*\{')
        matches = list(locale_re.finditer(body))
        for idx, lm in enumerate(matches):
            loc = lm.group(1) or (lm.group(2) if lm.lastindex and lm.lastindex >= 2 else None)
            seg_start = lm.end()
            # 粗粒度截取当前 locale 块：到下一个 locale 键前
            seg_end = matches[idx + 1].start() if idx + 1 < len(matches) else len(body)
            seg = body[seg_start:seg_end]
            keys = set()
            for km in re.finditer(r'(?:^|[{,]\s*)(?:"([^"\n]+)"|([^\s",:{}]+))\s*:\s*"', seg, re.M):
                keys.add(km.group(1) or km.group(2))
            if loc:
                per_locale[loc] = keys
        blocks[name] = per_locale
    return blocks


def main() -> int:
    ap = argparse.ArgumentParser(description="前端五语字典缺词校验")
    ap.add_argument("--report", action="store_true", help="输出业务页中文控件待翻译统计（仅提示）")
    args = ap.parse_args()

    i18n_text = I18N_FILE.read_text(encoding="utf-8")
    errors: list[str] = []

    used = _extract_used_keys()
    missing = sorted(k for k in used if i18n_text.count(k) < len(LOCALES))
    if missing:
        errors.append(f"t(...) 引用缺少翻译（{len(missing)} 项）：")
        for k in missing[:80]:
            files = ", ".join(sorted(used[k])[:3])
            errors.append(f"  - {k}  ({files})")

    blocks = _extract_dict_blocks(i18n_text)
    for name, per_locale in blocks.items():
        missing_locales = [loc for loc in LOCALES if loc not in per_locale]
        if missing_locales:
            errors.append(f"{name} 缺少语言块：{missing_locales}")
            continue
        all_keys = set().union(*(per_locale[loc] for loc in LOCALES))
        for loc in LOCALES:
            lack = sorted(all_keys - per_locale[loc])
            if lack:
                errors.append(f"{name}.{loc} 缺词 {len(lack)} 项：{lack[:12]}")

    if errors:
        print("\n".join(errors))
        return 1
    total_keys = len(set().union(*(per_locale.get("en", set()) for per_locale in blocks.values())))
    print(f"i18n check passed: {len(used)} t() keys referenced, {total_keys} dictionary keys across {len(LOCALES)} locales")

    if args.report:
        ctrl_tags = (
            "Button", "TableHead", "Label", "TabsTrigger", "SelectItem", "CardTitle",
            "CardDescription", "DialogTitle", "DialogDescription", "SheetTitle", "SheetDescription", "Badge",
        )
        untranslated: set[str] = set()
        for p in FRONTEND_SRC.joinpath("app", "(main)").rglob("*.tsx"):
            txt = p.read_text(encoding="utf-8")
            for tag in ctrl_tags:
                for m in re.finditer(rf"<{tag}\b[^>]*>([\s\S]{{0,160}}?)</{tag}>", txt):
                    inner = m.group(1)
                    if inner.lstrip().startswith("{"):
                        continue
                    for s in re.findall(r"[\u4e00-\u9fff][^<>{}\n]{0,50}", inner):
                        s = s.strip()
                        if s and i18n_text.count(s) < len(LOCALES):
                            untranslated.add(s)
            for m in re.finditer(r'(?:placeholder|title)="([^"]*[\u4e00-\u9fff][^"]*)"', txt):
                s = m.group(1).strip()
                if s and i18n_text.count(s) < len(LOCALES):
                    untranslated.add(s)
        print(f"[report] 业务页控件/占位仍有 {len(untranslated)} 条中文未入五语字典（仅提示，不影响通过）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
