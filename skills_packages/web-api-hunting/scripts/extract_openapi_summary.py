"""解析本地 OpenAPI JSON 并输出未声明 security 的接口摘要。"""
import json, sys

def summarize(path: str) -> None:
    doc = json.loads(open(path, encoding='utf-8').read())
    for route, methods in (doc.get('paths') or {}).items():
        for m, spec in (methods or {}).items():
            if isinstance(spec, dict) and not spec.get('security'):
                print(f'{m.upper()} {route}')

if __name__ == '__main__' and len(sys.argv) > 1:
    summarize(sys.argv[1])
