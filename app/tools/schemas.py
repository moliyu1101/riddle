"""工具的 function calling schema 定义。

submit_finding 的参数 schema 直接对应 Finding 结构，强制 LLM 结构化输出
（用户决策：工具参数 schema 为主 + Pydantic 兜底校验）。
"""
from __future__ import annotations

TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "http_request",
            "description": "发一个 HTTP 请求并返回完整的请求包，以及状态码、响应头和响应体。挖洞取证的首选工具。会自动携带并吸收 Cookie（含整条重定向链每一跳的 Set-Cookie），登录后深挖无需每次手拼凭证。【登录/CAS/SSO 场景】务必把 follow_redirects 设为 true：一次 POST 账号密码即可自动走完 302 连环跳（lt→CASTGC→ST ticket→JSESSIONID），返回里的 redirect_chain/final_url 可看清跳到哪、是否登录成功；别再手动一跳跳拼 ticket。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "完整 URL"},
                    "method": {"type": "string", "description": "HTTP 方法", "default": "GET"},
                    "headers": {"type": "object", "description": "请求头键值对", "additionalProperties": {"type": "string"}},
                    "data": {"type": "string", "description": "请求体原始字符串（如表单 a=1&b=2）"},
                    "json_body": {"type": "object", "description": "JSON 请求体（与 data 二选一）"},
                    "follow_redirects": {"type": "boolean", "default": False, "description": "是否自动跟随 302/301 跳转。登录/CAS/SSO 走通登录链必须设 true（自动带齐每跳 Cookie）。仅想看单跳 302 目标时才用 false。"},
                    "session_role": {"type": "string", "description": "可选会话身份：留空使用默认主会话；填角色名（如 admin/user_a/user_b）使用 session_login 建立的对应命名会话；填 anonymous 强制发送无 Cookie/无鉴权头的纯匿名请求。"},
                    "confirm_destructive": {"type": "boolean", "default": False, "description": "疑似删库/清缓存/覆盖文件时会先暂停让你反思。确认无害后再设 true。"},
                    "confirm_reason": {"type": "string", "description": "确认时必填：为何无害（SRC_TEST_/ROLLBACK/只证明接口存在）。"},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_shell",
            "description": "在工作目录执行 shell 命令并返回输出。可用 curl/nuclei/sqlmap/nmap/httpx/whatweb 或自写脚本。扫描器仅在已有明确入口/参数/模板时辅助，禁止泛扫。",
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {"type": "string", "description": "要执行的完整命令"},
                    "timeout": {"type": "integer", "description": "超时秒数，默认 120"},
                    "confirm_destructive": {"type": "boolean", "default": False, "description": "疑似删库/清缓存/覆盖文件时会先暂停让你反思。确认无害后再设 true。"},
                    "confirm_reason": {"type": "string", "description": "确认时必填：为何无害（SRC_TEST_/ROLLBACK/只证明接口存在）。"},
                },
                "required": ["command"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "decode_transform",
            "description": "纯本地解析编码/凭证：解码 base64/hex/url、解析 JWT(看 alg/payload 给攻击建议)、识别哈希、计算 md5/sha1/sha256。遇到看不懂的 token/参数/响应值先用它看清结构。零副作用。",
            "parameters": {
                "type": "object",
                "properties": {
                    "value": {"type": "string", "description": "要解析的字符串（token/编码串/凭证/响应字段值）"},
                    "mode": {
                        "type": "string",
                        "enum": ["auto", "base64", "hex", "url", "jwt", "hash"],
                        "description": "auto=自动尝试所有；指定则只做该种；hash=计算哈希并识别输入像哪种哈希。默认 auto。",
                        "default": "auto",
                    },
                },
                "required": ["value"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "suggest_waf_bypass",
            "description": "纯本地 WAF 辅助：具体验证请求被 403/406/429/拦截页阻断时，据状态码/响应头/体和 payload 判断 WAF 指纹并给少量候选变形。不代表已绕过，必须再用 http_request 做 baseline vs variant 实证。",
            "parameters": {
                "type": "object",
                "properties": {
                    "payload": {"type": "string", "description": "被拦截的最小 payload 或可控参数值"},
                    "status_code": {"type": "integer", "description": "被拦截响应的 HTTP 状态码，如 403/406/429"},
                    "response_headers": {"type": "object", "description": "被拦截响应头", "additionalProperties": {"type": "string"}},
                    "response_body": {"type": "string", "description": "被拦截响应体片段"},
                    "context": {
                        "type": "string",
                        "enum": ["generic", "sqli", "xss", "path", "json", "api", "header"],
                        "description": "当前验证场景，用于排序候选变形",
                        "default": "generic",
                    },
                },
                "required": ["payload"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "fofa_lookup",
            "description": "只读资产测绘（走任务所选引擎 FOFA/Quake/Hunter/…，统一用 FOFA 语法书写、自动翻译）：①确认目标归属(org/备案/证书)把 owner 填准；②查同 IP/同域开放的端口服务找隐藏攻击面。只测绘不碰目标。拿裸 IP/确认不了归属时尤其有用。",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": 'FOFA 语法（非 FOFA 引擎自动翻译），如 ip="1.2.3.4" / host="example.com" / domain="x.com"'},
                    "size": {"type": "integer", "description": "返回样本数，默认 10，最大 30", "default": 10},
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "asset_discovery",
            "description": "主动侦察攻击面（只读）：①subdomain=用测绘引擎/内置字典枚举子域；②path=探测高价值敏感路径（后台/上传/导出/配置/备份/源码/API文档）；③same_ip=解析目标IP后用测绘引擎/TCP探测找同IP其它资产。解决手动清单只给根域时攻击面不足。只读GET+短超时+小规模，不碰数据。",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "目标域名或 URL，如 example.com 或 https://example.com"},
                    "enum_type": {"type": "string", "enum": ["subdomain", "path", "same_ip"], "description": "枚举类型，默认 subdomain"},
                    "max_results": {"type": "integer", "description": "返回结果上限，默认 20，最大 40"},
                },
                "required": ["target", "enum_type"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "fingerprint",
            "description": "识别目标系统/中间件/框架/WAF/组件版本并匹配内置已知漏洞表（CVE/PoC思路）。传 URL 自动只读抓取，或直接传已拿到的响应头/body/title。纯本地匹配，只给验证思路不自动打；命中后按 verify 用 http_request 实证。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "目标 URL（自动发 GET 抓响应头/body）"},
                    "headers": {"type": "object", "description": "已拿到的响应头（与 url 二选一）", "additionalProperties": {"type": "string"}},
                    "body": {"type": "string", "description": "已拿到的响应体片段"},
                    "title": {"type": "string", "description": "页面标题"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "verify_known_vuln",
            "description": "指纹实测验证链：对 fingerprint 命中的已知漏洞逐条发只读 GET 探针，判定特征是否命中（如 Nacos 未授权列用户、Swagger 空访问、Actuator 泄露、Shiro rememberMe、Grafana 读 passwd 等）。只读探测不碰数据；命中只代表组件/端点暴露，需按实际危害确认后再提交。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "目标 URL（与 fingerprint 同一目标）"},
                    "vuln_name": {"type": "string", "description": "要实测的已知漏洞名（取 fingerprint 返回 known_vulns 里的 name）"},
                },
                "required": ["url", "vuln_name"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "credential_brute",
            "description": "弱口令验证（限量限速）：内置分层字典（通用/教育）+ 自动识别登录表单 + 登录成功判定。命中即停并保持会话；检测验证码/锁定即停止；默认最多 20 次防 DoS。只对授权目标做无害验证，登录成功本身不是洞。",
            "parameters": {
                "type": "object",
                "properties": {
                    "login_url": {"type": "string", "description": "登录页 URL（会自动识别表单字段）"},
                    "username": {"type": "string", "description": "要验证的用户名（如 admin/学号/工号）"},
                    "usernames": {"type": "array", "items": {"type": "string"}, "description": "多个用户名（与 username 二选一）"},
                    "passwords": {"type": "array", "items": {"type": "string"}, "description": "自定义密码候选（可选，默认用内置字典）"},
                    "use_builtin_dict": {"type": "boolean", "default": True, "description": "是否使用内置弱口令字典"},
                    "max_attempts": {"type": "integer", "description": "最多尝试次数，默认 20，最大 40"},
                    "edu_mode": {"type": "boolean", "default": False, "description": "教育场景：用教育弱口令字典"},
                },
                "required": ["login_url", "username"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "login_session",
            "description": "登录态自动化：用账密自动登录并保持会话，后续 http_request 自动携带 Cookie。登录成功本身不是洞，登录后深挖越权/敏感数据/写操作才算。",
            "parameters": {
                "type": "object",
                "properties": {
                    "login_url": {"type": "string", "description": "登录页或登录 API URL"},
                    "username": {"type": "string", "description": "账号"},
                    "password": {"type": "string", "description": "密码"},
                    "totp_secret": {"type": "string", "description": "可选：Base32 TOTP 种子（2FA 二次验证时自动计算动态码）"},
                },
                "required": ["login_url", "username", "password"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "auth_specialist",
            "description": "认证专项自动检查器：离线分析 JWT（alg=none/弱密钥/kid/jku/过期）、OAuth/OIDC 授权参数（state/redirect_uri/nonce/PKCE）、SAML 响应结构（签名/多断言/过期/Audience）、密码重置 token 强度与 Set-Cookie 会话属性，输出结构化风险线索与验证建议。",
            "parameters": {
                "type": "object",
                "properties": {
                    "jwt_token": {"type": "string", "description": "可选：待分析的 JWT（可带 Bearer 前缀）"},
                    "oauth_url": {"type": "string", "description": "可选：OAuth2/OIDC 授权请求 URL"},
                    "target_host": {"type": "string", "description": "可选：目标主机，用于判断 redirect_uri 是否外部域"},
                    "saml_xml": {"type": "string", "description": "可选：SAMLResponse XML 文本"},
                    "reset_url": {"type": "string", "description": "可选：密码重置/邀请链接"},
                    "set_cookie": {"type": "string", "description": "可选：Set-Cookie 响应头（多行用换行分隔）"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "workflow_explore",
            "description": "业务流程自动探索：自动抓取页面识别表单/入口链接与业务状态机模式（订单/支付/审批/注册/预约等），生成流程测试清单并执行只读 GET 探针（写表单默认仅规划不执行）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "目标页面 URL（留空使用当前目标）"},
                    "business_id": {"type": "string", "description": "可选：业务类型标识（如 pay/oa/jwc/book/reg）"},
                    "include_write": {"type": "boolean", "description": "是否允许执行写表单探针（默认 false）", "default": False},
                    "max_cases": {"type": "integer", "description": "最多执行只读探针数（默认 6）", "default": 6},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "exploit_chain_plan",
            "description": "自主利用链规划：输入候选漏洞列表（vuln_type/title/url）输出多阶段验证链（如 SSRF→OOB 回连→云元数据→内网发现、上传→访问/执行、越权→双账号归属确认），含每阶段工具、证据标准与停止条件。",
            "parameters": {
                "type": "object",
                "properties": {
                    "findings": {"type": "array", "items": {"type": "object"}, "description": "候选漏洞列表（字段 vuln_type/title/url/evidence）"},
                    "target_host": {"type": "string", "description": "可选：目标主机"},
                },
                "required": ["findings"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "internal_recon_plan",
            "description": "内网只读侦察与横向路径建议：根据主机开放端口与 AD 审计结果生成只读/confirm 门控的下一步计划（SMB/LDAP/Kerberos/WinRM/RDP/SSH/常见数据库），包含工具、证据标准与停止条件，不自动爆破或写入。",
            "parameters": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "内网主机/IP/主机名"},
                    "ports": {"type": "array", "items": {"type": "integer"}, "description": "已探测开放端口列表"},
                    "ad_result": {"type": "object", "description": "可选：audit_ad_domain 返回结果"},
                    "credentials_roles": {"type": "array", "items": {"type": "string"}, "description": "可选：凭据保险库角色名列表"},
                },
                "required": ["host"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "internal_recon_request",
            "description": "内网侦察审批申请：生成受控执行计划（含可执行动作与证据标准）并写入人工审批台账，返回 approval_id；在人工审批通过前不会执行任何动作。",
            "parameters": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "内网主机/IP/主机名（留空使用当前目标）"},
                    "ports": {"type": "array", "items": {"type": "integer"}, "description": "已探测开放端口列表"},
                    "ad_result": {"type": "object", "description": "可选：audit_ad_domain 返回结果"},
                    "credentials_roles": {"type": "array", "items": {"type": "string"}, "description": "可选：凭据保险库角色名列表"},
                    "ttl_seconds": {"type": "integer", "description": "审批有效秒数（默认 3600）", "default": 3600},
                },
                "required": ["host"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "internal_recon_execute",
            "description": "内网侦察审批后执行：仅当 approval_id 已通过人工审批且未过期时，按计划执行受控只读/验证动作（协议枚举、认证态只读枚举、授权凭据 SSH 只读命令等），仍受 Program Profile/护栏约束。",
            "parameters": {
                "type": "object",
                "properties": {
                    "approval_id": {"type": "string", "description": "internal_recon_request 返回的审批 ID"},
                    "step_ids": {"type": "array", "items": {"type": "string"}, "description": "可选：仅执行指定 step_id 列表"},
                    "credentials": {"type": "object", "description": "可选：执行期临时传入授权凭据（username/password/key_path/database/command），不落台账"},
                },
                "required": ["approval_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "login_form_scan",
            "description": "登录入口/表单侦察：探测常见登录路径，识别表单字段与验证码，给登录构造建议。定位登录入口后：无验证码可直接 credential_brute 弱口令验证；有验证码则人工过验证码后提供 Cookie。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "目标 URL（根域或任意页面）"},
                    "max_paths": {"type": "integer", "description": "最多探测登录路径数，默认 8"},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "check_duplicate_finding",
            "description": "提交漏洞前查重：用类型/标题/URL 对比全局同系统历史漏洞。只拦同系统同洞；duplicate=true 时不要再 submit，同系统其它 endpoint/类型/证据链可继续挖。",
            "parameters": {
                "type": "object",
                "properties": {
                    "vuln_type": {"type": "string", "description": "漏洞类型，如 idor/unauthorized_access/sql_injection"},
                    "title": {"type": "string", "description": "准备提交的漏洞标题"},
                    "target_url": {"type": "string", "description": "漏洞所在URL"},
                    "description": {"type": "string", "description": "简要描述，用于辅助模糊查重"},
                },
                "required": ["vuln_type", "title", "target_url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "submit_finding",
            "description": (
                "提交一个确认的漏洞。提交前必须先用 http_request/run_shell 取得真实证据"
                "（原始请求/响应包）。提交前必须如实填写 self_check 自检。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "vuln_type": {"type": "string", "description": "漏洞类型，如 sql_injection/rce/captcha_bypass/idor/unauthorized_access/file_upload"},
                    "title": {"type": "string", "description": "[目标]-[模块]-[简述]"},
                    "severity_claimed": {"type": "string", "enum": ["严重", "高危", "中危", "低危"]},
                    "target_url": {"type": "string"},
                    "owner": {"type": "string", "description": "归属单位/业务系统 + 确认依据。EduSRC 写学校/教育机构；企业模式写企业/集团/系统，如「XX集团 CRM（依据：证书CN+页面版权）」；核实不了填「待确认（原因…）」"},
                    "description": {"type": "string", "description": "漏洞类型、触发条件、影响范围"},
                    "steps": {"type": "array", "items": {"type": "string"}, "description": "逐条复现步骤"},
                    "poc": {"type": "string", "description": "可执行 PoC，curl 命令或 payload"},
                    "raw_request": {"type": "string", "description": "原始请求包"},
                    "raw_response": {"type": "string", "description": "原始响应包，含证明漏洞的关键差异"},
                    "evidence": {
                        "type": "object",
                        "properties": {
                            "extracted_data_sample": {"type": "string"},
                            "tool_output": {"type": "string"},
                            "notes": {"type": "string"},
                        },
                    },
                    "affected_scope": {"type": "string", "description": "影响面"},
                    "kill_chain": {
                        "type": "array",
                        "description": "攻击链路：按时间顺序记录你怎么一步步打下来的（侦察→定位→利用→取证），让人一眼看懂这洞的拿下方法",
                        "items": {
                            "type": "object",
                            "properties": {
                                "method": {"type": "string", "description": "这一步的方法/动作，如『审计前端JS』『提取API端点』『构造越权请求』『取出数据取证』"},
                                "detail": {"type": "string", "description": "这步具体做了什么、发现或得到了什么"},
                            },
                            "required": ["method"],
                        },
                    },
                    "self_check": {
                        "type": "object",
                        "description": "对照当前 SRC 模式忽略清单的自检",
                        "properties": {
                            "is_reflected_xss": {"type": "boolean"},
                            "needs_admin_login": {"type": "boolean"},
                            "needs_mitm": {"type": "boolean"},
                            "is_pure_info_leak": {"type": "boolean"},
                            "scanner_only_no_poc": {"type": "boolean"},
                            "is_public_interface": {"type": "boolean", "description": "该接口是否本就是面向公众的公开接口"},
                            "info_leak_hits_strict_list": {"type": "boolean", "description": "若信息泄露类：是否命中身份证照片/大头照/身份证号/密码哈希死规矩"},
                        },
                        "required": ["is_reflected_xss", "needs_admin_login", "needs_mitm", "is_pure_info_leak", "scanner_only_no_poc"],
                    },
                },
                "required": ["vuln_type", "title", "severity_claimed", "target_url", "description", "steps", "poc", "kill_chain", "self_check"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "report_intel",
            "description": "把可复用情报沉淀到全局情报库供后续 worker 复用。只报真验证有效的高价值情报：①cred=验证过能登录的账密；②endpoint=验证有效的未授权/敏感端点；③profile=技术栈/WAF/突破口画像。出洞或撞库成功后顺手报一条。维护器会拦截垃圾(未验证凭证/公开静态浅路径/占位画像/含失败结论)，别报这些。",
            "parameters": {
                "type": "object",
                "properties": {
                    "kind": {"type": "string", "enum": ["cred", "endpoint", "profile"], "description": "情报类型"},
                    "payload": {
                        "type": "object",
                        "description": "按 kind 填：cred={username,password}；endpoint={path,vuln_type}；profile={key,value}",
                        "additionalProperties": {"type": "string"},
                    },
                    "summary": {"type": "string", "description": "一句话说明（可选），如『后台弱口令可登』"},
                    "verified": {"type": "boolean", "description": "是否亲自验证有效（true 会标记为高可信）", "default": False},
                },
                "required": ["kind", "payload"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "report_coverage",
            "description": "单站协作覆盖记录：把本路线已经盘点/验证过的 API、参数、测试类型和结论记下来，供后续 worker 避免重复并补盲区。没出洞也要在收尾前报告覆盖面。",
            "parameters": {
                "type": "object",
                "properties": {
                    "route": {"type": "string", "description": "当前路线名，如 site_map/site_js/site_auth，可留空由系统补"},
                    "summary": {"type": "string", "description": "一句话总结本轮覆盖面和主要结论"},
                    "endpoints": {
                        "type": "array",
                        "description": "已测试的接口/入口样例，控制在 20 条内，按价值排序",
                        "items": {
                            "type": "object",
                            "properties": {
                                "method": {"type": "string", "description": "GET/POST/PUT/DELETE 等"},
                                "path": {"type": "string", "description": "路径或完整 URL"},
                                "status": {"type": "string", "description": "状态码或结果状态，如 200/403/需登录/timeout"},
                                "checks": {"type": "string", "description": "测过的点：未授权/越权/注入/上传/配置泄露等"},
                                "result": {"type": "string", "description": "结论：公开正常/需登录/无差异/存在强线索/已提交漏洞等"},
                            },
                        },
                    },
                    "remaining": {"type": "string", "description": "尚未覆盖但值得后续路线继续的入口/参数/假设"},
                },
                "required": ["summary"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "finish",
            "description": "结束对当前目标的挖掘。所有该挖的都挖完了，或确认无漏洞时调用。",
            "parameters": {
                "type": "object",
                "properties": {
                    "verdict": {"type": "string", "enum": ["found", "no_vuln"], "description": "found=至少提交过一个漏洞；no_vuln=确认无漏洞"},
                    "summary": {"type": "string", "description": "本次挖掘总结：测了哪些面、为什么是这个结论"},
                    "deepen_lead": {
                        "type": "string",
                        "description": (
                            "可选。仅在你已经突破了某个入口（拿到凭证/token/登录态/可控参数/敏感接口）"
                            "但本轮没把它打穿成完整漏洞时填写：用一句话给出下一轮该如何顺着这个据点深挖的"
                            "具体方向（如：用拿到的 token 调 /api/admin/users 验证越权；用泄露的 ak/sk 调 OSS 列桶）。"
                            "没有可深挖的明确线索就留空。这会触发系统自动再派一轮定向深挖。"
                        ),
                    },
                },
                "required": ["verdict", "summary"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "http_batch",
            "description": "批量遍历（IDOR/越权/对象穿透枚举）：URL 或 POST body 里用 {p} 占位（或给 param_name 自动替换 url 里的 param_name=xxx），程序遍历整数区间(start..end)并发请求，汇总各状态码计数、与基线(status/长度)差异明显的样本、命中兴趣关键词的样本。限量(max_items≤60)限速(delay≤0.5s)防 DoS，只做无害验证；扫完挑差异最大的单点用 http_request 复现取证并 submit_finding，不要继续扩大范围。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "带 {p} 占位的请求 URL（如 https://x/api/user/{p}），或普通 URL 配合 param_name"},
                    "param_name": {"type": "string", "description": "若不用 {p} 占位，填要在 url 里遍历的参数名（自动替换 param_name=值）"},
                    "start": {"type": "integer", "description": "遍历起始，默认 1"},
                    "end": {"type": "integer", "description": "遍历结束，默认 10"},
                    "step": {"type": "integer", "description": "步长，默认 1"},
                    "method": {"type": "string", "description": "GET 或 POST"},
                    "data_template": {"type": "string", "description": "POST body，可用 {p} 占位"},
                    "delay": {"type": "number", "description": "请求间隔秒，默认 0.15，最大 0.5"},
                    "max_items": {"type": "integer", "description": "最多请求数，默认 40，最大 60"},
                    "interest_contains": {"type": "array", "items": {"type": "string"}, "description": "兴趣关键词，body 命中即高亮（如 手机号/成绩/学号）"},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "diff_response",
            "description": "响应差异对比：对同一 URL 用两组不同参数(params_a/params_b)各发一次，对比状态码/响应长度/耗时，判定参数是否被后端真正消费（改动参数导致响应显著变化=参数可控，值得挖越权或注入；几乎无变化=参数被忽略，跳过）。判断注入/越权/参数篡改信号前先用它做一次确定性对比，别靠肉眼猜。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "请求 URL"},
                    "params_a": {"type": "object", "description": "基线参数集，如 {\"id\":\"1\"}", "additionalProperties": {"type": "string"}},
                    "params_b": {"type": "object", "description": "对照组参数集，如 {\"id\":\"999\"}", "additionalProperties": {"type": "string"}},
                    "method": {"type": "string", "description": "GET 或 POST"},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "timing_probe",
            "description": "时序测量：对同一请求采样多次给出 min/p50/max/avg/std 耗时统计。先测基线耗时，再换时间盲注 payload 测次，对比 p50 是否系统性拉大判定有无时序反馈。纯只读、有限次采样(3~7次)、不会长时间悬挂。用于验证时间盲注/时序侧信道，避免手估算耗时误判。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "要测时的 URL"},
                    "method": {"type": "string", "description": "GET 或 POST"},
                    "data": {"type": "string", "description": "POST body"},
                    "samples": {"type": "integer", "description": "采样次数，默认 5，范围 3~7"},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "crawl_links",
            "description": "攻击面链接抓取：从起始页(pages)，只发起只读 GET，提取内链/表单 action/src，保留同主机 URL 并筛出 api/rest/ajax/action 等 API 风格链接。用于从站点抓取未测入口和隐藏接口，弥补 analyze_javascript 只覆盖 JS、不覆盖普通 HTML 多页的盲区。限量(max_pages≤10/max_links≤80)防 DoS；抓完挑 1~2 个高价值接口实测，别全量打。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "起始页 URL"},
                    "max_pages": {"type": "integer", "description": "最多抓取页数，默认 5，最大 10"},
                    "max_links": {"type": "integer", "description": "最多保留链接数，默认 60，最大 80"},
                    "same_host_only": {"type": "boolean", "description": "是否只留同主机链接，默认 true"},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "sqli_probe",
            "description": "SQL 注入探测：对指定参数(param_name)做报错型/布尔型/时间型三类无害探测。报错型注入单引号/双引号/闭合变体检测数据库报错特征(MySQL/Oracle/MSSQL/PG)；布尔型 1=1 与 1=2 对照响应长度差异；时间型 SLEEP(2) 与基线耗时对比。全部只读/无害、限量(≤8 请求)限速防 DoS。命中只是信号，必须用 http_request 复现取证确认实际危害后再 submit_finding，不要凭「参数可控」提交。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "要探测的请求 URL（含目标参数）"},
                    "param_name": {"type": "string", "description": "要探测的参数名（自动替换 url 里的 param_name=值）"},
                    "method": {"type": "string", "description": "GET 或 POST，默认 GET"},
                    "probe_types": {"type": "array", "items": {"type": "string"}, "description": "探测类型：error/bool/time，默认全部"},
                },
                "required": ["url", "param_name"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "path_probe",
            "description": "路径字典爆破 + 备份/源码泄露探测：对目标批量 GET 探测常见管理/接口路径（admin/upload/api/actuator/swagger 等）和备份/源码泄露路径（.git/.svn/.DS_Store/www.zip/.env/备份文件等）。全部只读 GET、限量限速防 DoS。命中只是信号，必须用 http_request 复现取证确认实际危害后再 submit_finding，不要凭「路径存在」提交。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "目标 URL（根域或任意页面，自动取 origin 作为探测基址）"},
                    "max_paths": {"type": "integer", "description": "最多探测路径数，默认 40，最大 80"},
                    "include_backup": {"type": "boolean", "description": "是否包含备份/源码泄露路径（.git/.svn/.DS_Store/www.zip/.env 等），默认 true"},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "injection_probe",
            "description": "CORS/SSRF/命令注入/SSTI/XXE 五类注入探针：对指定参数(param_name)做无害探测。CORS 带任意 Origin 检测 Access-Control-Allow-Origin 反射；SSRF 注入内部/云元数据地址检测响应特征；命令注入注入分隔符+回显标记检测回显；SSTI 注入 {{7*7}} 等检测 49 求值；XXE 构造含外部实体的 XML 检测解析特征。全部只读/无害、限量(≤12 请求)限速防 DoS。命中只是信号，必须用 http_request 复现取证确认实际危害后再 submit_finding。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "要探测的请求 URL（含目标参数）"},
                    "param_name": {"type": "string", "description": "要探测的参数名（自动替换 url 里的 param_name=值）"},
                    "method": {"type": "string", "description": "GET 或 POST，默认 GET"},
                    "probe_types": {"type": "array", "items": {"type": "string"}, "description": "探测类型：cors/ssrf/cmdi/ssti/xxe，默认全部"},
                },
                "required": ["url", "param_name"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "upload_probe",
            "description": "上传接口无害探测：对疑似上传接口只传纯文本占位文件(test.txt)，验证接口是否存在、是否校验文件类型/大小。绝不传可执行文件(.php/.jsp/.asp 等，硬拦)。命中「上传成功/返回路径/大小限制」只是接口信号，不代表可传恶意文件，需按实际业务危害确认后再提交。限量(≤2 次)防 DoS。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "上传接口 URL"},
                    "file_field": {"type": "string", "description": "文件字段名，默认 file"},
                    "filename": {"type": "string", "description": "占位文件名，默认 test.txt（禁止可执行扩展名）"},
                    "content_type": {"type": "string", "description": "文件 Content-Type，默认 text/plain"},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "access_boundary",
            "description": "权限边界测试：对接口分别用「无认证」和「当前会话」各发一次，对比状态码/响应长度/内容，判定未授权访问或越权信号。无认证也能 2xx 拿到内容=疑似未授权；无认证与登录态响应高度一致=疑似鉴权缺失；无认证被拒(401/403/302)=鉴权生效可继续测越权。只读 GET 为主，POST 仅无害验证。命中只是信号，需复现取证确认实际可访问的敏感数据后再 submit_finding。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "要测权限边界的接口 URL"},
                    "method": {"type": "string", "description": "GET 或 POST，默认 GET"},
                    "data": {"type": "string", "description": "POST body（可选）"},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "capture_evidence",
            "description": "存证快照：对确认漏洞的页面 URL 抓取结构化 HTTP 快照（状态码/响应头/正文片段/标题/可见文本/耗时）作为存证，保存到工作目录并返回 evidence_ref。只读为主，走当前会话。screenshot=true 时额外用 playwright 截真实浏览器渲染图（对 JS 渲染页、登录后页面、需要视觉佐证的漏洞建议开启），截图引用随 evidence_ref 一起进报告证据链。命中漏洞后、submit_finding 前调用，把返回的 evidence_ref 通过 submit_finding 的 evidence.snapshot_ref 带上，提交时会自动合并进报告证据链。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "要存证的页面 URL（含 PoC 参数）"},
                    "method": {"type": "string", "description": "GET 或 POST，默认 GET"},
                    "data": {"type": "string", "description": "POST body（可选）"},
                    "screenshot": {"type": "boolean", "default": False, "description": "是否同时截真实浏览器渲染图（playwright+chromium）。JS 渲染/登录后页面建议 true，普通静态页可 false 省资源。"},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "browser_action",
            "description": "真实浏览器自动化(playwright)：open/click/fill/submit/extract/screenshot/wait/close。JS渲染页/登录后页面/多步业务流交互，open/extract 返回 ARIA 结构树（可交互元素语义）+可见文本+链接+表单，会话跨调用保持，cookie自动同步http_request会话，只允许目标域。",
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["open", "click", "fill", "submit", "extract", "screenshot", "wait", "close"], "description": "要执行的浏览器操作"},
                    "url": {"type": "string", "description": "open 时必填：要打开的 URL"},
                    "selector": {"type": "string", "description": "CSS 选择器（click/fill/submit 用）"},
                    "text": {"type": "string", "description": "要点击的可见文本（click 时与 selector 二选一）"},
                    "value": {"type": "string", "description": "要填入的值（fill 时必填）"},
                    "wait_ms": {"type": "integer", "description": "wait 时等待毫秒数"},
                    "timeout": {"type": "integer", "description": "操作超时秒数，默认 20"},
                },
                "required": ["action"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "kb_lookup",
            "description": "查询挖洞知识库篇目全文：按篇目名（如 authbypass-test）或关键词命中，返回对应文档内容。知识库文档互相引用（如「见 authbypass-test.md §18」「走 xss-test.md」），当当前文档指引跳转其他篇目时用它查全文，按图索骥。",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "篇目名（如 authbypass-test、xss-test）或关键词"},
                    "max_chars": {"type": "integer", "description": "返回内容上限字符数，默认 4000"},
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "blackboard_publish",
            "description": "发布一条情报到协作黑板，供同站其它 worker 实时共享。适合发布：已探测/已覆盖的入口与结论、发现的强线索、验证过打不穿的点。动手前先 blackboard_query 看别人是否已测过；测完把结论发布出来避免别人重复。只读无副作用。",
            "parameters": {
                "type": "object",
                "properties": {
                    "key": {"type": "string", "description": "情报分类键，如 probed/coverage/lead/excluded/cred/endpoint 或自定义"},
                    "value": {"type": "string", "description": "情报内容：入口+结论/线索描述/排除说明，一句话讲清"},
                    "confidence": {"type": "string", "enum": ["high", "medium", "low"], "default": "medium", "description": "可信度：验证过=high，疑似=medium，猜测=low"},
                },
                "required": ["key", "value"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "blackboard_query",
            "description": "查询协作黑板：看同站其它 worker 已探测哪些 URL、已覆盖哪些入口、共享了哪些线索/排除。key 留空返回概览（各分类数量+当前分工），指定 key 返回该分类明细。动手前先查，避免重复路线；查到别人已测过就换方向。",
            "parameters": {
                "type": "object",
                "properties": {
                    "key": {"type": "string", "description": "要查的分类键（probed/coverage/lead/excluded 或自定义），留空查概览"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "blackboard_declare",
            "description": "声明当前 worker 正在攻的方向（软分工，不排他）：让同站其它 worker 看到你在做什么，尽量错开不撞车。开局或换方向时调用一次即可。",
            "parameters": {
                "type": "object",
                "properties": {
                    "direction": {"type": "string", "description": "一句话说明当前方向，如『测认证越权』『审计前端 JS 密钥』"},
                },
                "required": ["direction"],
            },
        },
    },
]


JS_ANALYZER_TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "analyze_javascript",
            "description": "审计前端 JS/接口/硬编码密钥/路由。SPA、登录页、接口藏前端、常规入口不足时优先用。传入口 URL 自动抓 HTML 和关联 JS 提取接口清单和攻击链，或传 JS 文本离线分析。只是线索地图，必须继续用 http_request/run_shell 实证。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "入口 URL 或 JS URL。传 URL 时会递归抓取关联 JS。"},
                    "text": {"type": "string", "description": "已拿到的 JS/HTML 文本；与 url 二选一。"},
                    "max_depth": {"type": "integer", "description": "递归抓取 JS 深度，默认 2，最大 4。"},
                    "max_assets": {"type": "integer", "description": "最多抓取资产数，默认 80，最大 150。"},
                },
            },
        },
    }
]


SESSION_TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "session_set",
            "description": "登记已拿到的登录态(cookie 或鉴权头如 Authorization: Bearer xxx)，登记后所有 http_request 自动携带、且自动吸收响应 Set-Cookie。用泄露/用户凭证登录成功后，务必先用它固化登录态，再带着登录态深挖受限接口、后台功能、枚举越权对象——只登录成功不算洞。",
            "parameters": {
                "type": "object",
                "properties": {
                    "cookies": {
                        "type": "object",
                        "description": "要维持的 cookie 键值对，如 {\"JSESSIONID\":\"xxx\"}",
                        "additionalProperties": {"type": "string"},
                    },
                    "headers": {
                        "type": "object",
                        "description": "要维持的鉴权头，如 {\"Authorization\":\"Bearer xxx\"}",
                        "additionalProperties": {"type": "string"},
                    },
                    "clear": {"type": "boolean", "description": "true=清空当前会话态后再设置（换账号时用）", "default": False},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "report_session_state",
            "description": "上报你对当前会话态的验证结论（看板凭据状态由你的实际验证决定，不是登记即生效）。session_set 只是把凭据登记进会话，是否构成有效登录态要你验证：请求一个需要登录的接口（如用户信息/管理列表），凭响应判断后上报。login_ok=验证过登录态有效；expired/invalid=凭据无效或已过期。",
            "parameters": {
                "type": "object",
                "properties": {
                    "status": {
                        "type": "string",
                        "enum": ["login_ok", "injected", "expired", "invalid"],
                        "description": "login_ok=验证过登录态有效（最有力）；injected=已携带会话但未深度验证；expired=登录态已过期；invalid=凭据无效",
                    },
                    "evidence": {
                        "type": "string",
                        "description": "验证证据：怎么判断的（如「GET /admin/api/user 返回 200 且含 username 字段」），一句话，不要贴明文 token",
                    },
                },
                "required": ["status", "evidence"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "update_notes",
            "description": "更新你的工作笔记（跨轮持久，不会被历史压缩丢掉，每轮自动注入给你）。发现关键信息就立刻记：已确认的端点/凭据/token/cookie、已试过但失败的方向、当前突破口、下一步计划。这是你跨轮'记得自己干了什么'的关键——不记就会重复扫同一条路。",
            "parameters": {
                "type": "object",
                "properties": {
                    "notes": {"type": "string", "description": "工作笔记内容。建议分块写：【已发现】端点/凭据/token/cookie；【已试失败】方向+原因；【当前突破口】；【下一步】计划。控制在 1500 字内。"},
                },
                "required": ["notes"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "update_cognition",
            "description": "维护你的结构化认知卡（像人一样记忆的关键：跨轮持久、每轮自动注入）。用固定槽位把思考过程落盘：【confirmed】已实证证实的事实/危害；【excluded】已排除的攻击方向+原因（避免重复踩坑）；【leads】未落定的活跃线索；【plan】当前打法/下一步计划。验证了实锤、否决了方向、冒出新线索、定了下一步时立刻写，历史压缩后你仍记得自己学到什么、还要干嘛。",
            "parameters": {
                "type": "object",
                "properties": {
                    "slot": {"type": "string", "enum": ["confirmed", "excluded", "leads", "plan"], "description": "认知槽位"},
                    "text": {"type": "string", "description": "要写入的内容：confirmed/excluded/leads 追加（去重，保留最新若干条），plan 覆盖当前计划。"},
                },
                "required": ["slot", "text"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "session_login",
            "description": "使用任务级凭据保险库中的预置凭据（credential_id）在后台建立命名角色会话（自动解密注入 Cookie/Bearer/Basic，或自动生成 TOTP 动态码执行表单/JSON 登录，绝不向上下文暴露明文密码）。连续 401/403 会触发熔断保护测试账号。",
            "parameters": {
                "type": "object",
                "properties": {
                    "credential_id": {"type": "string", "description": "提示词【任务级多角色凭据保险库】中列出的 credential_id"},
                    "session_role": {"type": "string", "description": "会话槽位名称（如 admin / user_a / user_b）；留空默认使用凭据自身的 role_name"},
                },
                "required": ["credential_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "diff_http_responses",
            "description": "多身份 HTTP 响应差分验证工具：对同一接口分别以 role_a 和 role_b（如 user_a vs user_b，或 admin vs anonymous）发起请求，自动对比状态码、响应体长度、结构相似度与关键字段差异，用于水平/垂直越权与租户隔离审计取证。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "待对比验证的完整接口 URL"},
                    "method": {"type": "string", "default": "GET", "description": "HTTP 方法，默认 GET"},
                    "role_a": {"type": "string", "default": "user_a", "description": "基准角色会话名（如资源归属方 user_a 或高权限 admin）"},
                    "role_b": {"type": "string", "default": "user_b", "description": "对照角色会话名（如越权观察方 user_b 或未登录态 anonymous）"},
                    "headers": {"type": "object", "description": "附加请求头（对两侧统一生效）", "additionalProperties": {"type": "string"}},
                    "data": {"type": "string", "description": "可选请求体字符串"},
                    "json_body": {"type": "object", "description": "可选 JSON 请求体"},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "upsert_assets",
            "description": "双图资产实时写回工具：在侦察或契约分析中发现新子域、IP、后台服务或隐藏 API 端点时，立即批量写入全局六类资产库与任务双图，驱动 Planner 按 Asset×Dimension 缺口自动补单。",
            "parameters": {
                "type": "object",
                "properties": {
                    "assets": {
                        "type": "array",
                        "description": "待入图的资产对象数组",
                        "items": {
                            "type": "object",
                            "properties": {
                                "url": {"type": "string", "description": "完整服务或接口 URL"},
                                "host": {"type": "string", "description": "域名或主机名"},
                                "ip": {"type": "string", "description": "关联 IP"},
                                "method": {"type": "string", "default": "GET"},
                                "title": {"type": "string"},
                                "params": {"type": "array", "items": {"type": "string"}},
                                "technologies": {"type": "array", "items": {"type": "string"}},
                                "auth_required": {"type": "boolean"},
                            },
                        },
                    },
                },
                "required": ["assets"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "record_fact",
            "description": "双图探索事实固化工具：将实证确认的鉴权规则、租户隔离参数、网关特征或关键业务流程写入任务双图 fact 节点与当前认知卡，供 Planner 与同任务其它 Worker 实时复用。",
            "parameters": {
                "type": "object",
                "properties": {
                    "fact": {"type": "string", "description": "已实证的结构化事实结论"},
                    "category": {
                        "type": "string",
                        "enum": ["auth_rule", "endpoint_contract", "tech_stack", "tenant_boundary", "sensitive_exposure", "waf_boundary", "business_flow", "general"],
                        "default": "general",
                    },
                    "target_url": {"type": "string", "description": "关联的目标 URL"},
                    "dimension": {"type": "string", "description": "关联覆盖维度"},
                    "evidence": {"type": "string", "description": "简短实证依据摘要"},
                },
                "required": ["fact"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "job_start",
            "description": "启动异步后台命令作业（与当前轮次解耦，不阻塞后续工具调用）。适用于耗时较长的受控探测或脚本核验，返回 job_id 后可通过 job_status / job_output 增量取结果。",
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {"type": "string", "description": "待后台执行的完整命令"},
                    "label": {"type": "string", "description": "简短作业名称"},
                    "timeout": {"type": "integer", "default": 300, "description": "后台作业最长运行秒数"},
                },
                "required": ["command"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "job_status",
            "description": "查询异步后台作业的运行状态（running / completed / failed / stopped / timed_out）与输出体积。",
            "parameters": {
                "type": "object",
                "properties": {
                    "job_id": {"type": "string", "description": "job_start 返回的 job_id"},
                },
                "required": ["job_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "job_output",
            "description": "按字符游标增量读取异步后台作业的 stdout/stderr 输出。",
            "parameters": {
                "type": "object",
                "properties": {
                    "job_id": {"type": "string", "description": "job_start 返回的 job_id"},
                    "offset": {"type": "integer", "default": 0, "description": "上次返回的 next_offset，首次填 0"},
                    "max_chars": {"type": "integer", "default": 8000, "description": "单次最大读取字符数"},
                },
                "required": ["job_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "job_stop",
            "description": "主动终止指定的异步后台作业并回收子进程树。",
            "parameters": {
                "type": "object",
                "properties": {
                    "job_id": {"type": "string", "description": "job_start 返回的 job_id"},
                },
                "required": ["job_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "audit_api_contracts",
            "description": "OpenAPI/Swagger 鉴权契约与前端 SourceMap (.js.map) 自动化解析器：自动探测并提取全量接口路径、参数及免鉴权端点（auth_required=false），并自动批量灌入双图 endpoint 节点。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "站点根地址、OpenAPI JSON URL、JS 文件 URL 或 .js.map URL"},
                    "spec_text": {"type": "string", "description": "可选：已获取到的 OpenAPI 或 SourceMap JSON 原始文本"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "contract_test_matrix",
            "description": "契约驱动自动测试矩阵：自动解析 OpenAPI/JS 接口清单并生成执行未授权访问探测、对象 ID 边界变异与参数探针（写方法默认跳过，受 Program Profile/限速/出网守卫约束），返回候选线索用于进一步取证。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "站点根地址、OpenAPI JSON URL、JS 文件 URL（留空使用当前目标）"},
                    "spec_text": {"type": "string", "description": "可选：已获取的 OpenAPI/SourceMap JSON 文本"},
                    "include_write": {"type": "boolean", "description": "是否允许执行写方法用例（默认 false，仅在明确授权写操作时置 true）", "default": False},
                    "max_cases": {"type": "integer", "description": "最多执行用例数（默认 12，上限 50）", "default": 12},
                    "max_endpoints": {"type": "integer", "description": "最多纳入接口数（默认 20）", "default": 20},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "audit_miniprogram",
            "description": "小程序包（.wxapkg 或解包目录）静态接口、云函数与敏感配置审计器：自动提取页面路由、后端 API 地址、云函数名与硬编码密钥，并将后端接口自动写入双图资产库。",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "工作区内的 .wxapkg 文件路径或已解包目录路径"},
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "oob_generate_token",
            "description": "生成唯一的带外回连验证 Token 与回调 URL（用于无回显 SSRF、Webhook 外发或盲 XXE 的机械取证）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "label": {"type": "string", "description": "探测点备注标签（如 avatar_fetch_ssrf）"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "oob_check",
            "description": "查询指定 OOB Token 是否收到真实外部回连命中记录（返回带 SHA-256 摘要的确定性回连凭据）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "token": {"type": "string", "description": "oob_generate_token 返回的 token"},
                },
                "required": ["token"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "service_auth_check",
            "description": "中间件与基础设施端口只读握手与未授权访问核验工具：对 Redis/Memcached/Elasticsearch/Docker/Etcd/Nacos/Prometheus/MySQL/PostgreSQL/MongoDB/SSH/FTP/SMTP 执行零破坏只读探活（自动遵守 Program Profile 范围硬护栏）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "目标主机名或 IP"},
                    "service": {
                        "type": "string",
                        "enum": ["redis", "memcached", "mysql", "postgresql", "mongodb", "ssh", "ftp", "smtp", "elasticsearch", "docker_api", "etcd", "kubelet_ro", "prometheus", "nacos"],
                        "description": "待核验的中间件或协议类型",
                    },
                    "port": {"type": "integer", "description": "可选自定义端口，留空使用该服务标准默认端口"},
                },
                "required": ["service"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "mcp_list_tools",
            "description": "查询当前平台已挂载且启用的外部 MCP Server 列表及其暴露的工具清单。",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "mcp_call_tool",
            "description": "通过 JSON-RPC 2.0 协议调用已挂载 MCP Server 上的外部扩展工具（http 或 stdio 传输）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "server": {"type": "string", "description": "MCP 服务 ID 或名称"},
                    "tool_name": {"type": "string", "description": "要调用的 MCP 工具名"},
                    "arguments": {"type": "object", "description": "传递给该 MCP 工具的参数对象"},
                },
                "required": ["server", "tool_name"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "expand_graph_digest",
            "description": "Raw 层按需读取：展开探索图冷归档 Digest 节点，查看被压缩归档的历史意图假设、完整结论、事实与反思。",
            "parameters": {
                "type": "object",
                "properties": {
                    "digest_id": {"type": "string", "description": "冷图摘要节点编号（如 [digest:xxxx] 中的 ID）"},
                },
                "required": ["digest_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "query_sibling_traces",
            "description": "Raw 层按需读取：跨同任务其它 Worker 检索持久化历史执行轨迹（已测 HTTP 请求、命令与意图结论），避免重复发包。",
            "parameters": {
                "type": "object",
                "properties": {
                    "keyword": {"type": "string", "description": "可选过滤关键字（如路径 /api/user、参数名或状态码）"},
                    "host": {"type": "string", "description": "可选域名过滤"},
                    "limit": {"type": "integer", "description": "返回条数上限，默认 15，最大 40"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "audit_k8s_cluster",
            "description": "对 Kubernetes API 执行只读审计：检查 /version 与 /api/v1/namespaces 是否匿名（或给定 Token）可读，返回版本与命名空间清单。",
            "parameters": {
                "type": "object",
                "properties": {
                    "api_url": {"type": "string", "description": "K8s API 地址，如 https://k8s.example.com:6443"},
                    "token": {"type": "string", "description": "可选 Bearer Token（匿名测试留空）"},
                },
                "required": ["api_url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "poc_scaffold",
            "description": "按漏洞类别生成可直接改写的最小无害验证 PoC 骨架（sqli/ssti/lfi/ssrf/idor/jwt/upload/cmdi/race）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "kind": {"type": "string", "description": "漏洞类别：sqli/ssti/lfi/ssrf/idor/jwt/upload/cmdi/race"},
                    "url": {"type": "string", "description": "目标 URL"},
                    "param": {"type": "string", "description": "参数名（默认 id）"},
                    "method": {"type": "string", "description": "HTTP 方法（默认 GET）"},
                    "token": {"type": "string", "description": "可选 Bearer 令牌"},
                    "extra": {"type": "object", "description": "可选扩展参数（callback_url/my_id/other_id 等）"},
                },
                "required": ["kind", "url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "save_script",
            "description": "把一段脚本内容保存到任务工作区 scripts/ 目录（支持 .py/.sh/.js，上限 64KB），供 run_script 复用。",
            "parameters": {
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "脚本文件名（如 check.py）"},
                    "content": {"type": "string", "description": "脚本正文"},
                },
                "required": ["name", "content"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_script",
            "description": "运行任务工作区 scripts/ 下已保存的脚本（按后缀选择 python/bash/node 解释器），继承全部护栏。",
            "parameters": {
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "已保存的脚本文件名"},
                    "args": {"type": "string", "description": "可选命令行参数"},
                    "timeout": {"type": "integer", "description": "超时秒数（默认 60）"},
                },
                "required": ["name"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "http_probe",
            "description": "批量探测/遍历接口（同 http_batch）：URL 或 POST body 用 {p} 占位遍历整数区间，汇总状态码与差异样本。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "带 {p} 占位的请求 URL，或普通 URL 配合 param_name"},
                    "param_name": {"type": "string", "description": "遍历的参数名"},
                    "start": {"type": "integer", "description": "起始值，默认 1"},
                    "end": {"type": "integer", "description": "结束值，默认 10"},
                    "step": {"type": "integer", "description": "步长，默认 1"},
                    "method": {"type": "string", "description": "GET 或 POST"},
                    "data_template": {"type": "string", "description": "POST body 模板"},
                    "delay": {"type": "number", "description": "请求间隔秒"},
                    "max_items": {"type": "integer", "description": "最多请求数"},
                    "interest_contains": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "honeypot_risk_check",
            "description": "根据观测信号评估目标是否为蜜罐/tarpit（响应超时、响应体高度重复、异常凭据被接受、端口泛滥、Banner 复用等），返回风险分与停手建议。",
            "parameters": {
                "type": "object",
                "properties": {
                    "signals": {
                        "type": "object",
                        "description": "观测信号：avg_response_sec/timeout_ratio/probe_count/unique_bodies/status_codes/invalid_cred_successes/open_port_count/same_banner_multi_service/headers_mismatch",
                    },
                },
                "required": ["signals"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "protocol_enumerate",
            "description": "对中间件服务执行只读结构化枚举（redis: INFO/SCAN/DBSIZE；memcached: stats；zookeeper: 4lw；kafka: Metadata 抓 broker/topic；mqtt: 匿名连接并订阅样例消息；soap: WSDL 操作；elasticsearch: _cat 索引/节点；docker_api: 版本与容器列表）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "目标主机名或 IP"},
                    "service": {"type": "string", "description": "服务类型：redis/memcached/zookeeper/kafka/mqtt/soap/elasticsearch/docker_api"},
                    "port": {"type": "integer", "description": "可选端口，留空用该服务默认端口"},
                },
                "required": ["host", "service"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "active_protocol_enum",
            "description": "使用已获取凭据对数据库/中间件执行认证态只读枚举（redis: INFO/SCAN/GET 样本；mysql/postgresql: 版本/库/表；mongodb: 库/集合；ldap: 绑定后目录对象抽样）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "目标主机名或 IP"},
                    "service": {"type": "string", "description": "服务类型：redis/mysql/postgresql/mongodb/ldap"},
                    "port": {"type": "integer", "description": "可选端口"},
                    "username": {"type": "string", "description": "用户名（可选）"},
                    "password": {"type": "string", "description": "口令（可选，不落日志不回显）"},
                    "database": {"type": "string", "description": "可选库名 / LDAP base DN"},
                },
                "required": ["host", "service"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "ssh_exec",
            "description": "使用凭据 SSH 登录目标并执行单条命令并回显 stdout/stderr（主动操作，必须显式 confirm=true 确认）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "目标主机名或 IP"},
                    "port": {"type": "integer", "description": "SSH 端口，默认 22"},
                    "username": {"type": "string", "description": "SSH 用户名"},
                    "password": {"type": "string", "description": "SSH 口令（可选）"},
                    "key_path": {"type": "string", "description": "私钥路径（可选）"},
                    "command": {"type": "string", "description": "要执行的命令（默认 id）"},
                    "confirm": {"type": "boolean", "description": "主动命令执行确认开关，必须为 true"},
                },
                "required": ["host", "username"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "audit_ad_domain",
            "description": "对 Windows AD 域控主机执行只读探测：常见 AD 端口连通性、LDAP 匿名绑定是否成功、是否疑似域控。",
            "parameters": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "域控主机名或 IP"},
                },
                "required": ["host"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "audit_apk_package",
            "description": "对本地 Android .apk 安装包执行自动化静态安全与服务端接口审计（解析 AXML/DEX 提取 API 入双图并检测密钥与风险配置）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "apk_path": {"type": "string", "description": "APK 文件路径"},
                },
                "required": ["apk_path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "inspect_visual_evidence",
            "description": "多模态视觉取证分析：读取受控目录内的页面截图或架构图提取可见模块与报错信息（严禁用于识别或绕过验证码）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "image_path": {"type": "string", "description": "工作目录或存证目录下的图像路径"},
                    "question": {"type": "string", "description": "需要分析的视觉取证问题"},
                },
                "required": ["image_path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "audit_whitebox_source",
            "description": "对任务挂载的白盒源码目录执行静态路由与高危代码汇点（SQL拼接/SSRF/命令执行/反序列化/文件读写）扫描，自动写入双图并派发复现意图。",
            "parameters": {
                "type": "object",
                "properties": {
                    "source_dir": {"type": "string", "description": "源码目录路径"},
                    "base_url": {"type": "string", "description": "对应测试环境或目标基础 URL"},
                },
                "required": ["source_dir"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "audit_firmware_image",
            "description": "对本地固件或网络设备包执行逆向解包与分析：识别容器头、Web 服务、管理面标题、CGI/管理接口与代码风险汇点，并生成 6 大空间测绘指纹查询语句。",
            "parameters": {
                "type": "object",
                "properties": {
                    "firmware_path": {"type": "string", "description": "固件或设备包文件路径"},
                    "vendor": {"type": "string", "description": "可选厂商提示"},
                    "model": {"type": "string", "description": "可选型号提示"},
                },
                "required": ["firmware_path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "propose_cyberspace_candidates",
            "description": "根据逆向提取的固件或网络设备指纹查询空间测绘引擎，将命中资产提交至任务的「待人工确认范围池」（须经用户确认授权范围后才可对公网设备开展复现验证）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "空间测绘指纹查询语句"},
                    "max_results": {"type": "integer", "description": "拉取候选设备上限（1-50，默认 20）"},
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_skill",
            "description": "按需渐进加载已挂载技能包（Skill Package）的主文档 SKILL.md 或 references/、scripts/ 下的专项子手册，获取具体场景的检查清单与利用方法论。",
            "parameters": {
                "type": "object",
                "properties": {
                    "skill_name": {"type": "string", "description": "技能包名称（如 web-api-hunting、firmware-device-audit）"},
                    "file_path": {"type": "string", "default": "SKILL.md", "description": "包内相对路径，默认 SKILL.md，也可填 references/xxx.md"},
                },
                "required": ["skill_name"],
            },
        },
    },
]


REVIEWER_TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "submit_review",
            "description": "提交对当前 Finding 的审核结论。",
            "parameters": {
                "type": "object",
                "properties": {
                    "verdict": {"type": "string", "enum": ["accepted", "ignored", "deepen"], "description": "accepted=进最终列表 / ignored=丢弃 / deepen=线索有价值但利用没打穿，打回让 worker 定向深挖"},
                    "confidence": {"type": "string", "enum": ["confirmed", "likely", "uncertain"], "description": "信度分档"},
                    "severity_final": {"type": "string", "enum": ["严重", "高危", "中危", "低危"], "description": "最终等级，accepted 时必填"},
                    "score": {"type": "number", "description": "0-10 评分，必须落在等级对应区间"},
                    "in_scope": {"type": "boolean", "description": "是否在当前任务 SRC 范围内"},
                    "is_duplicate": {"type": "boolean", "default": False},
                    "ignore_reasons": {"type": "array", "items": {"type": "string"}, "description": "忽略理由，ignored 时必填"},
                    "downgrade_reasons": {"type": "array", "items": {"type": "string"}, "description": "降级理由"},
                    "deepen_directive": {"type": "string", "description": "深挖指令，verdict=deepen 时必填：具体告诉 worker 这一轮要把什么利用链打穿（如：用泄露的 secret 伪造签名调通 /api/order 取出他人订单数据）"},
                    "reviewer_notes": {"type": "string", "description": "判断依据"},
                },
                "required": ["verdict", "confidence", "score", "in_scope", "reviewer_notes"],
            },
        },
    },
]


KILLSWEEP_TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "fofa_search",
            "description": "用 FOFA 语法圈定同款系统并统计规模（走任务所选测绘引擎，非 FOFA 自动翻译）。返回命中总量(size)和样本资产列表（host/title/org）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "FOFA 查询语法，如 title=\"XX系统\" || body=\"特征字符串\""},
                    "edu_only": {"type": "boolean", "description": "是否只统计教育行业(自动叠加 .edu.cn/教育 org 限定)，默认 false 即全网", "default": False},
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "http_request",
            "description": "对某个同款站点发请求，验证它是否同样存在该漏洞（实证通杀）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "method": {"type": "string", "default": "GET"},
                    "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                    "data": {"type": "string"},
                    "json_body": {"type": "object"},
                    "follow_redirects": {"type": "boolean", "default": False, "description": "登录/CAS/SSO 走登录链必须设 true（自动带齐每跳 Cookie）。"},
                    "confirm_destructive": {"type": "boolean", "default": False, "description": "疑似破坏性操作会先暂停反思。确认无害后再设 true。"},
                    "confirm_reason": {"type": "string", "description": "确认时必填：为何无害。"},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_shell",
            "description": "执行 shell 命令（curl 等）辅助验证同款站点。",
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {"type": "string"},
                    "timeout": {"type": "integer"},
                    "confirm_destructive": {"type": "boolean", "default": False, "description": "疑似破坏性操作会先暂停反思。确认无害后再设 true。"},
                    "confirm_reason": {"type": "string", "description": "确认时必填：为何无害。"},
                },
                "required": ["command"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "submit_killsweep",
            "description": "提交通杀分析结论。无论是否可通杀都要调用一次。",
            "parameters": {
                "type": "object",
                "properties": {
                    "is_generic_product": {"type": "boolean", "description": "该系统是否为有指纹特征的通用产品/框架（而非单位自研一次性系统）"},
                    "product_name": {"type": "string", "description": "通用产品/框架名称，如『XX教务系统』『RuoYi框架』；自研系统填『自研/无通用指纹』"},
                    "is_killsweep": {"type": "boolean", "description": "该漏洞是否为这套系统的通用缺陷、可一打一片（代码层缺陷=可通杀；单位个例配置=不可）"},
                    "confidence": {"type": "string", "enum": ["confirmed", "likely", "uncertain"], "description": "通杀判定信度：打了同款站点实证成功=confirmed"},
                    "fofa_query": {"type": "string", "description": "圈定同款系统的最优 FOFA 语法"},
                    "fingerprint": {"type": "string", "description": "指纹依据：用了哪些 title/body/server/favicon 特征"},
                    "asset_count": {"type": "integer", "description": "全网同款资产规模(FOFA size)"},
                    "edu_count": {"type": "integer", "description": "教育行业同款规模"},
                    "verified_url": {"type": "string", "description": "代表性的一个已验证同款站点 URL；实打成功的每个站点都要列进 affected_table 并标 status=verified，这里填其中一个即可"},
                    "verified": {"type": "boolean", "description": "是否至少打通 1 个同款站点并实证同样中招（打通多个时也为 true）"},
                    "affected_table": {
                        "type": "array",
                        "description": "通杀影响明细表：每行是一个学校/单位与对应通杀洞，后端会写入查重库，避免后续重复报同一通杀洞。",
                        "items": {
                            "type": "object",
                            "properties": {
                                "school": {"type": "string", "description": "学校/单位名称；从 org/title/域名推断，未知填待确认"},
                                "url": {"type": "string", "description": "同款系统 URL/host"},
                                "host": {"type": "string", "description": "归一化 host，可不填，后端会补"},
                                "title": {"type": "string", "description": "站点标题"},
                                "vuln_title": {"type": "string", "description": "该学校对应的通杀漏洞标题"},
                                "status": {"type": "string", "enum": ["verified", "candidate"], "description": "verified=已实打复现成功的同款站点（可有多个）；candidate=FOFA圈定同款候选"},
                                "evidence": {"type": "string", "description": "证据/依据，如 FOFA命中、标题特征、验证响应摘要"},
                            },
                            "required": ["school", "url", "vuln_title", "status"],
                        },
                    },
                    "notes": {"type": "string", "description": "结论与批量利用建议；不可通杀时说明原因"},
                },
                "required": ["is_generic_product", "is_killsweep", "confidence", "notes"],
            },
        },
    },
]


ESCALATE_TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "http_request",
            "description": "顺着已确认的入口继续发包，尝试把危害做大（越权写、遍历、改密、接管、命令执行等）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "method": {"type": "string", "default": "GET"},
                    "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                    "data": {"type": "string"},
                    "json_body": {"type": "object"},
                    "follow_redirects": {"type": "boolean", "default": False, "description": "登录/CAS/SSO 走登录链必须设 true（自动带齐每跳 Cookie）。"},
                    "confirm_destructive": {"type": "boolean", "default": False, "description": "疑似破坏性操作会先暂停反思。确认无害后再设 true。"},
                    "confirm_reason": {"type": "string", "description": "确认时必填：为何无害。"},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_shell",
            "description": "执行 shell 命令（curl 等）辅助升级利用。",
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {"type": "string"},
                    "timeout": {"type": "integer"},
                    "confirm_destructive": {"type": "boolean", "default": False, "description": "疑似破坏性操作会先暂停反思。确认无害后再设 true。"},
                    "confirm_reason": {"type": "string", "description": "确认时必填：为何无害。"},
                },
                "required": ["command"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "submit_escalation",
            "description": (
                "仅当你已把原漏洞【实锤升级】——危害等级实际提升，或影响面出现数量级变化（如单点→批量接管/遍历）"
                "——时调用一次，交出升级后的完整证据链。没打穿、原地打转、危害没变，请改调 abandon_escalation。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "vuln_type": {"type": "string", "description": "升级后的漏洞类型，如『任意用户密码重置+账号接管』"},
                    "title": {"type": "string", "description": "升级后的漏洞标题（含归属单位/系统 + 升级后的危害）"},
                    "severity": {"type": "string", "enum": ["严重", "高危", "中危", "低危"], "description": "升级后的最终等级"},
                    "description": {"type": "string", "description": "升级利用链描述：从原入口如何一步步做大危害"},
                    "kill_chain": {
                        "type": "array",
                        "description": "升级攻击链路，逐步：[{method, detail}]",
                        "items": {
                            "type": "object",
                            "properties": {
                                "method": {"type": "string"},
                                "detail": {"type": "string"},
                            },
                        },
                    },
                    "poc": {"type": "string", "description": "完整可复现 PoC（含关键 curl/请求）"},
                    "raw_request": {"type": "string", "description": "关键升级步骤的原始请求"},
                    "raw_response": {"type": "string", "description": "证明升级成功的原始响应（真实成功证据）"},
                    "affected_scope": {"type": "string", "description": "量化影响面，如『2230 名教师+全部学生可被接管』"},
                    "impact_count": {"type": "integer", "description": "可量化的受影响对象数量（遍历/接管规模），无则填 0"},
                },
                "required": ["vuln_type", "title", "severity", "description", "poc", "raw_response"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "abandon_escalation",
            "description": "本次深挖没能显著升级危害（等级没提升、影响面没质变），放弃并说明原因。",
            "parameters": {
                "type": "object",
                "properties": {
                    "reason": {"type": "string", "description": "为什么放弃：试了哪些方向、卡在哪、为何危害没变大"},
                },
                "required": ["reason"],
            },
        },
    },
]


COLLECTOR_QUERY_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "gen_query",
            "description": "产出一条 FOFA 搜索语法，用于本轮目标搜集。",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "可直接调用的 FOFA 查询语法字符串"},
                    "reason": {"type": "string", "description": "一句话说明本轮覆盖的角度"},
                },
                "required": ["query"],
            },
        },
    },
]


COLLECTOR_EDU_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "judge_edu",
            "description": "批量判定资产是否属于中国教育行业（EduSRC 范围）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "results": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
	                                "index": {"type": "integer", "description": "对应输入资产的序号"},
	                                "is_edu": {"type": "boolean"},
	                                "school": {"type": "string", "description": "归属学校/教育机构全称，推断不出可空"},
	                            },
                            "required": ["index", "is_edu"],
                        },
                    },
                },
                "required": ["results"],
            },
        },
    },
]


def _compact_descriptions(value, limit: int = 72, _depth: int = 0):
    """压缩 function schema 里的自然语言描述，保留字段/required/enum 不变。

    OpenAI 兼容 function schema 会随每轮请求一起发送；长 description 是稳定但昂贵的
    prompt。系统提示已覆盖规则细节，这里只保留最短可辨识说明。
    """
    if isinstance(value, list):
        return [_compact_descriptions(item, limit, _depth + 1) for item in value]
    if not isinstance(value, dict):
        return value
    out = {}
    for key, item in value.items():
        if key == "description" and isinstance(item, str):
            if _depth > 2:
                continue
            text = " ".join(item.split())
            out[key] = text[:limit]
        else:
            out[key] = _compact_descriptions(item, limit, _depth + 1)
    return out


TOOL_SCHEMAS = _compact_descriptions(TOOL_SCHEMAS)
if not any(
    (t.get("function") or {}).get("name") == "sandbox_python"
    for t in TOOL_SCHEMAS
    if isinstance(t, dict)
):
    TOOL_SCHEMAS.append({
        "type": "function",
        "function": {
            "name": "sandbox_python",
            "description": "在隔离沙盒执行短 Python 脚本（解析/签名/分析/断言），可通过 args 读取 inputs。",
            "parameters": {
                "type": "object",
                "properties": {
                    "code": {"type": "string", "description": "Python 脚本代码"},
                    "inputs": {"type": "object", "description": "可选 JSON 参数，脚本内用 args 访问"},
                    "timeout": {"type": "integer", "description": "超时秒数（1-90）"},
                },
                "required": ["code"],
            },
        },
    })

_V3_CAPABILITY_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "authz_matrix_check",
            "description": "多角色权限矩阵与语义 JSON 差分审计（自动检测越权与未授权暴露）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "endpoints": {"type": "array", "items": {"type": "object"}, "description": "待核验接口列表"},
                    "role_headers": {"type": "object", "description": "各角色请求头字典"},
                    "owner_role": {"type": "string", "description": "资源归属基线角色名"},
                },
                "required": ["endpoints", "role_headers"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "concurrency_race_check",
            "description": "屏障同步并发请求检测 TOCTOU / 竞态双花边界（上限 25 并发）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "目标接口 URL"},
                    "method": {"type": "string", "description": "HTTP 方法"},
                    "headers": {"type": "object", "description": "请求头"},
                    "json_body": {"type": "object", "description": "JSON 请求体"},
                    "concurrency": {"type": "integer", "description": "并发数（2-25）"},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "static_to_dynamic_bridge",
            "description": "灰白盒源码/JS 路由与危险汇点提取，直接产出动态验证线索。",
            "parameters": {
                "type": "object",
                "properties": {
                    "source_text": {"type": "string", "description": "源码或 JS 片段"},
                    "base_url": {"type": "string", "description": "目标基础 URL"},
                    "filename": {"type": "string", "description": "来源文件名"},
                },
                "required": ["source_text"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "browser_runtime_audit",
            "description": "Playwright/CDP SPA 运行时接口、WebStorage 与 postMessage 审计。",
            "parameters": {
                "type": "object",
                "properties": {"url": {"type": "string", "description": "SPA 页面 URL"}},
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "risk_chain_synthesize",
            "description": "图驱动多跳攻击链合成，关联低中危事实升级为高危验证计划。",
            "parameters": {
                "type": "object",
                "properties": {"facts": {"type": "array", "items": {"type": "object"}, "description": "事实/线索列表"}},
                "required": ["facts"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "graphql_audit",
            "description": "GraphQL 匿名内省、批量查询与敏感字段权限审计。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "GraphQL 端点 URL"},
                    "headers": {"type": "object", "description": "请求头"},
                    "sample_query": {"type": "string", "description": "可选敏感字段核验查询"},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "websocket_origin_audit",
            "description": "WebSocket 跨站 Origin 握手（CSWSH）边界检查。",
            "parameters": {
                "type": "object",
                "properties": {
                    "ws_url": {"type": "string", "description": "ws:// 或 wss:// 地址"},
                    "evil_origin": {"type": "string", "description": "测试用跨站 Origin"},
                },
                "required": ["ws_url"],
            },
        },
    },
]
_existing_tool_names = {
    (t.get("function") or {}).get("name") for t in TOOL_SCHEMAS if isinstance(t, dict)
}
for _cap_schema in _V3_CAPABILITY_SCHEMAS:
    _cname = (_cap_schema.get("function") or {}).get("name")
    if _cname not in _existing_tool_names:
        TOOL_SCHEMAS.append(_cap_schema)
        _existing_tool_names.add(_cname)
JS_ANALYZER_TOOL_SCHEMAS = _compact_descriptions(JS_ANALYZER_TOOL_SCHEMAS)
SESSION_TOOL_SCHEMAS = _compact_descriptions(SESSION_TOOL_SCHEMAS)
# 向后兼容别名（历史命名，全模式已可用）。
REVIEWER_TOOL_SCHEMAS = _compact_descriptions(REVIEWER_TOOL_SCHEMAS)
KILLSWEEP_TOOL_SCHEMAS = _compact_descriptions(KILLSWEEP_TOOL_SCHEMAS)
ESCALATE_TOOL_SCHEMAS = _compact_descriptions(ESCALATE_TOOL_SCHEMAS)
COLLECTOR_QUERY_SCHEMAS = _compact_descriptions(COLLECTOR_QUERY_SCHEMAS)
COLLECTOR_EDU_SCHEMAS = _compact_descriptions(COLLECTOR_EDU_SCHEMAS)
