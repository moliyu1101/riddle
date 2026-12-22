"""60+ Component / Framework Fingerprints & EOL Profile Registry.

Detects web servers, app containers, FTP/SSH services, Java/PHP/Python/Node
frameworks, middleware, DevOps platforms, CMS, OA/ERP, VPN/gateways, and mail
systems from HTTP headers, banners, URLs, and response bodies — including
explicit EOL detection with the rule: **EOL 平台 ≠ 无新洞**.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ComponentRule:
    id: str
    display_name: str
    category: str
    cpe_keyword: str
    keywords: tuple[str, ...]
    version_patterns: tuple[str, ...] = ()
    eol_max_version: str = ""  # e.g. "8.5.99" means versions <= 8.5.99 are EOL
    eol_note: str = ""
    baseline_cves: tuple[dict[str, Any], ...] = field(default_factory=tuple)


def _ver_nums(ver: str) -> tuple[int, ...]:
    nums = [int(n) for n in re.findall(r"\d+", str(ver or ""))[:4]]
    return tuple(nums)


def _is_eol_version(detected: str, eol_max: str) -> bool:
    if not detected or not eol_max:
        return False
    a, b = list(_ver_nums(detected)), list(_ver_nums(eol_max))
    if not a or not b:
        return False
    width = max(len(a), len(b))
    a.extend([0] * (width - len(a)))
    b.extend([0] * (width - len(b)))
    return a <= b


COMPONENT_FINGERPRINTS: tuple[ComponentRule, ...] = (
    # --- Web Servers & App Containers ---
    ComponentRule(
        id="srv_iis", display_name="Microsoft IIS", category="web_server", cpe_keyword="internet_information_services",
        keywords=("microsoft-iis", "iis/", "x-aspnet-version", "iis windows server"),
        version_patterns=(r"microsoft-iis/(\d+(?:\.\d+)+)", r"\biis[/\s]+(\d+(?:\.\d+)+)"),
        eol_max_version="8.5.99",
        eol_note="IIS 6.0 / 7.x / 8.x 已停止主流支持（EOL 平台 ≠ 无新洞：仍需核查最新披露 CVE、HTTP.sys/WebDAV/短文件名及历史高危漏洞）。",
        baseline_cves=(
            {"cve_id": "CVE-2017-7269", "cvss": 9.8, "summary": "IIS 6.0 WebDAV ScStoragePathFromUrl 栈溢出（仅作版本/特征核验参考）"},
            {"cve_id": "CVE-2015-1635", "cvss": 9.8, "summary": "HTTP.sys Range 头远程代码执行（MS15-034，只读状态检查）"},
            {"cve_id": "CVE-2021-31166", "cvss": 9.8, "summary": "HTTP Protocol Stack 远程代码执行"},
        ),
    ),
    ComponentRule(
        id="srv_tomcat", display_name="Apache Tomcat", category="app_server", cpe_keyword="apache tomcat",
        keywords=("apache tomcat", "apache-coyote", "tomcat/", "jsessionid="),
        version_patterns=(r"apache tomcat[/\s]+(\d+(?:\.\d+)+)", r"tomcat[/\s]+(\d+(?:\.\d+)+)"),
        eol_max_version="8.5.99",
        eol_note="Tomcat 7.x / 8.0 / 8.5 已 EOL（EOL 平台 ≠ 无新洞：仍需并行联网核查最新披露如部分路径校验、PUT/AJP、管理台弱口令与近期 CVE）。",
        baseline_cves=(
            {"cve_id": "CVE-2025-24813", "cvss": 9.8, "summary": "Apache Tomcat 部分 PUT 路径等价与反序列化风险（近期披露，核查版本与配置）"},
            {"cve_id": "CVE-2020-1938", "cvss": 9.8, "summary": "Apache Tomcat AJP Ghostcat 文件读取/包含"},
            {"cve_id": "CVE-2017-12615", "cvss": 8.1, "summary": "Apache Tomcat PUT 方法任意文件写入"},
        ),
    ),
    ComponentRule(
        id="srv_serv_u", display_name="SolarWinds Serv-U", category="file_server", cpe_keyword="serv-u",
        keywords=("serv-u", "serv-u ftp", "rhinosoft", "serv-u/"),
        version_patterns=(r"serv-u[/\s]+(\d+(?:\.\d+)+)", r"serv-u\s+ftp\s+server\s+v?(\d+(?:\.\d+)+)"),
        eol_max_version="15.3.99",
        eol_note="Serv-U 老版本长期存在高危与目录穿越披露（EOL 平台 ≠ 无新洞：必须联网核查最新披露 CVE 与 PoC/验证参考）。",
        baseline_cves=(
            {"cve_id": "CVE-2024-28995", "cvss": 8.6, "summary": "SolarWinds Serv-U 目录穿越导致任意文件读取"},
            {"cve_id": "CVE-2021-35211", "cvss": 9.8, "summary": "SolarWinds Serv-U SSH 服务远程代码执行"},
        ),
    ),
    ComponentRule(
        id="srv_nginx", display_name="Nginx", category="web_server", cpe_keyword="nginx",
        keywords=("server: nginx", "nginx/", "openresty"),
        version_patterns=(r"nginx/(\d+(?:\.\d+)+)", r"openresty/(\d+(?:\.\d+)+)"),
        eol_max_version="1.22.99",
        eol_note="Nginx 旧分支已停止安全维护，需排查配置错误（alias 穿越、CRLF）与最新 CVE。",
    ),
    ComponentRule(
        id="srv_apache", display_name="Apache HTTP Server", category="web_server", cpe_keyword="apache http_server",
        keywords=("apache/", "server: apache"),
        version_patterns=(r"apache/(\d+(?:\.\d+)+)",),
        eol_max_version="2.4.51",
        eol_note="Apache HTTPd 旧版本存在路径穿越与模块漏洞风险，需联网查询最新披露。",
        baseline_cves=(
            {"cve_id": "CVE-2021-41773", "cvss": 9.8, "summary": "Apache HTTP Server 2.4.49 路径穿越与 RCE"},
        ),
    ),
    ComponentRule(
        id="srv_openssh", display_name="OpenSSH", category="infra_service", cpe_keyword="openssh",
        keywords=("openssh_", "openssh/"),
        version_patterns=(r"openssh[_/\s]+(\d+\.\d+(?:p\d+)?)",),
        eol_max_version="9.7",
        eol_note="OpenSSH 旧版本需关注 regreSSHion 等最新披露漏洞。",
        baseline_cves=(
            {"cve_id": "CVE-2024-6387", "cvss": 8.1, "summary": "OpenSSH regreSSHion 信号处理竞态条件 RCE"},
        ),
    ),
    ComponentRule(
        id="srv_weblogic", display_name="Oracle WebLogic", category="app_server", cpe_keyword="weblogic server",
        keywords=("weblogic", "wls wsdl", "/console/login/loginform.jsp"),
        version_patterns=(r"weblogic\s*(?:server)?[/\s]+(\d+(?:\.\d+)+)",),
        eol_max_version="12.2.1.3",
        eol_note="WebLogic 历史与近期反序列化/未授权绕过频繁（EOL 平台 ≠ 无新洞）。",
        baseline_cves=(
            {"cve_id": "CVE-2020-14882", "cvss": 9.8, "summary": "WebLogic 控制台未授权访问绕过"},
            {"cve_id": "CVE-2023-21839", "cvss": 7.5, "summary": "WebLogic IIOP/T3 远程漏洞"},
        ),
    ),
    ComponentRule(
        id="srv_jboss", display_name="JBoss / WildFly", category="app_server", cpe_keyword="jboss",
        keywords=("jboss", "wildfly", "/jmx-console/", "x-powered-by: undertow"),
        version_patterns=(r"(?:jboss|wildfly)[/\s]+(\d+(?:\.\d+)+)",),
        eol_max_version="6.4.99",
        eol_note="JBoss 老版本管理控制台与反序列化风险极高。",
    ),
    ComponentRule(
        id="srv_jetty", display_name="Eclipse Jetty", category="app_server", cpe_keyword="jetty",
        keywords=("jetty(", "server: jetty"),
        version_patterns=(r"jetty[\(\s/]+(\d+(?:\.\d+)+)",),
        eol_max_version="9.4.99",
        eol_note="Jetty 9.x 已 EOL，需关注路径规范化与 HTTP/2 披露。",
    ),
    ComponentRule(
        id="srv_resin", display_name="Caucho Resin", category="app_server", cpe_keyword="resin",
        keywords=("resin/", "server: resin"),
        version_patterns=(r"resin/(\d+(?:\.\d+)+)",),
        eol_max_version="4.0.99",
        eol_note="Resin 旧版本存在文件读取/SSRF 等风险。",
    ),
    ComponentRule(
        id="srv_glassfish", display_name="GlassFish / Payara", category="app_server", cpe_keyword="glassfish",
        keywords=("glassfish", "payara"),
        version_patterns=(r"(?:glassfish|payara)[/\s]+(\d+(?:\.\d+)+)",),
    ),
    ComponentRule(
        id="srv_caddy", display_name="Caddy", category="web_server", cpe_keyword="caddy",
        keywords=("server: caddy",),
        version_patterns=(r"caddy[/\s]+v?(\d+(?:\.\d+)+)",),
    ),
    ComponentRule(
        id="srv_tengine", display_name="Tengine", category="web_server", cpe_keyword="tengine",
        keywords=("tengine/",),
        version_patterns=(r"tengine/(\d+(?:\.\d+)+)",),
    ),
    ComponentRule(
        id="srv_lighttpd", display_name="lighttpd", category="web_server", cpe_keyword="lighttpd",
        keywords=("lighttpd/",),
        version_patterns=(r"lighttpd/(\d+(?:\.\d+)+)",),
    ),
    ComponentRule(
        id="srv_vsftpd", display_name="vsftpd", category="file_server", cpe_keyword="vsftpd",
        keywords=("vsftpd",),
        version_patterns=(r"vsftpd\s+(\d+(?:\.\d+)+)",),
        eol_max_version="2.3.4",
        eol_note="vsftpd 旧版本需排查历史后门及配置风险。",
    ),
    ComponentRule(
        id="srv_proftpd", display_name="ProFTPD", category="file_server", cpe_keyword="proftpd",
        keywords=("proftpd",),
        version_patterns=(r"proftpd\s+(\d+(?:\.\d+)+)",),
    ),
    # --- Languages & Web Frameworks ---
    ComponentRule(
        id="framework_springboot", display_name="Spring Boot", category="framework", cpe_keyword="spring boot",
        keywords=("springboot", "spring boot", "whitelabel error page", "/actuator"),
        version_patterns=(r"spring\s*boot[/\s]+v?(\d+(?:\.\d+)+)",),
        eol_max_version="2.7.99",
        eol_note="Spring Boot 2.x 已结束开源支持（EOL 平台 ≠ 无新洞），关注 Actuator 端点与依赖 CVE。",
        baseline_cves=(
            {"cve_id": "CVE-2022-22965", "cvss": 9.8, "summary": "Spring4Shell 参数绑定 RCE"},
        ),
    ),
    ComponentRule(
        id="framework_springcloud", display_name="Spring Cloud Gateway", category="framework", cpe_keyword="spring cloud gateway",
        keywords=("spring cloud gateway", "x-spring-cloud", "/actuator/gateway"),
        version_patterns=(r"spring\s*cloud[/\s]+(\d+(?:\.\d+)+)",),
        baseline_cves=(
            {"cve_id": "CVE-2022-22947", "cvss": 10.0, "summary": "Spring Cloud Gateway Actuator SpEL 注入"},
        ),
    ),
    ComponentRule(
        id="framework_struts2", display_name="Apache Struts2", category="framework", cpe_keyword="apache struts",
        keywords=("struts2", "struts.apache.org", ".action", "org.apache.struts"),
        version_patterns=(r"struts[/\s]+(\d+(?:\.\d+)+)",),
        eol_max_version="2.5.99",
        eol_note="Struts2 2.3/2.5 已 EOL（EOL 平台 ≠ 无新洞），需联网核查 S2-066/S2-067 等最新披露。",
    ),
    ComponentRule(
        id="comp_shiro", display_name="Apache Shiro", category="component", cpe_keyword="apache shiro",
        keywords=("rememberme=", "shiro", "deleteme"),
        version_patterns=(r"shiro[/\s]+(\d+(?:\.\d+)+)",),
        eol_max_version="1.13.99",
        eol_note="Shiro 1.x 已 EOL，需关注认证绕过与密钥硬编码漏洞。",
    ),
    ComponentRule(
        id="comp_fastjson", display_name="Alibaba Fastjson", category="component", cpe_keyword="fastjson",
        keywords=("fastjson", "com.alibaba.fastjson"),
        version_patterns=(r"fastjson[/\s]+(\d+(?:\.\d+)+)",),
        eol_max_version="1.2.80",
        eol_note="Fastjson 1.2.x 已停止活跃更新，关注 autoType 绕过链。",
    ),
    ComponentRule(
        id="comp_log4j", display_name="Apache Log4j", category="component", cpe_keyword="apache log4j",
        keywords=("log4j", "org.apache.logging.log4j"),
        version_patterns=(r"log4j[/\s-]+(\d+(?:\.\d+)+)",),
        eol_max_version="2.16.0",
        eol_note="Log4j2 旧版本存在 JNDI 注入风险。",
        baseline_cves=(
            {"cve_id": "CVE-2021-44228", "cvss": 10.0, "summary": "Log4Shell JNDI 远程代码执行"},
        ),
    ),
    ComponentRule(
        id="framework_thinkphp", display_name="ThinkPHP", category="framework", cpe_keyword="thinkphp",
        keywords=("thinkphp", "think_template", "x-powered-by: thinkphp"),
        version_patterns=(r"thinkphp[/\s]+v?(\d+(?:\.\d+)+)",),
        eol_max_version="5.1.99",
        eol_note="ThinkPHP 3.x/5.x 已停止支持（EOL 平台 ≠ 无新洞），关注路由与反序列化。",
    ),
    ComponentRule(
        id="framework_fastadmin", display_name="FastAdmin", category="framework", cpe_keyword="fastadmin",
        keywords=("fastadmin",),
    ),
    ComponentRule(
        id="framework_laravel", display_name="Laravel", category="framework", cpe_keyword="laravel",
        keywords=("laravel_session", "xsrf-token", "laravel"),
        version_patterns=(r"laravel[/\s]+v?(\d+(?:\.\d+)+)",),
        eol_max_version="9.99.99",
    ),
    ComponentRule(
        id="framework_php", display_name="PHP", category="runtime", cpe_keyword="php",
        keywords=("x-powered-by: php", "php/"),
        version_patterns=(r"php/(\d+(?:\.\d+)+)",),
        eol_max_version="8.0.99",
        eol_note="PHP 7.x / 8.0 已 EOL（EOL 平台 ≠ 无新洞），需联网核查最新披露 CVE（如 CGI 参数注入等）。",
        baseline_cves=(
            {"cve_id": "CVE-2024-4577", "cvss": 9.8, "summary": "Windows PHP-CGI 参数注入远程代码执行"},
        ),
    ),
    ComponentRule(
        id="framework_aspnet", display_name="ASP.NET", category="runtime", cpe_keyword="asp.net",
        keywords=("x-aspnet-version", "asp.net", "__viewstate"),
        version_patterns=(r"x-aspnet-version:\s*(\d+(?:\.\d+)+)",),
    ),
    ComponentRule(
        id="framework_django", display_name="Django", category="framework", cpe_keyword="django",
        keywords=("csrfmiddlewaretoken", "django"),
        version_patterns=(r"django[/\s]+(\d+(?:\.\d+)+)",),
    ),
    ComponentRule(
        id="framework_flask", display_name="Flask / Werkzeug", category="framework", cpe_keyword="flask",
        keywords=("werkzeug/", "flask"),
        version_patterns=(r"werkzeug/(\d+(?:\.\d+)+)",),
    ),
    ComponentRule(
        id="framework_fastapi", display_name="FastAPI / Uvicorn", category="framework", cpe_keyword="fastapi",
        keywords=("server: uvicorn", "fastapi", "/openapi.json"),
    ),
    ComponentRule(
        id="framework_nextjs", display_name="Next.js", category="framework", cpe_keyword="next.js",
        keywords=("x-powered-by: next.js", "__next_data__", "/_next/static"),
        version_patterns=(r"next\.js[/\s]+v?(\d+(?:\.\d+)+)",),
        baseline_cves=(
            {"cve_id": "CVE-2025-29927", "cvss": 9.1, "summary": "Next.js Middleware x-middleware-subrequest 鉴权绕过"},
        ),
    ),
    ComponentRule(
        id="framework_nuxt", display_name="Nuxt.js", category="framework", cpe_keyword="nuxt",
        keywords=("__nuxt__", "/_nuxt/"),
    ),
    ComponentRule(
        id="framework_express", display_name="Express.js", category="framework", cpe_keyword="express",
        keywords=("x-powered-by: express",),
    ),
    ComponentRule(
        id="framework_ruoyi", display_name="RuoYi 若依", category="framework", cpe_keyword="ruoyi",
        keywords=("若依", "ruoyi", "ry-", "若依管理"),
        version_patterns=(r"ruoyi[/\s]+v?(\d+(?:\.\d+)+)",),
    ),
    ComponentRule(
        id="framework_jeecg", display_name="JeecgBoot", category="framework", cpe_keyword="jeecgboot",
        keywords=("jeecg", "jeecg-boot", "jeecgboot"),
        version_patterns=(r"jeecg-?boot[/\s]+v?(\d+(?:\.\d+)+)",),
    ),
    # --- Middleware, Data, Observability ---
    ComponentRule(
        id="mw_nacos", display_name="Alibaba Nacos", category="middleware", cpe_keyword="nacos",
        keywords=("nacos", "/nacos/"),
        version_patterns=(r"nacos[/\s]+v?(\d+(?:\.\d+)+)",),
        baseline_cves=(
            {"cve_id": "CVE-2021-29441", "cvss": 9.8, "summary": "Nacos 默认 User-Agent 认证绕过"},
        ),
    ),
    ComponentRule(
        id="mw_druid", display_name="Alibaba Druid", category="middleware", cpe_keyword="druid",
        keywords=("druid", "/druid/index"),
    ),
    ComponentRule(
        id="api_swagger", display_name="Swagger / OpenAPI", category="api", cpe_keyword="swagger",
        keywords=("swagger-ui", "swagger-ui.html", "/v2/api-docs", "/v3/api-docs"),
    ),
    ComponentRule(
        id="mw_grafana", display_name="Grafana", category="observability", cpe_keyword="grafana",
        keywords=("grafana",),
        version_patterns=(r"grafana[/\s]+v?(\d+(?:\.\d+)+)",),
    ),
    ComponentRule(
        id="mw_kibana", display_name="Elastic Kibana", category="observability", cpe_keyword="kibana",
        keywords=("kibana", "kbn-name"),
        version_patterns=(r"kibana[/\s]+(\d+(?:\.\d+)+)",),
    ),
    ComponentRule(
        id="mw_elasticsearch", display_name="Elasticsearch", category="database", cpe_keyword="elasticsearch",
        keywords=("elasticsearch", "you know, for search"),
        version_patterns=(r"\"number\"\s*:\s*\"(\d+(?:\.\d+)+)\"",),
    ),
    ComponentRule(
        id="mw_xxl_job", display_name="XXL-JOB", category="middleware", cpe_keyword="xxl-job",
        keywords=("xxl-job", "xxl_job"),
    ),
    ComponentRule(
        id="mw_minio", display_name="MinIO", category="storage", cpe_keyword="minio",
        keywords=("minio", "x-amz-request-id"),
    ),
    ComponentRule(
        id="mw_rabbitmq", display_name="RabbitMQ", category="middleware", cpe_keyword="rabbitmq",
        keywords=("rabbitmq", "rabbitmq management"),
    ),
    ComponentRule(
        id="mw_redis", display_name="Redis", category="database", cpe_keyword="redis",
        keywords=("redis_version", "-err wrong number of arguments"),
        version_patterns=(r"redis_version:(\d+(?:\.\d+)+)",),
    ),
    ComponentRule(
        id="db_phpmyadmin", display_name="phpMyAdmin", category="database", cpe_keyword="phpmyadmin",
        keywords=("phpmyadmin",),
        version_patterns=(r"phpmyadmin[/\s]+(\d+(?:\.\d+)+)",),
    ),
    ComponentRule(
        id="mw_zabbix", display_name="Zabbix", category="observability", cpe_keyword="zabbix",
        keywords=("zabbix", "zbx_session"),
        version_patterns=(r"zabbix[/\s]+(\d+(?:\.\d+)+)",),
    ),
    ComponentRule(
        id="mw_prometheus", display_name="Prometheus", category="observability", cpe_keyword="prometheus",
        keywords=("prometheus time series", "/graph?g0."),
    ),
    ComponentRule(
        id="mw_activemq", display_name="Apache ActiveMQ", category="middleware", cpe_keyword="activemq",
        keywords=("activemq", "x-activemq"),
        version_patterns=(r"activemq[/\s]+(\d+(?:\.\d+)+)",),
        baseline_cves=(
            {"cve_id": "CVE-2023-46604", "cvss": 10.0, "summary": "ActiveMQ OpenWire 远程代码执行"},
        ),
    ),
    ComponentRule(
        id="mw_solr", display_name="Apache Solr", category="middleware", cpe_keyword="apache solr",
        keywords=("apache solr", "/solr/admin"),
        version_patterns=(r"solr[/\s]+(\d+(?:\.\d+)+)",),
    ),
    # --- DevOps & Collaboration ---
    ComponentRule(
        id="devops_jenkins", display_name="Jenkins", category="devops", cpe_keyword="jenkins",
        keywords=("jenkins", "x-jenkins"),
        version_patterns=(r"x-jenkins:\s*(\d+(?:\.\d+)+)",),
        baseline_cves=(
            {"cve_id": "CVE-2024-23897", "cvss": 9.8, "summary": "Jenkins CLI 任意文件读取"},
        ),
    ),
    ComponentRule(
        id="devops_gitlab", display_name="GitLab", category="devops", cpe_keyword="gitlab",
        keywords=("gitlab", "_gitlab_session"),
        version_patterns=(r"gitlab[/\s]+(\d+(?:\.\d+)+)",),
    ),
    ComponentRule(
        id="devops_harbor", display_name="Harbor", category="devops", cpe_keyword="harbor",
        keywords=("harbor", "x-harbor-"),
    ),
    ComponentRule(
        id="devops_nexus", display_name="Sonatype Nexus", category="devops", cpe_keyword="nexus repository",
        keywords=("nexus repository", "nx-anti-csrf-token"),
        version_patterns=(r"nexus/(\d+(?:\.\d+)+)",),
    ),
    ComponentRule(
        id="devops_confluence", display_name="Atlassian Confluence", category="collab", cpe_keyword="confluence",
        keywords=("confluence", "ajs-confluence"),
        version_patterns=(r"confluence[/\s]+(\d+(?:\.\d+)+)",),
        baseline_cves=(
            {"cve_id": "CVE-2023-22515", "cvss": 9.8, "summary": "Confluence 损坏的访问控制未授权创建管理员"},
        ),
    ),
    ComponentRule(
        id="devops_jira", display_name="Atlassian Jira", category="collab", cpe_keyword="jira",
        keywords=("atlassian.jira", "seraph.os.cookie", "jira"),
    ),
    ComponentRule(
        id="devops_sonarqube", display_name="SonarQube", category="devops", cpe_keyword="sonarqube",
        keywords=("sonarqube", "xsrf-token"),
    ),
    ComponentRule(
        id="devops_jumpserver", display_name="JumpServer", category="ops", cpe_keyword="jumpserver",
        keywords=("jumpserver",),
    ),
    ComponentRule(
        id="devops_1panel", display_name="1Panel", category="ops", cpe_keyword="1panel",
        keywords=("1panel",),
    ),
    ComponentRule(
        id="devops_baota", display_name="宝塔面板 BT-Panel", category="ops", cpe_keyword="bt-panel",
        keywords=("bt-panel", "宝塔linux面板", "宝塔windows面板"),
    ),
    # --- CMS ---
    ComponentRule(
        id="cms_wordpress", display_name="WordPress", category="cms", cpe_keyword="wordpress",
        keywords=("wordpress", "wp-content", "wp-login"),
        version_patterns=(r"wordpress\s*(\d+(?:\.\d+)+)",),
    ),
    ComponentRule(
        id="cms_drupal", display_name="Drupal", category="cms", cpe_keyword="drupal",
        keywords=("x-generator: drupal", "drupal.settings", "/sites/default/files"),
        version_patterns=(r"drupal\s*(\d+(?:\.\d+)+)",),
    ),
    ComponentRule(
        id="cms_joomla", display_name="Joomla", category="cms", cpe_keyword="joomla",
        keywords=("joomla!", "/media/jui/", "com_content"),
    ),
    ComponentRule(
        id="cms_dedecms", display_name="DedeCMS", category="cms", cpe_keyword="dedecms",
        keywords=("dedecms", "dedeajax"),
        eol_max_version="5.7.99",
        eol_note="DedeCMS 5.7 停止官方活跃更新（EOL 平台 ≠ 无新洞），关注后台与变量覆盖风险。",
    ),
    ComponentRule(
        id="cms_discuz", display_name="Discuz!", category="cms", cpe_keyword="discuz",
        keywords=("discuz", "discuz_"),
    ),
    # --- OA / ERP / Edu / Mail / SSO / VPN ---
    ComponentRule(
        id="oa_seeyon", display_name="致远 Seeyon OA", category="oa", cpe_keyword="seeyon",
        keywords=("seeyon", "致远", "/seeyon/"),
    ),
    ComponentRule(
        id="oa_weaver", display_name="泛微 Weaver OA", category="oa", cpe_keyword="weaver e-cology",
        keywords=("泛微", "weaver", "/weaver/", "ecology"),
    ),
    ComponentRule(
        id="oa_tongda", display_name="通达 Tongda OA", category="oa", cpe_keyword="tongda oa",
        keywords=("通达", "tongda", "/ispirit/"),
    ),
    ComponentRule(
        id="oa_landray", display_name="蓝凌 Landray OA", category="oa", cpe_keyword="landray ekp",
        keywords=("landray", "蓝凌", "/ekp/"),
    ),
    ComponentRule(
        id="erp_kingdee", display_name="金蝶 Kingdee", category="erp", cpe_keyword="kingdee",
        keywords=("kingdee", "金蝶", "/k3cloud/"),
    ),
    ComponentRule(
        id="erp_yonyou", display_name="用友 Yonyou NC", category="erp", cpe_keyword="yonyou",
        keywords=("yonyou", "用友", "/nccloud/", "/u8cloud/"),
    ),
    ComponentRule(
        id="sso_cas", display_name="统一身份认证 CAS", category="sso", cpe_keyword="apereo cas",
        keywords=("统一身份认证", "统一认证", "cas/login", "/cas/", "single sign"),
    ),
    ComponentRule(
        id="mail_coremail", display_name="Coremail", category="mail", cpe_keyword="coremail",
        keywords=("coremail", "/coremail/"),
    ),
    ComponentRule(
        id="mail_exchange", display_name="Microsoft Exchange", category="mail", cpe_keyword="exchange server",
        keywords=("exchange", "owa/auth", "/owa/"),
    ),
    ComponentRule(
        id="mail_eyou", display_name="亿邮 Eyou", category="mail", cpe_keyword="eyou",
        keywords=("eyou", "亿邮"),
    ),
    ComponentRule(
        id="vpn_cisco", display_name="Cisco AnyConnect / SSLVPN", category="vpn", cpe_keyword="cisco adaptive security appliance",
        keywords=("sslvpn", "/+cscoe+/", "anyconnect"),
    ),
    ComponentRule(
        id="vpn_sangfor", display_name="深信服 Sangfor VPN", category="vpn", cpe_keyword="sangfor",
        keywords=("sangfor", "深信服", "/por/login"),
    ),
    ComponentRule(
        id="vpn_fortigate", display_name="Fortinet FortiGate", category="vpn", cpe_keyword="fortios",
        keywords=("fortigate", "fortios", "/remote/login"),
    ),
    ComponentRule(
        id="vpn_citrix", display_name="Citrix NetScaler ADC", category="vpn", cpe_keyword="citrix netscaler",
        keywords=("citrix", "netscaler", "ns_af="),
    ),
    ComponentRule(
        id="vpn_f5", display_name="F5 BIG-IP", category="vpn", cpe_keyword="f5 big-ip",
        keywords=("bigipserver", "tmui/login.jsp", "f5 big-ip"),
    ),
    ComponentRule(
        id="vpn_webvpn", display_name="WebVPN", category="vpn", cpe_keyword="webvpn",
        keywords=("webvpn",),
    ),
    ComponentRule(
        id="edu_jwgl", display_name="强智教务系统", category="edu", cpe_keyword="jwgl",
        keywords=("强智", "jwgl", "教务系统", "academic"),
    ),
    ComponentRule(
        id="edu_zhengfang", display_name="正方教务系统", category="edu", cpe_keyword="zfsoft",
        keywords=("正方", "zfsoft", "/jwglxt/"),
    ),
    ComponentRule(
        id="edu_freshman", display_name="高校迎新系统", category="edu", cpe_keyword="freshman",
        keywords=("迎新", "yxxt", "新生报到"),
    ),
    ComponentRule(
        id="tool_alist", display_name="AList / OpenList", category="storage", cpe_keyword="alist",
        keywords=("alist", "openlist", "x-alist"),
    ),
    ComponentRule(
        id="tool_roundcube", display_name="Roundcube Webmail", category="mail", cpe_keyword="roundcube",
        keywords=("roundcube", "roundcube_sessid"),
    ),
)


_RULE_MAP: dict[str, ComponentRule] = {r.id: r for r in COMPONENT_FINGERPRINTS}


def get_component_rule(rule_id: str) -> ComponentRule | None:
    return _RULE_MAP.get(str(rule_id or ""))


def list_component_rules() -> list[dict[str, Any]]:
    return [
        {
            "id": r.id,
            "display_name": r.display_name,
            "category": r.category,
            "cpe_keyword": r.cpe_keyword,
            "keywords": list(r.keywords),
            "eol_max_version": r.eol_max_version,
            "eol_note": r.eol_note,
            "baseline_cve_count": len(r.baseline_cves),
        }
        for r in COMPONENT_FINGERPRINTS
    ]


def detect_component_signals(
    text: str = "",
    *,
    headers: dict[str, Any] | None = None,
    url: str = "",
) -> list[dict[str, Any]]:
    """Detect 60+ framework/component signals, extract versions, and flag EOL platforms."""
    hdr_blob = " ".join(f"{k}: {v}" for k, v in (headers or {}).items())
    blob = " ".join(part for part in (url, hdr_blob, text[:25000]) if part)
    low = blob.lower()
    if not low.strip():
        return []

    hits: list[dict[str, Any]] = []
    seen: set[str] = set()
    for rule in COMPONENT_FINGERPRINTS:
        matched_kw = next((kw for kw in rule.keywords if kw in low), "")
        if not matched_kw:
            continue
        if rule.id in seen:
            continue
        seen.add(rule.id)
        version = ""
        for pat in rule.version_patterns:
            m = re.search(pat, blob, re.IGNORECASE)
            if m:
                version = m.group(1)
                break
        is_eol = _is_eol_version(version, rule.eol_max_version) if (version and rule.eol_max_version) else False
        eol_warning = ""
        if is_eol:
            eol_warning = f"{rule.display_name} {version} 属于 EOL 平台（EOL 平台 ≠ 无新洞）：{rule.eol_note}"
        elif rule.eol_max_version and not version:
            eol_warning = f"检测到 {rule.display_name}（版本未知）：请确认是否属 EOL 分支；EOL 平台 ≠ 无新洞。"
        hits.append(
            {
                "id": rule.id,
                "display_name": rule.display_name,
                "category": rule.category,
                "cpe_keyword": rule.cpe_keyword,
                "matched_keyword": matched_kw,
                "version": version,
                "is_eol": is_eol,
                "eol_max_version": rule.eol_max_version,
                "eol_warning": eol_warning,
                "baseline_cves": list(rule.baseline_cves),
            }
        )
    return hits
