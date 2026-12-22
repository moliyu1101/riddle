# ===== 阶段 1：构建 Next.js 前端（Node 24 LTS） =====
FROM node:24-slim AS frontend
WORKDIR /fe
# npm ci 严格按 package-lock.json 安装：构建可复现，不随上游 minor/patch 浮动
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build
# 产物在 /fe/../web/dist → /web/dist

# ===== 阶段 2：Python 应用 + 全量 50 项安全评估与逆向工具链 =====
FROM python:3.12-slim

ARG APT_MIRROR=mirrors.tuna.tsinghua.edu.cn
ARG PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple
ARG TARGETARCH

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright \
    PATH="/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin"

# 可选切换 apt 镜像源（海外服务器传入 --build-arg APT_MIRROR=deb.debian.org 保持官方直连）
RUN if [ "$APT_MIRROR" != "deb.debian.org" ]; then \
        sed -i "s|deb.debian.org|${APT_MIRROR}|g" /etc/apt/sources.list.d/debian.sources 2>/dev/null || \
        sed -i "s|deb.debian.org|${APT_MIRROR}|g" /etc/apt/sources.list; \
    fi

# 复用阶段 1 的 Node.js 24 LTS 与 npm/npx（前端 AST / SourceMap / 加签脚本运行）
COPY --from=frontend /usr/local/bin/node /usr/local/bin/node
COPY --from=frontend /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -sf ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -sf ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
    && node -v && npm -v

# 系统工具 + APT 安全评估/中间件诊断/逆向/中文字体依赖
RUN apt-get update && apt-get install -y --no-install-recommends \
        curl wget git ca-certificates unzip xz-utils p7zip-full file binutils \
        nmap dnsutils whois iputils-ping netcat-openbsd socat proxychains4 jq ripgrep \
        openssl openssh-client whatweb hydra hashcat aircrack-ng snmp mosquitto-clients \
        binwalk squashfs-tools adb redis-tools default-mysql-client postgresql-client \
        libpcap0.8 default-jre-headless ruby ruby-dev \
        build-essential libffi-dev libssl-dev libkrb5-dev libldap2-dev libsasl2-dev \
        python3-dev python3-venv python3-pip \
        fonts-wqy-zenhei \
    && rm -rf /var/lib/apt/lists/*

# Ruby 红队工具：evil-winrm
RUN gem install --no-document evil-winrm || echo "WARN: evil-winrm 安装失败" >&2

WORKDIR /app
COPY requirements.txt requirements-redteam.txt .

# 主 Python 环境：核心依赖 + 红队主动协议驱动 + Toolchain Doctor 全部 13 项 Python 包
RUN pip install --no-cache-dir -i "${PIP_INDEX_URL}" -r requirements.txt
RUN pip install --no-cache-dir -i "${PIP_INDEX_URL}" -r requirements-redteam.txt \
    || echo "WARN: 部分红队协议驱动安装失败" >&2
RUN pip install --no-cache-dir -i "${PIP_INDEX_URL}" \
        python-docx impacket pwntools \
    || echo "WARN: python-docx/impacket/pwntools 部分安装失败" >&2

# 校验主环境 websockets 未被降级（uvicorn 0.51+ 依赖 websockets>=13）
RUN python -c "import websockets, fastapi, uvicorn, sqlalchemy, cryptography, docx, httpx, playwright; print('CORE_PY_OK websockets=', websockets.__version__)"

# 隔离 Python 工具虚拟环境（避免降级/冲突主环境依赖）
RUN set -eux; \
    mkdir -p /opt/tools-venv; \
    install_venv_tool() { \
      vname="$1"; shift; \
      echo "=== venv: ${vname} ==="; \
      if python3 -m venv "/opt/tools-venv/${vname}" \
         && "/opt/tools-venv/${vname}/bin/pip" install --no-cache-dir -i "${PIP_INDEX_URL}" "$@"; then \
        echo "OK: ${vname}"; \
      else \
        echo "WARN: venv ${vname} 安装失败" >&2; \
      fi; \
    }; \
    install_venv_tool sqlmap sqlmap; \
    install_venv_tool semgrep semgrep; \
    install_venv_tool ad certipy-ad bloodhound; \
    install_venv_tool nxc git+https://github.com/Pennyw0rth/NetExec.git || true; \
    install_venv_tool mobile frida-tools; \
    install_venv_tool web3 slither-analyzer; \
    for pair in \
      "sqlmap/bin/sqlmap:sqlmap" \
      "semgrep/bin/semgrep:semgrep" \
      "ad/bin/certipy:certipy" \
      "ad/bin/bloodhound-python:bloodhound-python" \
      "nxc/bin/nxc:nxc" \
      "nxc/bin/netexec:netexec" \
      "mobile/bin/frida:frida" \
      "web3/bin/slither:slither"; do \
      src="/opt/tools-venv/${pair%%:*}"; \
      dst="/usr/local/bin/${pair##*:}"; \
      if [ -x "$src" ]; then ln -sf "$src" "$dst"; fi; \
    done; \
    chmod -R a+rX /opt/tools-venv

# 官方安全与逆向二进制工具链（在 pip 之后安装，确保 /usr/local/bin/httpx 为 ProjectDiscovery httpx）
# 下载顺序：直连 GitHub -> ghfast.top -> ghproxy.net（带 sha256 checksums 校验）
RUN set -eux; \
    ARCH="${TARGETARCH:-amd64}"; \
    case "$ARCH" in \
      amd64) RUST_ARCH="x86_64" ;; \
      arm64) RUST_ARCH="aarch64" ;; \
      *) RUST_ARCH="x86_64" ;; \
    esac; \
    NUCLEI_VER="3.11.1"; \
    HTTPX_VER="1.13.1"; \
    SUBFINDER_VER="2.17.0"; \
    KATANA_VER="1.9.0"; \
    NAABU_VER="2.8.0"; \
    DNSX_VER="1.3.1"; \
    INTERACTSH_VER="1.4.1"; \
    FFUF_VER="2.3.0"; \
    FEROX_VER="2.14.0"; \
    DALFOX_VER="3.3.0"; \
    CHISEL_VER="1.13.1"; \
    KERBRUTE_VER="1.0.3"; \
    JADX_VER="1.5.7"; \
    APKTOOL_VER="3.0.3"; \
    FOUNDRY_VER="1.11.0"; \
    mkdir -p /tmp/tb; cd /tmp/tb; \
    fetch_file() { \
      dest="$1"; path="$2"; \
      for prefix in "" "https://ghfast.top/" "https://ghproxy.net/"; do \
        url="${prefix}https://github.com/${path}"; \
        echo "GET $url"; \
        if wget -q -T 60 -O "$dest" "$url"; then return 0; fi; \
        rm -f "$dest"; \
      done; \
      echo "WARN: failed to download $path" >&2; \
      return 1; \
    }; \
    verify_sha256() { \
      file="$1"; sums="$2"; asset="$3"; \
      if [ -s "$sums" ]; then \
        want=$(grep -E "[ *]${asset}\$" "$sums" | awk '{print $1}' | head -n 1); \
        if [ -n "$want" ]; then \
          echo "$want  $file" | sha256sum -c -; \
        fi; \
      fi; \
    }; \
    install_pd_zip() { \
      repo="$1"; tag="$2"; asset="$3"; sums_asset="$4"; bin_name="$5"; \
      rm -f pkg.zip sums.txt; \
      fetch_file pkg.zip "${repo}/releases/download/${tag}/${asset}" || return 0; \
      if [ -n "$sums_asset" ]; then \
        fetch_file sums.txt "${repo}/releases/download/${tag}/${sums_asset}" || true; \
        verify_sha256 pkg.zip sums.txt "$asset"; \
      fi; \
      unzip -qo pkg.zip "$bin_name" -d /usr/local/bin/ && chmod +x "/usr/local/bin/${bin_name}"; \
      rm -f pkg.zip sums.txt; \
    }; \
    install_pd_zip "projectdiscovery/nuclei" "v${NUCLEI_VER}" "nuclei_${NUCLEI_VER}_linux_${ARCH}.zip" "nuclei_${NUCLEI_VER}_checksums.txt" "nuclei"; \
    install_pd_zip "projectdiscovery/httpx" "v${HTTPX_VER}" "httpx_${HTTPX_VER}_linux_${ARCH}.zip" "httpx_${HTTPX_VER}_checksums.txt" "httpx"; \
    install_pd_zip "projectdiscovery/subfinder" "v${SUBFINDER_VER}" "subfinder_${SUBFINDER_VER}_linux_${ARCH}.zip" "subfinder_${SUBFINDER_VER}_checksums.txt" "subfinder"; \
    install_pd_zip "projectdiscovery/katana" "v${KATANA_VER}" "katana_${KATANA_VER}_linux_${ARCH}.zip" "katana-${KATANA_VER}-checksums.txt" "katana"; \
    install_pd_zip "projectdiscovery/naabu" "v${NAABU_VER}" "naabu_${NAABU_VER}_linux_${ARCH}.zip" "naabu-checksums.txt" "naabu"; \
    install_pd_zip "projectdiscovery/dnsx" "v${DNSX_VER}" "dnsx_${DNSX_VER}_linux_${ARCH}.zip" "dnsx_${DNSX_VER}_checksums.txt" "dnsx"; \
    install_pd_zip "projectdiscovery/interactsh" "v${INTERACTSH_VER}" "interactsh-client_${INTERACTSH_VER}_linux_${ARCH}.zip" "interactsh_${INTERACTSH_VER}_checksums.txt" "interactsh-client"; \
    if fetch_file ffuf.tar.gz "ffuf/ffuf/releases/download/v${FFUF_VER}/ffuf_${FFUF_VER}_linux_${ARCH}.tar.gz"; then \
      fetch_file ffuf.sums "ffuf/ffuf/releases/download/v${FFUF_VER}/ffuf_${FFUF_VER}_checksums.txt" || true; \
      verify_sha256 ffuf.tar.gz ffuf.sums "ffuf_${FFUF_VER}_linux_${ARCH}.tar.gz"; \
      tar -xzf ffuf.tar.gz -C /usr/local/bin ffuf && chmod +x /usr/local/bin/ffuf; \
    fi; \
    if fetch_file ferox.zip "epi052/feroxbuster/releases/download/v${FEROX_VER}/${RUST_ARCH}-linux-feroxbuster.zip"; then \
      unzip -qo ferox.zip feroxbuster -d /usr/local/bin/ && chmod +x /usr/local/bin/feroxbuster; \
    fi; \
    if fetch_file dalfox.tar.gz "hahwul/dalfox/releases/download/v${DALFOX_VER}/dalfox-v${DALFOX_VER}-linux-${RUST_ARCH}-musl.tar.gz"; then \
      fetch_file dalfox.sums "hahwul/dalfox/releases/download/v${DALFOX_VER}/checksum.txt" || true; \
      verify_sha256 dalfox.tar.gz dalfox.sums "dalfox-v${DALFOX_VER}-linux-${RUST_ARCH}-musl.tar.gz"; \
      tar -xzf dalfox.tar.gz -C /tmp/tb && find /tmp/tb -maxdepth 2 -type f -name dalfox -exec mv {} /usr/local/bin/dalfox \; && chmod +x /usr/local/bin/dalfox; \
    fi; \
    if fetch_file chisel.gz "jpillora/chisel/releases/download/v${CHISEL_VER}/chisel_${CHISEL_VER}_linux_${ARCH}.gz"; then \
      fetch_file chisel.sums "jpillora/chisel/releases/download/v${CHISEL_VER}/chisel_${CHISEL_VER}_checksums.txt" || true; \
      verify_sha256 chisel.gz chisel.sums "chisel_${CHISEL_VER}_linux_${ARCH}.gz"; \
      gunzip -f chisel.gz && mv chisel /usr/local/bin/chisel && chmod +x /usr/local/bin/chisel; \
    fi; \
    if fetch_file /usr/local/bin/kerbrute "ropnop/kerbrute/releases/download/v${KERBRUTE_VER}/kerbrute_linux_${ARCH}"; then \
      chmod +x /usr/local/bin/kerbrute; \
    fi; \
    if fetch_file jadx.zip "skylot/jadx/releases/download/v${JADX_VER}/jadx-${JADX_VER}.zip"; then \
      mkdir -p /opt/jadx && unzip -qo jadx.zip -d /opt/jadx && chmod -R a+rX /opt/jadx && chmod +x /opt/jadx/bin/jadx && ln -sf /opt/jadx/bin/jadx /usr/local/bin/jadx; \
    fi; \
    mkdir -p /opt/apktool; \
    if fetch_file /opt/apktool/apktool.jar "iBotPeaches/Apktool/releases/download/v${APKTOOL_VER}/apktool_${APKTOOL_VER}.jar"; then \
      { echo '#!/bin/sh'; echo 'exec java -jar /opt/apktool/apktool.jar "$@"'; } > /usr/local/bin/apktool; \
      chmod a+rX /opt/apktool /opt/apktool/apktool.jar && chmod +x /usr/local/bin/apktool; \
    fi; \
    if fetch_file foundry.tar.gz "foundry-rs/foundry/releases/download/v${FOUNDRY_VER}/foundry_v${FOUNDRY_VER}_linux_${ARCH}.tar.gz"; then \
      tar -xzf foundry.tar.gz -C /usr/local/bin cast && chmod +x /usr/local/bin/cast; \
    fi; \
    rm -rf /tmp/tb

# 真实浏览器截图与 Burp Suite Repeater 服务端渲染：playwright + chromium（装到共享目录 /opt/ms-playwright）
RUN python -m playwright install --with-deps chromium \
    && chmod -R a+rX /opt/ms-playwright \
    || echo "WARN: playwright chromium 安装失败" >&2

# 应用运行用户：先建好，nuclei 模板直接装到其 HOME
RUN useradd --create-home --uid 10001 riddle
RUN su riddle -s /bin/sh -c "HOME=/home/riddle nuclei -update-templates -silent" \
    || echo "WARN: nuclei 模板更新失败" >&2

COPY . .
# 清理 Windows CRLF 与 UTF-8 BOM
RUN find /app/scripts -type f -name '*.sh' -exec sed -i '1s/^\xEF\xBB\xBF//;s/\r$//' {} +

# 拷入前端构建产物
COPY --from=frontend /web/dist /app/web/dist

# 工作区 + 数据目录
RUN mkdir -p /work /app/data && chown -R riddle:riddle /work /app/data
ENV WORKER_WORK_ROOT=/work \
    DB_PATH=/app/data/riddle.db

USER riddle

EXPOSE 18800

CMD ["sh", "/app/scripts/run-with-watchdog.sh"]
