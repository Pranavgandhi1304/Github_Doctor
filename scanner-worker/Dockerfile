FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SEMGREP_SEND_METRICS=off

RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    curl \
    ca-certificates \
    tar \
    && rm -rf /var/lib/apt/lists/*

# Install Gitleaks and OSV-Scanner static binaries
ARG GITLEAKS_VERSION=8.21.2
ARG OSV_VERSION=1.9.1
RUN curl -sSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
    | tar -xz -C /usr/local/bin gitleaks \
    && curl -sSL "https://github.com/google/osv-scanner/releases/download/v${OSV_VERSION}/osv-scanner_linux_amd64" \
    -o /usr/local/bin/osv-scanner \
    && chmod +x /usr/local/bin/gitleaks /usr/local/bin/osv-scanner

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt semgrep==1.99.0 "setuptools<81"

COPY rules ./rules
COPY gitleaks.toml ./gitleaks.toml
COPY update_rules.py ./update_rules.py
COPY app ./app
COPY tests ./tests

RUN mkdir -p /app/rules_cache && cp -r /app/rules/* /app/rules_cache/ \
    && groupadd -g 10001 scanner \
    && useradd -u 10001 -g 10001 -m -s /usr/sbin/nologin scanner \
    && chown -R 10001:10001 /app

USER 10001:10001
EXPOSE 8004
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8004"]
