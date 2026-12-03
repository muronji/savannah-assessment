# AI security proxy and deterministic mock model (one image, two services; D-012, D-018).
# Same hardening as the API image (D-015): Debian 13 base pinned by digest, security upgrades, non-root, no pip at runtime.
FROM python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_ROOT_USER_ACTION=ignore
WORKDIR /app
RUN apt-get update && apt-get -y upgrade && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10001 app \
 && useradd --system --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app \
 && mkdir -p /var/log/mock && chown 10001:10001 /var/log/mock \
 && mkdir -p /var/log/claims && chown 10001:10001 /var/log/claims
COPY requirements.lock.txt .
RUN pip install -r requirements.lock.txt

FROM base AS test
COPY requirements-dev.lock.txt .
RUN pip install -r requirements-dev.lock.txt
COPY pytest.ini .
COPY app ./app
COPY mock_llm ./mock_llm
COPY tests ./tests
USER app
CMD ["pytest"]

FROM base AS runtime
RUN python -m pip uninstall -y pip && rm -rf /usr/local/lib/python3.12/ensurepip /usr/local/bin/pip* /root/.cache
COPY app ./app
COPY mock_llm ./mock_llm
USER app
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"]
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
