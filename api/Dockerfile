# Claims Platform API image.
# - Base image pinned by digest: python:3.12-slim-trixie (Debian 13, Python 3.12.16), so builds are
#   repeatable. Chosen over bookworm on 2026-12-01: 229 vs 386 OS CVEs, 0 vs 2 CRITICAL (D-015).
# - `apt-get upgrade` applies Debian security fixes released after the base image was built.
#   Trade-off: package versions then depend on the build date (D-015); rebuild regularly and rescan.
# - Dependencies installed from lock files with exact versions.
# - Runs as an unprivileged user (UID 10001), never root.
# - The 'test' stage adds pytest; the 'runtime' stage (default) has no test tools and no pip.

FROM python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_ROOT_USER_ACTION=ignore
WORKDIR /app
RUN apt-get update \
 && apt-get -y upgrade \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10001 app \
 && useradd --system --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app \
 && mkdir -p /var/log/claims && chown 10001:10001 /var/log/claims
COPY requirements.lock.txt .
RUN pip install -r requirements.lock.txt

FROM base AS test
COPY requirements-dev.lock.txt .
RUN pip install -r requirements-dev.lock.txt
COPY pytest.ini .
COPY app ./app
COPY tests ./tests
USER app
CMD ["pytest"]

FROM base AS runtime
# The app never installs packages at runtime, so pip (and Python's bundled pip installer, ensurepip)
# are removed: less attack surface, and pip's own CVEs no longer ship in the image (F-006).
RUN python -m pip uninstall -y pip \
 && rm -rf /usr/local/lib/python3.12/ensurepip /usr/local/bin/pip* /root/.cache
COPY app ./app
USER app
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=15s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"]
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
