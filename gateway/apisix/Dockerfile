# APISIX 3.20.0 (vendor image, Debian 12) + distribution security updates only (F-025; same approach as D-015).
# Nothing else changes: same binaries, plugins and config; runs as the vendor's non-root user again.
FROM apache/apisix:3.20.0-debian@sha256:013de62a9dfba7d8e6006b3e85b524c28c9f1c3549fca3b91d5b258b0b9e759a
USER root
RUN apt-get update && apt-get -y upgrade && rm -rf /var/lib/apt/lists/*
USER apisix
