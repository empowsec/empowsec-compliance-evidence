# syntax=docker/dockerfile:1
# EmpowSec compliance evidence collector. Copyright (c) 2026 EmpowSec Corporation. MIT License.
#
#   docker build -t empowsec-evidence .
#   docker run --rm -e EMPOWSEC_API_KEY -v "$PWD/evidence:/data" empowsec-evidence collect --period last-month --output /data

FROM python:3.13-slim AS build
ARG EMPOWSEC_PYTHON_REF=v0.1.0
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install "empowsec @ https://github.com/empowsec/empowsec-python/archive/refs/tags/${EMPOWSEC_PYTHON_REF}.tar.gz" \
 && /opt/venv/bin/pip install ".[s3,gdrive]"

FROM python:3.13-slim
LABEL org.opencontainers.image.title="empowsec-compliance-evidence" \
      org.opencontainers.image.description="Collect EmpowSec audit evidence on a schedule" \
      org.opencontainers.image.vendor="EmpowSec Corporation" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.url="https://empowsec.com" \
      org.opencontainers.image.source="https://github.com/empowsec/empowsec-compliance-evidence"
COPY --from=build /opt/venv /opt/venv
RUN groupadd --system --gid 10001 evidence \
 && useradd --system --uid 10001 --gid 10001 --home-dir /data --no-create-home --shell /usr/sbin/nologin evidence \
 && mkdir /data && chown 10001:10001 /data
ENV PATH="/opt/venv/bin:${PATH}" PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 10001:10001
WORKDIR /data
VOLUME ["/data"]
ENTRYPOINT ["empowsec-evidence"]
CMD ["--help"]
