FROM anchore/syft:v1.57.2 AS syft
FROM ghcr.io/aquasecurity/trivy:0.77.0 AS trivy
FROM ghcr.io/gitleaks/gitleaks:v8.30.1 AS gitleaks
FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev binutils ca-certificates git && rm -rf /var/lib/apt/lists/*
COPY --from=syft /syft /usr/local/bin/syft
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks
RUN python -m venv /opt/semgrep && /opt/semgrep/bin/pip install --no-cache-dir semgrep==1.189.0 \
 && python -m venv /opt/checkov && /opt/checkov/bin/pip install --no-cache-dir checkov==3.2.466 \
 && python -m pip download --no-deps --only-binary=:all: --dest /opt/wheels urllib3==1.26.4
ENV PATH=/opt/semgrep/bin:/opt/checkov/bin:$PATH SEMGREP_SEND_METRICS=off SYFT_CHECK_FOR_APP_UPDATE=false LOG_LEVEL=ERROR
WORKDIR /work
COPY config /opt/poc/config
COPY scripts /opt/poc/scripts
RUN semgrep --version && checkov --version && syft version && trivy --version && gitleaks version
