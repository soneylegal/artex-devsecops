FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=UTC \
    PYTHONPATH=/app/gw

RUN useradd --system --uid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin exec

WORKDIR /app
COPY requirements-dev.txt /tmp/requirements.txt
RUN python3 -m pip install --no-cache-dir --disable-pip-version-check --requirement /tmp/requirements.txt \
    && rm -f /tmp/requirements.txt

COPY gw/gateway/__init__.py /app/gw/gateway/__init__.py
COPY gw/gateway/scope_policy.py /app/gw/gateway/scope_policy.py
COPY gw/gateway/approval_policy.py /app/gw/gateway/approval_policy.py
COPY gw/gateway/audit_ledger.py /app/gw/gateway/audit_ledger.py
COPY gw/gateway/egress_proxy.py /app/gw/gateway/egress_proxy.py
COPY schemas/artex-scope.schema.json /app/schemas/artex-scope.schema.json

USER 10001:10001
EXPOSE 3128 1080 8088
ENTRYPOINT ["python3", "-m", "gateway.egress_proxy"]
