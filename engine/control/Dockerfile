FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=UTC \
    PYTHONPATH=/app/gw

WORKDIR /app
COPY requirements-control.txt /tmp/requirements-control.txt
RUN python3 -m pip install --no-cache-dir --disable-pip-version-check --requirement /tmp/requirements-control.txt \
    && rm -f /tmp/requirements-control.txt

COPY gw/gateway/ /app/gw/gateway/
COPY engine/control/routes_v0.7.2.json /app/engine/control/routes_v0.7.2.json
COPY schemas/ /app/schemas/

EXPOSE 8787 8790
ENTRYPOINT ["python3", "-m", "gateway.control_plane"]
