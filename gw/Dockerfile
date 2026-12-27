FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=UTC

RUN useradd --system --uid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin gw

WORKDIR /opt/gateway
COPY gateway/ /opt/gateway/gateway/

USER 10001:10001
EXPOSE 8080 3128
CMD ["python3", "-m", "gateway"]
