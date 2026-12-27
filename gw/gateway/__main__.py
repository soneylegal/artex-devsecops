import logging
import signal
import threading

from . import config, llm, webproxy


def main() -> None:
    config.setup_logging()
    log = logging.getLogger("gateway")

    llm_server = llm.create_server()
    web_server = webproxy.create_server()

    stop = threading.Event()

    def _request_stop(signum, frame):
        stop.set()

    signal.signal(signal.SIGTERM, _request_stop)
    signal.signal(signal.SIGINT, _request_stop)

    threading.Thread(target=llm_server.serve_forever, name="llm", daemon=True).start()
    threading.Thread(target=web_server.serve_forever, name="webproxy", daemon=True).start()

    key_ok = bool(config.read_api_key())
    log.info(
        "gateway ready llm=%s:%d web_proxy=%s:%d web_proxy_enabled=%s key_configured=%s allowlist=%s",
        config.LLM_HOST,
        config.LLM_PORT,
        config.WEB_HOST,
        config.WEB_PORT,
        int(config.WEB_PROXY_ENABLED),
        key_ok,
        ",".join(config.WEB_PROXY_ALLOW) or "-",
    )
    if not key_ok:
        log.warning(
            "DeepSeek key file %s is empty or unreadable; LLM calls will return 503 until it is filled and gw-llm is restarted",
            config.DEEPSEEK_API_KEY_FILE,
        )

    try:
        while not stop.wait(1.0):
            pass
    finally:
        llm_server.shutdown()
        web_server.shutdown()
        llm_server.server_close()
        web_server.server_close()
        log.info("gateway stopped")


if __name__ == "__main__":
    main()
