import json
import logging
import os
import random
import select
import signal
import socket
import time
from threading import Event, Thread
from typing import Any, Callable, Optional

import tinytuya
from dotenv import load_dotenv
from prometheus_client import Counter, Gauge, Info, start_http_server

load_dotenv()

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
log = logging.getLogger(__name__)


# ── Helpers for env parsing ──────────────────────────────────────────────────
def _env_int(name: str, default: int, minimum: int = 0) -> int:
    raw = os.getenv(name)
    value = int(raw) if raw not in (None, "") else default
    return max(minimum, value)


def _env_float(name: str, default: float, minimum: float = 0.0) -> float:
    raw = os.getenv(name)
    value = float(raw) if raw not in (None, "") else default
    return max(minimum, value)


# ── Global config ────────────────────────────────────────────────────────────
POLL_INTERVAL          = _env_int("POLL_INTERVAL", 10, minimum=1)
SENSOR_POLL_INTERVAL   = _env_int("SENSOR_POLL_INTERVAL", max(POLL_INTERVAL, 60), minimum=1)
METRICS_PORT           = _env_int("METRICS_PORT", 8000, minimum=1)

# Connection lifecycle / resource-protection tuning
HEARTBEAT_INTERVAL     = _env_int("HEARTBEAT_INTERVAL", 20, minimum=5)
SOCKET_TIMEOUT         = _env_float("SOCKET_TIMEOUT", 5.0, minimum=1.0)
RECV_POLL_INTERVAL     = _env_float("RECV_POLL_INTERVAL", 2.0, minimum=0.2)
MIN_RECONNECT_INTERVAL = _env_float("MIN_RECONNECT_INTERVAL", 15.0, minimum=1.0)
BACKOFF_BASE           = _env_float("BACKOFF_BASE", 5.0, minimum=1.0)
BACKOFF_MAX            = _env_float("BACKOFF_MAX", 300.0, minimum=10.0)
ERR_914_BACKOFF_MIN    = _env_float("ERR_914_BACKOFF_MIN", 60.0, minimum=10.0)
STARTUP_STAGGER        = _env_float("STARTUP_STAGGER", 1.0, minimum=0.0)
MAX_PUSH_DRAIN         = 5
HEALTHY_SESSION_SECS   = 60.0

# ── Prometheus metrics — outlet ──────────────────────────────────────────────
outlet_switch    = Gauge("tuya_outlet_switch",         "Outlet on/off state (1=on)",      ["device", "outlet"])
outlet_countdown = Gauge("tuya_outlet_countdown_secs", "Countdown timer in seconds",       ["device", "outlet"])
outlet_voltage   = Gauge("tuya_power_voltage_v",       "Measured voltage (V)",             ["device"])
outlet_current   = Gauge("tuya_power_current_ma",      "Measured current (mA)",            ["device"])
outlet_power     = Gauge("tuya_power_watts",           "Measured power (W)",               ["device"])
outlet_energy    = Gauge("tuya_energy_kwh",            "Cumulative energy (kWh)",          ["device"])
outlet_childlock = Gauge("tuya_child_lock",            "Child lock enabled (1=locked)",    ["device"])

# ── Prometheus metrics — sensor ──────────────────────────────────────────────
sensor_temp      = Gauge("sensor_temperature_celsius", "Temperature in Celsius",           ["device_id", "device_ip"])
sensor_humidity  = Gauge("sensor_humidity_percent",    "Relative humidity percentage",     ["device_id", "device_ip"])
sensor_ts        = Gauge("sensor_last_poll_timestamp_seconds",
                         "Unix timestamp of the last successful poll",                     ["device_id", "device_ip"])

# ── Prometheus metrics — shared ──────────────────────────────────────────────
poll_errors      = Gauge("tuya_poll_errors_total",          "Cumulative poll error count",         ["device"])
device_info      = Info("tuya_device",                      "Static device metadata",              ["device"])

# Connection health metrics (additive — existing metric names/labels unchanged)
connection_up        = Gauge("tuya_connection_up",                  "Whether persistent TCP session is open (1=up)", ["device"])
connections_total    = Counter("tuya_connections_total",            "Total TCP connection attempts opened",          ["device"])
consecutive_errors_g = Gauge("tuya_consecutive_errors",             "Current consecutive error count",               ["device"])
backoff_seconds_g    = Gauge("tuya_backoff_seconds",                "Current reconnect/retry backoff in seconds",    ["device"])
last_success_ts      = Gauge("tuya_last_success_timestamp_seconds", "Unix timestamp of last valid data received",    ["device"])


# ── Exceptions ───────────────────────────────────────────────────────────────
class TuyaDeviceError(RuntimeError):
    def __init__(self, message: str, code: Optional[str] = None):
        super().__init__(message)
        self.code = str(code) if code is not None else None


# ── Helpers ──────────────────────────────────────────────────────────────────
def apply_scale(raw: int, scale: int) -> float:
    return raw / (10 ** scale)


def compute_backoff(
    consecutive_errors: int,
    err_code: Optional[str] = None,
    *,
    base: float = BACKOFF_BASE,
    maximum: float = BACKOFF_MAX,
    err_914_min: float = ERR_914_BACKOFF_MIN,
    rng: Optional[Callable[[float, float], float]] = None,
) -> float:
    """Compute capped exponential backoff with +/-20% jitter.

    Protocol 3.4 devices can enter a self-sustaining session lockout where
    refused handshakes surface as Err 914; continuous retries re-arm that lock,
    so Err 914 starts from a higher floor.
    """
    exp = min(max(consecutive_errors - 1, 0), 10)
    delay = min(maximum, base * (2 ** exp))
    if err_code == str(tinytuya.ERR_KEY_OR_VER):
        delay = min(maximum, max(delay, err_914_min))
    jitter_fn = rng or random.uniform
    jittered = delay * jitter_fn(0.8, 1.2)
    return min(maximum, max(1.0, jittered))


def enable_tcp_keepalive(sock: socket.socket) -> None:
    """Enable OS-level TCP keepalive to detect dead Wi-Fi peers promptly.

    Note: TCP keepalives alone do NOT reset Tuya's ~29-30s application idle
    timer; application-level HEART_BEAT frames handle that.
    """
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if hasattr(socket, "TCP_KEEPIDLE"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 15)
        if hasattr(socket, "TCP_KEEPINTVL"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 5)
        if hasattr(socket, "TCP_KEEPCNT"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
    except OSError:
        pass


def safe_close_device(d: tinytuya.Device) -> None:
    """Send a clean TCP FIN and close the socket without clearing socketPersistent."""
    sock = getattr(d, "socket", None)
    if sock is not None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    try:
        d.close()
    except Exception:
        pass
    d.socket = None


def _raise_if_error(data: Any, context: str = "device call") -> None:
    if isinstance(data, dict) and ("Error" in data or "Err" in data):
        err_code = data.get("Err")
        err_msg = data.get("Error") or f"Err {err_code}"
        raise TuyaDeviceError(f"{context}: {err_msg}", code=err_code)


def _is_socket_readable(sock: Optional[socket.socket], timeout: float = 0.0) -> bool:
    if sock is None:
        return False
    try:
        readable, _, _ = select.select([sock], [], [], timeout)
        return bool(readable)
    except (OSError, ValueError):
        return False


def make_tinytuya_device(cfg: dict, persist: bool = True) -> tinytuya.Device:
    """Create a TinyTuya device configured to avoid connection/retry storms.

    Key settings vs TinyTuya defaults:
      - persist=True: reuse one TCP connection & v3.4 session key across polls
      - connection_retry_limit=1, connection_retry_delay=0: disable hidden 5x
        connect/session-negotiation retries so our loop owns backoff cleanly
      - set_retry(False): fail fast on EOF/DecodeError instead of spinning
    """
    cls = tinytuya.OutletDevice if cfg["type"] == "outlet" else tinytuya.Device
    timeout = float(cfg.get("socket_timeout", SOCKET_TIMEOUT))
    d = cls(
        dev_id=cfg["id"],
        address=cfg["ip"],
        local_key=cfg["key"],
        version=float(cfg.get("version", "3.4")),
        persist=persist,
        connection_timeout=timeout,
        connection_retry_limit=1,
        connection_retry_delay=0,
    )
    d.set_retry(False)
    d.set_socketNODELAY(True)
    return d


def connect_device(d: tinytuya.Device) -> None:
    """Open TCP socket (and negotiate v3.4 session key if needed) once."""
    res = d._get_socket(False)
    if res is not True or d.socket is None:
        safe_close_device(d)
        code = str(res) if res is not True else str(tinytuya.ERR_CONNECT)
        err = tinytuya.error_json(int(code)) if code.isdigit() else {"Error": f"connect failed: {res}"}
        raise TuyaDeviceError(err.get("Error", "connect failed"), code=code)
    enable_tcp_keepalive(d.socket)


def resolve_poll_interval(cfg: dict) -> int:
    if "poll_interval" in cfg:
        return max(1, int(cfg["poll_interval"]))
    if cfg["type"] == "sensor":
        return SENSOR_POLL_INTERVAL
    return POLL_INTERVAL


def resolve_heartbeat_interval(cfg: dict) -> int:
    if "heartbeat_interval" in cfg:
        return max(5, int(cfg["heartbeat_interval"]))
    return HEARTBEAT_INTERVAL


# ── Per-type metric updates (shared by active status() and async pushes) ─────
def update_outlet_metrics(cfg: dict, data: dict) -> bool:
    dps = {str(k): v for k, v in data.get("dps", {}).items()}
    if not dps:
        return False

    name = cfg["name"]
    updated = False
    for outlet_num, sw, cd in [("1", "1", "9"), ("2", "2", "10")]:
        if sw in dps:
            outlet_switch.labels(device=name, outlet=outlet_num).set(1 if dps[sw] else 0)
            updated = True
        if cd in dps:
            outlet_countdown.labels(device=name, outlet=outlet_num).set(int(dps[cd]))
            updated = True

    if "20" in dps:
        outlet_voltage.labels(device=name).set(apply_scale(int(dps["20"]), 1))
        updated = True
    if "18" in dps:
        outlet_current.labels(device=name).set(int(dps["18"]))
        updated = True
    if "19" in dps:
        outlet_power.labels(device=name).set(apply_scale(int(dps["19"]), 1))
        updated = True
    if "17" in dps:
        outlet_energy.labels(device=name).set(apply_scale(int(dps["17"]), 3))
        updated = True
    if "41" in dps:
        outlet_childlock.labels(device=name).set(1 if dps["41"] else 0)
        updated = True

    if updated:
        log.info("[%s] DPS: %s", name, dps)
    return updated


def update_sensor_metrics(cfg: dict, data: dict) -> bool:
    dps = {str(k): v for k, v in data.get("dps", {}).items()}
    if not dps:
        return False

    lbl = [cfg["id"], cfg["ip"]]
    raw_temp = dps.get("101")
    raw_hum  = dps.get("102")

    updated = False
    if raw_temp is not None:
        sensor_temp.labels(*lbl).set(raw_temp / 10.0)
        updated = True
    if raw_hum is not None:
        sensor_humidity.labels(*lbl).set(raw_hum)
        updated = True

    if updated:
        sensor_ts.labels(*lbl).set(time.time())
        temp_str = f"{raw_temp / 10.0:.1f}°C" if raw_temp is not None else "n/a"
        hum_str = f"{raw_hum}%" if raw_hum is not None else "n/a"
        log.info("[%s] temp=%s  hum=%s", cfg["name"], temp_str, hum_str)
    return updated


UPDATE_FN = {
    "outlet": update_outlet_metrics,
    "sensor": update_sensor_metrics,
}


# ── Per-device poll loop (runs in its own thread) ────────────────────────────
def poll_loop(
    cfg: dict,
    shutdown_event: Optional[Event] = None,
    startup_delay: float = 0.0,
) -> None:
    if shutdown_event is None:
        shutdown_event = Event()

    name = cfg["name"]
    logger = logging.getLogger(name)
    persist = bool(cfg.get("persist", True))
    poll_interval = resolve_poll_interval(cfg)
    heartbeat_interval = resolve_heartbeat_interval(cfg)
    min_reconnect = max(1.0, float(cfg.get("min_reconnect_interval", MIN_RECONNECT_INTERVAL)))
    backoff_base = max(1.0, float(cfg.get("backoff_base", BACKOFF_BASE)))
    backoff_max = max(backoff_base, float(cfg.get("backoff_max", BACKOFF_MAX)))

    update_fn = UPDATE_FN.get(cfg["type"])
    if update_fn is None:
        logger.error("Unknown device type '%s' — skipping", cfg["type"])
        return

    poll_errors.labels(device=name).set(0)
    connection_up.labels(device=name).set(0)
    consecutive_errors_g.labels(device=name).set(0)
    backoff_seconds_g.labels(device=name).set(0)
    device_info.labels(device=name).info({
        "name":    name,
        "type":    cfg["type"],
        "id":      cfg["id"],
        "ip":      cfg["ip"],
        "version": str(cfg.get("version", "3.4")),
    })

    if startup_delay > 0 and shutdown_event.wait(startup_delay):
        return

    d = make_tinytuya_device(cfg, persist=persist)
    total_errors = 0
    consecutive_errors = 0
    connected_at = 0.0
    last_connect_attempt = -min_reconnect
    last_tx_time = 0.0
    next_poll_time = 0.0
    next_reconnect_time = 0.0

    def _record_success(now_mono: float) -> None:
        nonlocal consecutive_errors
        consecutive_errors = 0
        consecutive_errors_g.labels(device=name).set(0)
        backoff_seconds_g.labels(device=name).set(0)
        last_success_ts.labels(device=name).set(time.time())

    def _handle_failure(exc: Exception, now_mono: float) -> None:
        nonlocal total_errors, consecutive_errors, next_reconnect_time, next_poll_time, connected_at
        safe_close_device(d)
        connection_up.labels(device=name).set(0)

        err_code = exc.code if isinstance(exc, TuyaDeviceError) else None
        was_healthy = connected_at > 0 and (now_mono - connected_at) >= HEALTHY_SESSION_SECS
        connected_at = 0.0

        total_errors += 1
        poll_errors.labels(device=name).set(total_errors)

        if was_healthy and err_code != str(tinytuya.ERR_KEY_OR_VER):
            consecutive_errors = 0
            delay = min_reconnect
            logger.info(
                "Session dropped after healthy run (%s) — reconnecting in %.1fs",
                exc, delay,
            )
        else:
            consecutive_errors += 1
            delay = compute_backoff(
                consecutive_errors,
                err_code=err_code,
                base=backoff_base,
                maximum=backoff_max,
            )
            delay = max(delay, min_reconnect) if persist else delay
            if err_code == str(tinytuya.ERR_KEY_OR_VER):
                logger.warning(
                    "Error #%d (streak %d, code 914): %s — backing off %.1fs "
                    "(v3.4 device may have locked local sessions until power-cycled, or check key/version)",
                    total_errors, consecutive_errors, exc, delay,
                )
            else:
                logger.warning(
                    "Error #%d (streak %d): %s — backing off %.1fs",
                    total_errors, consecutive_errors, exc, delay,
                )

        consecutive_errors_g.labels(device=name).set(consecutive_errors)
        backoff_seconds_g.labels(device=name).set(delay)
        next_reconnect_time = now_mono + delay
        next_poll_time = now_mono + delay

    def _drain_pending(now_mono: float) -> None:
        for _ in range(MAX_PUSH_DRAIN):
            if shutdown_event.is_set() or d.socket is None:
                return
            if not _is_socket_readable(d.socket, timeout=0.0):
                return
            data = d.receive()
            _raise_if_error(data, "receive")
            if d.socket is None:
                raise TuyaDeviceError("connection closed during receive", code=str(tinytuya.ERR_CONNECT))
            if isinstance(data, dict) and "dps" in data:
                if update_fn(cfg, data):
                    _record_success(now_mono)

    logger.info(
        "Poll loop started (persist=%s, poll_interval=%ds, heartbeat_interval=%ds, min_reconnect=%.0fs)",
        persist, poll_interval, heartbeat_interval, min_reconnect,
    )

    try:
        while not shutdown_event.is_set():
            now = time.monotonic()

            if not persist:
                if now < next_poll_time:
                    shutdown_event.wait(min(next_poll_time - now, RECV_POLL_INTERVAL))
                    continue
                try:
                    last_connect_attempt = now
                    connections_total.labels(device=name).inc()
                    connect_device(d)
                    data = d.status()
                    _raise_if_error(data, "status")
                    if not isinstance(data, dict) or not update_fn(cfg, data):
                        raise TuyaDeviceError(f"Empty DPS: {data}")
                    _record_success(time.monotonic())
                    next_poll_time = time.monotonic() + poll_interval
                except Exception as exc:
                    _handle_failure(exc, time.monotonic())
                finally:
                    safe_close_device(d)
                    connection_up.labels(device=name).set(0)
                continue

            # Persistent mode: ensure one socket stays open and serialized in this thread.
            if d.socket is None:
                ready_at = max(next_reconnect_time, last_connect_attempt + min_reconnect)
                if now < ready_at:
                    shutdown_event.wait(min(ready_at - now, RECV_POLL_INTERVAL))
                    continue
                try:
                    last_connect_attempt = now
                    connections_total.labels(device=name).inc()
                    connect_device(d)
                    connected_at = time.monotonic()
                    last_tx_time = connected_at
                    next_poll_time = 0.0
                    connection_up.labels(device=name).set(1)
                    backoff_seconds_g.labels(device=name).set(0)
                    logger.info("Connected (persistent TCP session established)")
                except Exception as exc:
                    _handle_failure(exc, time.monotonic())
                    continue

            try:
                # 1. Drain any unsolicited DPS push, heartbeat ACK, or remote FIN first.
                _drain_pending(now)

                # 2. Run active status() only when poll_interval has elapsed.
                now = time.monotonic()
                if now >= next_poll_time:
                    data = d.status()
                    last_tx_time = time.monotonic()
                    _raise_if_error(data, "status")
                    if d.socket is None:
                        raise TuyaDeviceError("connection closed during status", code=str(tinytuya.ERR_CONNECT))
                    if data is None:
                        # A heartbeat ACK may have raced into the buffer right before our reply.
                        data = d.receive()
                        _raise_if_error(data, "status-drain")
                        if d.socket is None:
                            raise TuyaDeviceError("connection closed during status", code=str(tinytuya.ERR_CONNECT))
                    if isinstance(data, dict) and update_fn(cfg, data):
                        _record_success(last_tx_time)
                        next_poll_time = last_tx_time + poll_interval
                    elif data is None:
                        logger.debug("Empty status ACK received — keeping session open")
                        next_poll_time = last_tx_time + poll_interval
                    else:
                        raise TuyaDeviceError(f"Empty DPS: {data}")

                # 3. Send outbound heartbeat only when socket is open and idle approaches timeout.
                now = time.monotonic()
                if d.socket is not None and (now - last_tx_time) >= heartbeat_interval:
                    data = d.heartbeat(nowait=False)
                    last_tx_time = time.monotonic()
                    _raise_if_error(data, "heartbeat")
                    if d.socket is None:
                        raise TuyaDeviceError("connection closed during heartbeat", code=str(tinytuya.ERR_CONNECT))
                    if isinstance(data, dict) and "dps" in data:
                        if update_fn(cfg, data):
                            _record_success(last_tx_time)

                # 4. Block on select() so async pushes are captured immediately without polling.
                now = time.monotonic()
                next_hb_time = last_tx_time + heartbeat_interval
                wait_for = max(0.05, min(next_poll_time - now, next_hb_time - now, RECV_POLL_INTERVAL))
                _is_socket_readable(d.socket, timeout=wait_for)
            except Exception as exc:
                _handle_failure(exc, time.monotonic())
    finally:
        safe_close_device(d)
        connection_up.labels(device=name).set(0)
        logger.info("Poll loop stopped — socket closed cleanly")


# ── Entry point ──────────────────────────────────────────────────────────────
def main() -> None:
    # DEVICES is a JSON array in .env, e.g.:
    # DEVICES='[{"name":"outlet","type":"outlet","id":"...","ip":"...","key":"...","version":"3.4"}]'
    devices: list[dict] = json.loads(os.environ["DEVICES"])

    shutdown_event = Event()

    def _on_signal(signum: int, _frame: Any) -> None:
        log.info("Received signal %s — shutting down cleanly", signum)
        shutdown_event.set()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    start_http_server(METRICS_PORT)
    log.info("Prometheus metrics on :%d — polling %d device(s)", METRICS_PORT, len(devices))

    threads = []
    for idx, cfg in enumerate(devices):
        stagger = idx * STARTUP_STAGGER
        t = Thread(
            target=poll_loop,
            args=(cfg, shutdown_event, stagger),
            name=cfg["name"],
            daemon=True,
        )
        t.start()
        threads.append(t)

    for t in threads:
        t.join()


if __name__ == "__main__":
    main()