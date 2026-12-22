# tuya-poller-prometheus
Polls Tuya devices locally and exposes metrics over HTTP for Prometheus.

## Connection management & device protection
Tuya protocol v3.4 devices only allow a single local TCP control session and can lock up (returning `Err 914` until power-cycled) when subjected to repeated TCP connects and session-key negotiations.

`poller.py` mitigates this by:
- Keeping **one persistent TCP connection** (`persist=True`) per device instead of reconnecting on every poll, reducing daily v3.4 session negotiations from thousands to ~1.
- Listening passively with `select()` for unsolicited async DPS pushes and running active `status()` queries at a gentler cadence (`SENSOR_POLL_INTERVAL`, default `max(POLL_INTERVAL, 60)`).
- Sending outbound `HEART_BEAT` commands only when the socket is open and idle approaches Tuya's ~29–30s idle disconnect timeout (`HEARTBEAT_INTERVAL`, default `20s`), plus OS-level TCP keepalives for dead-peer detection.
- Disabling TinyTuya's hidden 5x retry storms (`connection_retry_limit=1`, `set_retry(False)`) and never disabling `socketPersistent` on transient errors.
- Enforcing a strict reconnect cooldown (`MIN_RECONNECT_INTERVAL`, default `15s`) and capped exponential backoff with jitter (`BACKOFF_BASE` / `BACKOFF_MAX`), with an elevated floor for `Err 914` (`ERR_914_BACKOFF_MIN`, default `60s`).
- Staggering device startup (`STARTUP_STAGGER`, default `1s`) and closing sockets cleanly with TCP `shutdown()` + `close()` on errors and `SIGTERM`/`SIGINT`.

## Optional environment variables
See [.env.example](.env.example) for all global and per-device tuning options.

## Additional Prometheus metrics
Alongside the existing outlet, sensor, `tuya_poll_errors_total`, and `tuya_device_info` metrics:
- `tuya_connection_up{device}` — `1` when the persistent TCP socket is connected
- `tuya_connections_total{device}` — total TCP connection attempts opened
- `tuya_consecutive_errors{device}` — current consecutive error streak
- `tuya_backoff_seconds{device}` — current reconnect/retry backoff duration
- `tuya_last_success_timestamp_seconds{device}` — Unix timestamp of last valid update
