import hmac
import json
import os
import socket
import struct
import threading
import time
import unittest
from hashlib import sha256
from unittest import mock

import tinytuya
from tinytuya import core as tcore

import poller

TEST_KEY = "0123456789abcdef"
TEST_ID = "mock-sensor-id"


class MockTuyaV34Server:
    """Minimal real wire-protocol Tuya v3.4 TCP server for offline tests."""

    def __init__(self, key: str = TEST_KEY, *, refuse_negotiation: bool = False):
        self.key_bytes = key.encode("latin1")
        self.refuse_negotiation = refuse_negotiation
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(5)
        self.sock.settimeout(0.2)

        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        self.accepts = 0
        self.negotiations = 0
        self.status_queries = 0
        self.heartbeats = 0
        self.client_disconnected = threading.Event()
        self.dps = {"101": 245, "102": 58}
        self._active_conn = None
        self._active_session_key = None
        self._seqno = 1
        self._drop_next = False
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self.stop_event.set()
        self.drop_active_connection()
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)

    def drop_active_connection(self):
        with self.lock:
            conn = self._active_conn
            self._active_conn = None
        if conn is not None:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass

    def push_dps(self, dps: dict):
        with self.lock:
            conn = self._active_conn
            session_key = self._active_session_key
            seq = self._seqno
            self._seqno += 1
        if conn is None or session_key is None:
            raise RuntimeError("no active client connection")
        payload = json.dumps({"protocol": 4, "data": {"dps": dps}, "t": int(time.time())}).encode()
        enc = tcore.AESCipher(session_key).encrypt(b"3.4" + tcore.PROTOCOL_3x_HEADER + payload, use_base64=False)
        raw = struct.pack(tcore.MESSAGE_RETCODE_FMT, 0) + enc
        msg = tcore.TuyaMessage(seq, tcore.STATUS, 0, raw, 0, True, tcore.PREFIX_55AA_VALUE, None)
        conn.sendall(tcore.pack_message(msg, hmac_key=session_key))

    def _recv_exact(self, conn: socket.socket, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                return b""
            buf += chunk
        return buf

    def _recv_frame(self, conn: socket.socket, hmac_key: bytes):
        header_len = struct.calcsize(tcore.MESSAGE_HEADER_FMT_55AA)
        hdr = self._recv_exact(conn, header_len)
        if not hdr:
            return None
        parsed = tcore.parse_header(hdr)
        rest = self._recv_exact(conn, parsed.length)
        if not rest:
            return None
        return tcore.unpack_message(hdr + rest, hmac_key=hmac_key, header=parsed, no_retcode=True)

    def _send_encrypted(self, conn: socket.socket, session_key: bytes, seq: int, cmd: int, body: bytes):
        raw = struct.pack(tcore.MESSAGE_RETCODE_FMT, 0) + body
        msg = tcore.TuyaMessage(seq, cmd, 0, raw, 0, True, tcore.PREFIX_55AA_VALUE, None)
        conn.sendall(tcore.pack_message(msg, hmac_key=session_key))

    def _handle_client(self, conn: socket.socket):
        conn.settimeout(0.5)
        try:
            # Step 1: SESS_KEY_NEG_START
            m1 = self._recv_frame(conn, self.key_bytes)
            if m1 is None or m1.cmd != tcore.SESS_KEY_NEG_START:
                return
            if self.refuse_negotiation:
                return  # Simulates v3.4 locked-out device closing immediately (Err 914)

            cipher = tcore.AESCipher(self.key_bytes)
            local_nonce = cipher.decrypt(m1.payload, use_base64=False, decode_text=False)
            remote_nonce = b"fedcba9876543210"
            step2_plain = remote_nonce + hmac.new(self.key_bytes, local_nonce, sha256).digest()
            step2_enc = cipher.encrypt(step2_plain, use_base64=False)
            self._send_encrypted(conn, self.key_bytes, m1.seqno, tcore.SESS_KEY_NEG_RESP, step2_enc)

            # Step 3: SESS_KEY_NEG_FINISH
            m3 = self._recv_frame(conn, self.key_bytes)
            if m3 is None or m3.cmd != tcore.SESS_KEY_NEG_FINISH:
                return

            xored = bytes(a ^ b for a, b in zip(local_nonce, remote_nonce))
            session_key = cipher.encrypt(xored, use_base64=False, pad=False)
            sess_cipher = tcore.AESCipher(session_key)

            with self.lock:
                self.negotiations += 1
                self._active_conn = conn
                self._active_session_key = session_key

            while not self.stop_event.is_set():
                try:
                    msg = self._recv_frame(conn, session_key)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if msg is None:
                    self.client_disconnected.set()
                    break

                if msg.cmd == tcore.HEART_BEAT:
                    with self.lock:
                        self.heartbeats += 1
                    # Tuya devices reply with an empty-payload ACK (retcode=0 only)
                    self._send_encrypted(conn, session_key, msg.seqno, tcore.HEART_BEAT, b"")
                elif msg.cmd in (tcore.DP_QUERY, tcore.DP_QUERY_NEW):
                    with self.lock:
                        self.status_queries += 1
                        dps = dict(self.dps)
                    payload = json.dumps({"dps": dps}).encode()
                    enc = sess_cipher.encrypt(payload, use_base64=False)
                    self._send_encrypted(conn, session_key, msg.seqno, msg.cmd, enc)
        finally:
            with self.lock:
                if self._active_conn is conn:
                    self._active_conn = None
                    self._active_session_key = None
            try:
                conn.close()
            except OSError:
                pass

    def _serve(self):
        while not self.stop_event.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                self.accepts += 1
            t = threading.Thread(target=self._handle_client, args=(conn,), daemon=True)
            t.start()


def _patch_device_port(port: int):
    orig = poller.make_tinytuya_device

    def _wrapped(cfg: dict, persist: bool = True):
        d = orig(cfg, persist=persist)
        d.port = port
        return d

    return mock.patch.object(poller, "make_tinytuya_device", side_effect=_wrapped)


def _wait_until(pred, timeout: float = 5.0, interval: float = 0.05) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(interval)
    return pred()


class TestPollerHelpers(unittest.TestCase):
    def test_device_disables_hidden_retries(self):
        cfg = {
            "name": "s1",
            "type": "sensor",
            "id": TEST_ID,
            "ip": "127.0.0.1",
            "key": TEST_KEY,
            "version": "3.4",
        }
        d = poller.make_tinytuya_device(cfg, persist=True)
        self.assertTrue(d.socketPersistent)
        self.assertFalse(d.retry)
        self.assertEqual(d.socketRetryLimit, 1)
        self.assertEqual(d.socketRetryDelay, 0)

    def test_compute_backoff_exponential_and_914_floor(self):
        fixed = lambda a, b: 1.0
        self.assertEqual(poller.compute_backoff(1, base=5, maximum=300, rng=fixed), 5.0)
        self.assertEqual(poller.compute_backoff(2, base=5, maximum=300, rng=fixed), 10.0)
        self.assertEqual(poller.compute_backoff(3, base=5, maximum=300, rng=fixed), 20.0)
        self.assertEqual(poller.compute_backoff(10, base=5, maximum=300, rng=fixed), 300.0)
        self.assertEqual(
            poller.compute_backoff(1, err_code=str(tinytuya.ERR_KEY_OR_VER), base=5, err_914_min=60, rng=fixed),
            60.0,
        )

    def test_sensor_zero_temp_and_empty_dps(self):
        cfg = {"name": "s-zero", "type": "sensor", "id": "id-zero", "ip": "10.0.0.1"}
        self.assertFalse(poller.update_sensor_metrics(cfg, {"dps": {}}))
        self.assertFalse(poller.update_sensor_metrics(cfg, {"dps": {"1": True}}))
        self.assertTrue(poller.update_sensor_metrics(cfg, {"dps": {"101": 0, "102": 50}}))
        self.assertEqual(poller.sensor_temp.labels("id-zero", "10.0.0.1")._value.get(), 0.0)
        self.assertEqual(poller.sensor_humidity.labels("id-zero", "10.0.0.1")._value.get(), 50.0)

    def test_outlet_partial_push_updates_metrics(self):
        cfg = {"name": "plug-test", "type": "outlet", "id": "id-plug", "ip": "10.0.0.2"}
        self.assertTrue(poller.update_outlet_metrics(cfg, {"dps": {"1": True, "19": 1234, "20": 2305, "17": 5432}}))
        self.assertEqual(poller.outlet_switch.labels(device="plug-test", outlet="1")._value.get(), 1.0)
        self.assertAlmostEqual(poller.outlet_power.labels(device="plug-test")._value.get(), 123.4)
        self.assertAlmostEqual(poller.outlet_voltage.labels(device="plug-test")._value.get(), 230.5)
        self.assertAlmostEqual(poller.outlet_energy.labels(device="plug-test")._value.get(), 5.432)


class TestPersistentV34Integration(unittest.TestCase):
    def test_single_connection_reused_across_polls_and_heartbeats_and_async_push(self):
        srv = MockTuyaV34Server().start()
        stop = threading.Event()
        cfg = {
            "name": "sensor-persist",
            "type": "sensor",
            "id": "persist-id",
            "ip": "127.0.0.1",
            "key": TEST_KEY,
            "version": "3.4",
            "poll_interval": 1,
            "heartbeat_interval": 5,
            "min_reconnect_interval": 1,
        }
        try:
            with _patch_device_port(srv.port), mock.patch.object(poller, "RECV_POLL_INTERVAL", 0.2):
                t = threading.Thread(target=poller.poll_loop, args=(cfg, stop, 0.0), daemon=True)
                t.start()

                self.assertTrue(_wait_until(lambda: srv.status_queries >= 2, timeout=5.0))
                self.assertEqual(srv.accepts, 1, "should reuse a single TCP connection")
                self.assertEqual(srv.negotiations, 1, "should negotiate v3.4 session key once")
                self.assertEqual(poller.sensor_temp.labels("persist-id", "127.0.0.1")._value.get(), 24.5)
                self.assertEqual(poller.connection_up.labels(device="sensor-persist")._value.get(), 1.0)

                # Async push updates Prometheus immediately without waiting for poll
                srv.push_dps({"101": 273, "102": 64})
                self.assertTrue(
                    _wait_until(
                        lambda: poller.sensor_temp.labels("persist-id", "127.0.0.1")._value.get() == 27.3,
                        timeout=2.0,
                    )
                )
                self.assertEqual(poller.sensor_humidity.labels("persist-id", "127.0.0.1")._value.get(), 64.0)
                self.assertEqual(srv.accepts, 1)

                # Graceful shutdown closes socket cleanly
                stop.set()
                t.join(timeout=3.0)
                self.assertFalse(t.is_alive())
                self.assertTrue(srv.client_disconnected.wait(timeout=2.0))
                self.assertEqual(poller.connection_up.labels(device="sensor-persist")._value.get(), 0.0)
        finally:
            stop.set()
            srv.stop()

    def test_heartbeat_keeps_session_alive_and_ack_does_not_break_status(self):
        srv = MockTuyaV34Server().start()
        stop = threading.Event()
        cfg = {
            "name": "sensor-hb",
            "type": "sensor",
            "id": "hb-id",
            "ip": "127.0.0.1",
            "key": TEST_KEY,
            "version": "3.4",
            "poll_interval": 3,
            "heartbeat_interval": 1,  # bypass global clamp in direct test via patch below
            "min_reconnect_interval": 1,
        }
        try:
            with _patch_device_port(srv.port), \
                 mock.patch.object(poller, "RECV_POLL_INTERVAL", 0.2), \
                 mock.patch.object(poller, "resolve_heartbeat_interval", return_value=1):
                t = threading.Thread(target=poller.poll_loop, args=(cfg, stop, 0.0), daemon=True)
                t.start()

                self.assertTrue(_wait_until(lambda: srv.heartbeats >= 1 and srv.status_queries >= 2, timeout=6.0))
                self.assertEqual(srv.accepts, 1)
                self.assertEqual(srv.negotiations, 1)
                self.assertEqual(poller.poll_errors.labels(device="sensor-hb")._value.get(), 0.0)
                stop.set()
                t.join(timeout=3.0)
        finally:
            stop.set()
            srv.stop()

    def test_remote_disconnect_recovers_respecting_min_reconnect(self):
        srv = MockTuyaV34Server().start()
        stop = threading.Event()
        cfg = {
            "name": "sensor-reconnect",
            "type": "sensor",
            "id": "rec-id",
            "ip": "127.0.0.1",
            "key": TEST_KEY,
            "version": "3.4",
            "poll_interval": 10,
            "min_reconnect_interval": 1.0,
            "backoff_base": 1.0,
        }
        try:
            with _patch_device_port(srv.port), mock.patch.object(poller, "RECV_POLL_INTERVAL", 0.2):
                t = threading.Thread(target=poller.poll_loop, args=(cfg, stop, 0.0), daemon=True)
                t.start()

                self.assertTrue(_wait_until(lambda: srv.status_queries >= 1, timeout=4.0))
                srv.dps = {"101": 211, "102": 49}
                dropped_at = time.monotonic()
                srv.drop_active_connection()

                self.assertTrue(_wait_until(lambda: srv.negotiations >= 2 and srv.status_queries >= 2, timeout=6.0))
                elapsed = time.monotonic() - dropped_at
                self.assertGreaterEqual(elapsed, 0.8)
                self.assertEqual(poller.sensor_temp.labels("rec-id", "127.0.0.1")._value.get(), 21.1)
                self.assertEqual(poller.connection_up.labels(device="sensor-reconnect")._value.get(), 1.0)
                stop.set()
                t.join(timeout=3.0)
        finally:
            stop.set()
            srv.stop()

    def test_err_914_backs_off_without_hammering(self):
        srv = MockTuyaV34Server(refuse_negotiation=True).start()
        stop = threading.Event()
        cfg = {
            "name": "sensor-914",
            "type": "sensor",
            "id": "lock-id",
            "ip": "127.0.0.1",
            "key": TEST_KEY,
            "version": "3.4",
            "poll_interval": 1,
            "min_reconnect_interval": 1.0,
            "backoff_base": 1.0,
        }
        try:
            with _patch_device_port(srv.port), \
                 mock.patch.object(poller, "RECV_POLL_INTERVAL", 0.2), \
                 mock.patch.object(poller, "ERR_914_BACKOFF_MIN", 60.0):
                t = threading.Thread(target=poller.poll_loop, args=(cfg, stop, 0.0), daemon=True)
                t.start()

                self.assertTrue(_wait_until(lambda: srv.accepts >= 1, timeout=3.0))
                time.sleep(1.5)
                # Must NOT retry aggressively! Exactly 1 attempt during the 1.5s window.
                self.assertEqual(srv.accepts, 1)
                self.assertGreaterEqual(poller.backoff_seconds_g.labels(device="sensor-914")._value.get(), 48.0)
                self.assertEqual(poller.consecutive_errors_g.labels(device="sensor-914")._value.get(), 1.0)
                stop.set()
                t.join(timeout=3.0)
        finally:
            stop.set()
            srv.stop()


if __name__ == "__main__":
    unittest.main()
