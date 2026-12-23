# garage_main.py - v1.30
# Web + Telegram + VL53L0X. No DHT. No logic.py import.
#
# v1.30:
#   * Measured on the board: this firmware's Python heap grows into INTERNAL RAM on
#     demand (the pool Wi-Fi and the secure connection also use). So the limit for
#     Telegram is the internal RAM that is still free, not Python's own free
#     block. The check before every Telegram attempt now reads the internal heap
#     (esp32.idf_heap_info) and allocates NOTHING (the old test allocations
#     temporarily took up to 80 KB of internal RAM).
#   * MIN_TLS_BLOCK (config.py, default 50000) is now compared with the largest
#     free block of internal RAM.
#   * gc.collect() before every internal-RAM log line and at start, so garbage left
#     by compiling the program no longer hides free RAM.
#   * Compiling this file on the board costs ~64 KB of internal RAM; run it
#     precompiled (.mpy) or frozen into the firmware for Telegram to have room.
# v1.29:
#   * Crash "OSError: WiFi Out of Memory" at start-up: the v1.28 boot-time memory
#     probe allocated test blocks of up to ~67 KB BEFORE Wi-Fi started. On firmware
#     whose heap grows into the C heap this can starve the Wi-Fi driver. Now:
#       - no probing before Wi-Fi (the boot line uses non-allocating numbers),
#       - probe size is capped at 80 KB and it watches the internal RAM: if the
#         probe itself takes RAM, probing switches itself OFF (logged once) and the
#         internal-heap largest block is used instead,
#       - Wi-Fi start-up retries 3 times, then restarts the board (hard CPU reset)
#         - at most 3 restarts in a row - instead of crashing.
# v1.28:
#   * FIX: Thonny sets the board clock to your PC's LOCAL time when it connects, so
#     log stamps before NTP were 11 h off. The clock is now only used after NTP.
#   * FIX: no more restart loop. If memory is already fragmented right after boot
#     (the program itself caused it, e.g. it was compiled from source on the board)
#     a restart cannot help, so none is attempted. Telegram is PAUSED (logged every
#     60 s) instead of hanging 151 s, while door detection and the web page keep
#     working. Use the precompiled .mpy (or freeze the file into the firmware).
#   * Logs memory and which file the program runs from at start-up.
# v1.27:
#   * DHT22 / AM2302 is back. Pin = DHT_PIN in config.py (DHT_ENABLED = False turns
#     it off, DHT_PERIOD_S = seconds between readings, default 15). Readings are
#     filtered (impossible values rejected, median of the last 5, light smoothing).
#     Web page / JSON: "temp 24.3 degrees" and "humidity 55" (NO % sign for now).
#     Telegram: every message ends with "temp 24.3 degrees, humidity 55%".
#   * Web diagnostics: a self-test of the web server at start-up ("web selftest"),
#     the first connections and any accept errors are logged.
#   * LOG: the left-hand number is now the real time (HH:MM:SS local) once the
#     clock is set by NTP; before that it shows "+12s" (seconds since boot).
#   * FIX for the lock-up after ~15-30 min: memory slowly fragments, and when the
#     largest free block drops below ~60 KB the secure handshake hangs for 151 s.
#     Before every Telegram attempt the largest block is checked; if it is below
#     MIN_TLS_BLOCK (config; 60000 until v1.29, 50000 from v1.30) the unsent messages are saved to flash,
#     the board restarts itself (clean memory) and the messages are re-sent.
#     At most 3 such restarts in a row (counter cleared after a successful send).
# v1.26:
#   * FIX: web page died when select.poll() was unusable (v1.25 slept and never
#     accepted a connection). Accepting is now ALWAYS tried every tick; poll is
#     only used to wake up sooner.
#   * CHANGE: the "Garage alive" message every 5 min is gone. Instead, while the
#     door is OPEN you get "Garage door STILL OPEN" every OPEN_ALERT_S seconds
#     (default 300 = 5 min, 0 = off). Nothing is sent while the door is closed.
# v1.25 (changes on top of v1.24, nothing in the Telegram code was touched):
#   * FIX: readings >= FAR_MM (sensor says "nothing in range", e.g. 8190) were
#     thrown away, so an OPEN door never produced a reading. They now count as
#     FAR (= open). 65535 (bus error) is still ignored.
#   * TOF_DRIVER = "mini" in config.py selects the tiny driver (tof_mini.py).
#   * Web page answers immediately (poll instead of sleeping a whole tick) and
#     serves several simultaneous browser connections per pass.
#   * Logs free memory / largest free block before each Telegram attempt.
#   * Unused imports (io, sys) removed.
#
# v1.24 fixes:
#   * Timer-fed WDT (5 s period, hardware Timer) - survives the
#     150 s TLS stalls without a WDT abort. This is the primary fix.
#   * SO_LINGER prime restored (matches v1.22 that worked).
#   * 3 s stabilise wait after WiFi before first TG attempt, so
#     routes/ARP are ready.
#   * Boot message queued, not sent directly - loop retries.
#   * TG cooldown 60 s after fail (gives web/sensor time between stalls).
#   * Skip next IP if first attempt took >30 s (avoid double 150 s stall).
#   * IDF heap logging at init stages.
import gc, json, time
import machine, network, socket, struct, select
from machine import Pin, SoftI2C, WDT, Timer

import config

try:
    import ssl
except ImportError:
    import ussl as ssl

try:
    import esp32
except ImportError:
    esp32 = None

VL53L0X = None
_drv_name = "none"
if getattr(config, "TOF_DRIVER", "full") == "mini":
    _order = ("tof_mini", "VL53L0X", "vl53l0x")
else:
    _order = ("VL53L0X", "vl53l0x", "tof_mini")
for _m in _order:
    try:
        VL53L0X = __import__(_m).VL53L0X
        _drv_name = _m
        break
    except ImportError:
        pass

VERSION = "1.30"
TG_IPS = ["149.154.166.110", "149.154.167.51"]
USE_PRIME = True
SO_LINGER = 0x0080
TG_COOLDOWN_MS = 60000        # 60 s between TG attempts after fail
SKIP_IP_AFTER_MS = 30000      # if IP1 took >30 s, don't try IP2
WIFI_STABILISE_MS = 3000

_led_pin = None
_log = []
_pending_msgs = []
_last_tg_fail_ms = [0]
_state = {
    "state": "CLOSED", "state_since_ms": 0,
    "last_state": None, "last_duration_s": 0,
    "uptime_s": 0, "tg_ok": False, "tg_fail": 0,
    "last_error": "", "ip": "", "wifi": False,
    "web_hits": 0, "door_changes": 0,
}
_mono = [0, time.ticks_ms()]
_ntp_next = [0]
_sensor_dev = None
_sensor_pending = {"state": None, "count": 0}
_next_sample_ms = [0]
_open_alert_at = [None]      # when the next 'still open' reminder is due
_poll_ok = [True]
_clock_ok = [False]            # True only after NTP has set the clock
_BOOT_MS = time.ticks_ms()     # when THIS program started (ticks_ms itself survives a soft reboot)
MEM_RESTART_MIN_UPTIME_MS = 120000   # a restart cannot cure fragmentation caused by booting
_env = {"t": None, "h": None, "bad": 0}   # filtered temperature / humidity
_t_win = []
_h_win = []
_dht_dev = [None]
_dht_next = [0]
_web_log = [0]
DHT_FAIL_LIMIT = 20            # this many bad readings in a row = value becomes n/a
_wdt = None
_wdt_timer = None


# ------------------------------------------------------------------ helpers
def mono_ms():
    now = time.ticks_ms()
    _mono[0] += time.ticks_diff(now, _mono[1])
    _mono[1] = now
    return _mono[0]


def _stamp():
    """HH:MM:SS local time once the clock is set, else '+<seconds since boot>s'."""
    try:
        u = time.time()
        if _clock_ok[0] and time.gmtime(u)[0] >= 2024:
            t = time.gmtime(u + _nsw_offset(u))
            return "%02d:%02d:%02d" % (t[3], t[4], t[5])
    except Exception:
        pass
    return "+%ds" % (time.ticks_diff(time.ticks_ms(), _BOOT_MS) // 1000)


def log(msg):
    line = "%8s %s" % (_stamp(), msg)
    if getattr(config, "DEBUG", True):
        print(line)
    _log.append(line)
    L = getattr(config, "LOG_LINES", 60)
    while len(_log) > L:
        del _log[0]


def _idf_heap():
    if esp32 is None:
        return None
    try:
        info = esp32.idf_heap_info(esp32.HEAP_DATA)
        if not info:
            return None
        return (sum(h[1] for h in info), max(h[2] for h in info))
    except Exception:
        return None


def _idf_log(tag):
    gc.collect()
    h = _idf_heap()
    if h is None:
        log("idf[%s]: n/a" % tag)
    else:
        log("idf[%s]: %d/%d" % (tag, h[0], h[1]))


def _max_block():
    """Largest block of INTERNAL RAM still free - what the secure connection needs.
    On ESP32 builds the Python heap grows into internal RAM on demand, so this is
    the number that matters, and reading it allocates nothing. Only on builds
    without esp32.idf_heap_info do we fall back to probing Python's own heap with a
    capped test allocation."""
    gc.collect()
    h = _idf_heap()
    if h:
        return h[1]
    lo, hi = 0, min(gc.mem_free(), 80000)
    while hi - lo > 1024:
        mid = (lo + hi) // 2
        try:
            b = bytearray(mid)
            del b
            lo = mid
        except MemoryError:
            hi = mid
    return lo


def _mem_log(tag):
    gc.collect()
    fr = gc.mem_free()
    blk = _max_block()
    h = _idf_heap()
    log("mem[%s]: python free %d, internal RAM free %s, largest block %d" % (
        tag, fr, h[0] if h else "n/a", blk))
    return blk


RESTART_FILE = "memrestart.json"
OUTBOX_FILE = "outbox.json"


def _rm(path):
    try:
        import os
        os.remove(path)
    except OSError:
        pass


def _restart_info():
    """(restarts so far, door state before the restart) from the flag file."""
    try:
        with open(RESTART_FILE) as f:
            d = json.loads(f.read())
        return int(d.get("n", 0)), d.get("state")
    except (OSError, ValueError):
        return 0, None


def _save_outbox():
    if not _pending_msgs:
        return
    try:
        with open(OUTBOX_FILE, "w") as f:
            for m in _pending_msgs:
                f.write(json.dumps(m) + "\n")
        log("saved %d unsent message(s) to flash" % len(_pending_msgs))
    except OSError as e:
        log("outbox save failed %r" % e)


def _load_outbox():
    try:
        with open(OUTBOX_FILE) as f:
            lines = f.readlines()
    except OSError:
        return 0
    n = 0
    for ln in lines:
        try:
            _pending_msgs.append(json.loads(ln) + "\n(re-sent after a restart)")
            n += 1
        except ValueError:
            pass
    _rm(OUTBOX_FILE)
    return n


def _memory_restart(blk):
    """Memory is too fragmented for a secure connection: restart to get it back.
    Gives up after 3 restarts in a row (the counter is cleared by a successful send)."""
    n, _s = _restart_info()
    if time.ticks_diff(time.ticks_ms(), _BOOT_MS) < MEM_RESTART_MIN_UPTIME_MS:
        return                                # fragmentation came from booting: a restart cannot fix it
    if n >= 3:
        log("mem: block %d is small but %d restarts did not help - not restarting again" % (blk, n))
        return
    _save_outbox()
    try:
        with open(RESTART_FILE, "w") as f:
            f.write(json.dumps({"n": n + 1, "state": _state["state"]}))
    except OSError:
        pass
    log("mem: largest block %d < %d - restarting to defragment memory (restart %d)" % (
        blk, getattr(config, "MIN_TLS_BLOCK", 50000), n + 1))
    time.sleep_ms(300)
    machine.reset()


def _median(v):
    s = sorted(v)
    n = len(s)
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2


def _env_add(t, h):
    """Filter: reject impossible values, median of the last 5, then light smoothing."""
    if not (-40 <= t <= 80 and 0 <= h <= 100):
        return False
    for win, v in ((_t_win, t), (_h_win, h)):
        win.append(v)
        if len(win) > 5:
            del win[0]
    if len(_t_win) < 3:                 # a median of 1-2 values can be fooled by a glitch
        return True
    mt = _median(_t_win)
    mh = _median(_h_win)
    _env["t"] = mt if _env["t"] is None else _env["t"] + 0.3 * (mt - _env["t"])
    _env["h"] = mh if _env["h"] is None else _env["h"] + 0.3 * (mh - _env["h"])
    return True


def _dht_init():
    if not getattr(config, "DHT_ENABLED", True):
        log("dht: off (DHT_ENABLED is False in config.py)")
        return
    pin = getattr(config, "DHT_PIN", None)
    if pin is None:
        log("dht: no DHT_PIN in config.py")
        return
    try:
        import dht
        _dht_dev[0] = dht.DHT22(Pin(pin))
        _dht_next[0] = time.ticks_add(mono_ms(), 3000)   # sensor needs ~1 s after power-up
        log("dht: DHT22 on pin %d" % pin)
    except Exception as e:
        log("dht: init failed %r" % e)


def _dht_read():
    ok = False
    try:
        dev = _dht_dev[0]
        dev.measure()
        t = dev.temperature()
        h = dev.humidity()
        ok = _env_add(t, h)
        if not ok:
            log("dht: rejected %.1f / %.1f" % (t, h))
    except Exception as e:
        if _env["bad"] % DHT_FAIL_LIMIT == 0:           # do not flood the log
            log("dht: read failed %r" % e)
    if ok:
        _env["bad"] = 0
    else:
        _env["bad"] += 1
        if _env["bad"] >= DHT_FAIL_LIMIT:               # no good reading for a while
            _env["t"] = _env["h"] = None
            del _t_win[:]
            del _h_win[:]


def _env_line():
    """Extra line for every Telegram message ('' if the DHT22 is not in use)."""
    if _dht_dev[0] is None:
        return ""
    t, h = _env["t"], _env["h"]
    if t is None or h is None:
        return "temp n/a"
    return "temp %.1f degrees, humidity %d%%" % (t, int(h + 0.5))


def _wifi_start(w):
    """Radio on. 'WiFi Out of Memory' = the driver could not get internal RAM:
    retry, then restart the board (frees everything) - at most 3 times in a row."""
    for attempt in (1, 2, 3):
        try:
            w.active(True)
            _rm("wifirestart.txt")
            return
        except OSError as e:
            _idf_log("wifi_start_%d" % attempt)
            log("wifi: radio start failed (%r), attempt %d/3" % (e, attempt))
            try:
                w.active(False)
            except Exception:
                pass
            gc.collect()
            time.sleep_ms(1500)
    n = 0
    try:
        with open("wifirestart.txt") as f:
            n = int(f.read())
    except (OSError, ValueError):
        pass
    if n < 3:
        try:
            with open("wifirestart.txt", "w") as f:
                f.write(str(n + 1))
        except OSError:
            pass
        log("wifi: restarting the board to free memory (%d of 3)" % (n + 1))
        time.sleep_ms(300)
        machine.reset()
    log("wifi: still out of memory after 3 restarts - giving up")
    raise OSError("WiFi Out of Memory")


def _urlencode(s):
    out = []
    for b in s.encode("utf-8"):
        if ((48 <= b <= 57) or (65 <= b <= 90) or (97 <= b <= 122)
                or b in (45, 46, 95, 126)):
            out.append(chr(b))
        else:
            out.append("%%%02X" % b)
    return "".join(out)


# --- time ---
def _first_sunday(year, month):
    t = time.mktime((year, month, 1, 0, 0, 0, 0, 0, -1))
    wd = time.gmtime(t)[6]
    return t + ((6 - wd) % 7) * 86400


def _nsw_offset(utc_secs):
    std = utc_secs + 36000
    y = time.gmtime(std)[0]
    dst_start = _first_sunday(y, 10) + 2 * 3600
    dst_end = _first_sunday(y, 4) + 2 * 3600
    return 39600 if (std < dst_end or std >= dst_start) else 36000


def fmt_local(utc_secs=None):
    if utc_secs is None:
        utc_secs = time.time()
    try:
        if not _clock_ok[0] or time.gmtime(utc_secs)[0] < 2024:
            return "clock not set"
    except Exception:
        return "clock not set"
    t = time.gmtime(utc_secs + _nsw_offset(utc_secs))
    days = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
    months = ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
              "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
    return "%s %02d %s %02d:%02d:%02d" % (
        days[t[6]], t[2], months[t[1] - 1], t[3], t[4], t[5])


def fmt_dur(s):
    s = int(s)
    if s < 60:
        return "%ds" % s
    m, s = divmod(s, 60)
    if m < 60:
        return "%dm %02ds" % (m, s)
    h, m = divmod(m, 60)
    if h < 24:
        return "%dh %02dm" % (h, m)
    d, h = divmod(h, 24)
    return "%dd %02dh" % (d, h)


def _sync_ntp():
    try:
        import ntptime
        ntptime.host = getattr(config, "NTP_HOST", "pool.ntp.org")
        ntptime.settime()
        _clock_ok[0] = True
        return True
    except Exception as e:
        log("ntp fail: %r" % e)
        return False


# --- WDT with hardware timer feeder ---
def _wdt_init():
    global _wdt, _wdt_timer
    if not getattr(config, "WDT_ENABLED", True):
        return
    try:
        _wdt = WDT(timeout=getattr(config, "WDT_MS", 180000))
        def _tick(_):
            try:
                if _wdt is not None:
                    _wdt.feed()
            except Exception:
                pass
        _wdt_timer = Timer(1)
        _wdt_timer.init(period=5000, mode=Timer.PERIODIC, callback=_tick)
        log("wdt: %d ms, timer feeder 5 s"
            % getattr(config, "WDT_MS", 180000))
    except Exception as e:
        log("wdt: init failed %r" % e)


def _wdt_feed():
    if _wdt is not None:
        try:
            _wdt.feed()
        except Exception:
            pass


# --- primed HTTP (SO_LINGER restored) ---
def _prime(addr):
    p = socket.socket()
    p.settimeout(5)
    try:
        try:
            p.setsockopt(socket.SOL_SOCKET, SO_LINGER,
                         struct.pack("HH", 1, 0))
        except Exception:
            pass  # warning logged by lwIP - harmless, matches v1.22
    except Exception:
        pass
    try:
        p.connect(addr)
        p.close()
        log("prime ok")
        return True
    except Exception as e:
        log("prime: %r" % e)
        try:
            p.close()
        except Exception:
            pass
        return False


def _http_get(host, path, ip, timeout=15):
    if USE_PRIME:
        _prime((ip, 443))
    h = _idf_heap()
    if h:
        log("heap %d/%d" % h)
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((ip, 443))
    except Exception as e:
        log("tcp: %r" % e)
        try:
            s.close()
        except Exception:
            pass
        raise
    log("tcp ok")
    try:
        ss = ssl.wrap_socket(s, server_hostname=host)
        log("tls ok")
    except Exception as e:
        log("tls FAIL: %r" % e)
        try:
            s.close()
        except Exception:
            pass
        raise
    try:
        req = "GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n" % (
            path, host)
        ss.write(req.encode())
        data = b""
        while len(data) < 4096:
            c = ss.read(512)
            if not c:
                break
            data += c
        head, _, body = data.partition(b"\r\n\r\n")
        parts = head.split(b"\r\n", 1)[0].split(b" ", 2)
        code = int(parts[1]) if len(parts) >= 2 else 0
        return code, body.decode("utf-8", "replace")
    finally:
        try:
            ss.close()
        except Exception:
            pass
        gc.collect()


def tg_send(text):
    blk = _mem_log("before tg")
    if blk < getattr(config, "MIN_TLS_BLOCK", 50000):
        _memory_restart(blk)                  # restarts, unless too soon after boot / limit hit
        return False, "Telegram paused: internal RAM largest block %d < %d (secure connection would hang)" % (
            blk, getattr(config, "MIN_TLS_BLOCK", 50000))
    env = _env_line()
    if env:
        text = text + "\n" + env
    path = "/bot%s/sendMessage?chat_id=%s&text=%s" % (
        config.BOT_TOKEN, config.CHAT_ID, _urlencode(text))
    for ip in TG_IPS:
        t0 = mono_ms()
        try:
            code, body = _http_get("api.telegram.org", path, ip)
            if code == 200:
                return True, "ok"
            return False, "HTTP %d %s" % (code, body[:80])
        except Exception as e:
            elapsed = time.ticks_diff(mono_ms(), t0)
            log("tg %s: %r after %d ms" % (ip, e, elapsed))
            # If this IP took >30 s, it's the MTU black hole — don't burn
            # another 150 s trying IP2. Fail once and let the loop cool down.
            if elapsed > SKIP_IP_AFTER_MS:
                log("tg: skipping next IP (slow fail)")
                break
    return False, "all IPs failed"


# --- sensor ---
def _sensor_init():
    global _sensor_dev
    if VL53L0X is None:
        log("sensor: library missing")
        return False
    try:
        i2c = SoftI2C(sda=Pin(getattr(config, "TOF_SDA", 13)),
                      scl=Pin(getattr(config, "TOF_SCL", 15)), freq=100000)
        if 0x29 not in i2c.scan():
            log("sensor: not found on I2C")
            return False
        _sensor_dev = VL53L0X(i2c)
        log("sensor: ready (driver %s)" % _drv_name)
        return True
    except Exception as e:
        log("sensor: init failed %r" % e)
        _sensor_dev = None
        return False


def _sensor_read_burst():
    if _sensor_dev is None:
        return None
    n = getattr(config, "BURST_N", 5)
    gap = getattr(config, "BURST_GAP_MS", 100)
    far = getattr(config, "FAR_MM", 2000)
    min_v = getattr(config, "MIN_VALID", 3)
    vals = []
    for i in range(n):
        try:
            v = _sensor_dev.read()
            if v is not None and 0 < v != 65535:      # 65535 = bus error, ignore
                vals.append(far if v >= far else int(v))   # >= far = nothing in range = open
        except Exception:
            pass
        if i < n - 1:
            time.sleep_ms(gap)
    if len(vals) < min_v:
        return None
    s = sorted(vals)[1:-1] if len(vals) >= 3 else vals
    return sum(s) // len(s)


def _sensor_handle_reading(detected, mm):
    if detected == _state["state"]:
        _sensor_pending["state"] = None
        _sensor_pending["count"] = 0
        return
    if detected == _sensor_pending["state"]:
        _sensor_pending["count"] += 1
    else:
        _sensor_pending["state"] = detected
        _sensor_pending["count"] = 1
    if _sensor_pending["count"] >= getattr(config, "CONFIRM_BURSTS", 2):
        log("sensor: confirm %s -> %s (%d mm)"
            % (_state["state"], detected, mm))
        _set_state(detected)
        _sensor_pending["state"] = None
        _sensor_pending["count"] = 0


# --- web ---
def _esc(t):
    return str(t).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _current_state_duration_s():
    if not _state["state_since_ms"]:
        return 0
    return time.ticks_diff(mono_ms(), _state["state_since_ms"]) // 1000


def status_dict():
    d = {
        "version": VERSION,
        "state": _state["state"],
        "now": fmt_local(),
        "state_duration": fmt_dur(_current_state_duration_s()),
        "last_state": _state["last_state"] or "-",
        "last_duration": (fmt_dur(_state["last_duration_s"])
                          if _state["last_state"] else "-"),
    }
    if _dht_dev[0] is not None:
        t, h = _env["t"], _env["h"]
        d["temp"] = ("%.1f degrees" % t) if t is not None else "n/a"
        d["humidity"] = ("%d" % int(h + 0.5)) if h is not None else "n/a"
    d["uptime_s"] = _state["uptime_s"]
    d["wifi"] = _state["wifi"]
    d["tg_ok"] = _state["tg_ok"]
    d["tg_fail"] = _state["tg_fail"]
    d["last_error"] = _state["last_error"]
    d["web_hits"] = _state["web_hits"]
    d["door_changes"] = _state["door_changes"]
    d["pending"] = len(_pending_msgs)
    d["free"] = gc.mem_free()
    return d


def html_page():
    s = status_dict()
    col = "#ef6c00" if s["state"] == "OPEN" else "#2e7d32"
    rows = "".join(
        "<tr><td>%s</td><td>%s</td></tr>" % (k, _esc(str(s[k])))
        for k in s
    )
    return ("<!doctype html><html><head><meta charset=utf-8>"
            '<meta http-equiv="refresh" content="10">'
            "<title>Garage</title><style>"
            "body{font-family:sans-serif;text-align:center;margin:1em}"
            ".s{font-size:3em;font-weight:bold;padding:.3em;border-radius:.2em;"
            "color:#fff;background:" + col + "}"
            "td{padding:.2em .6em;text-align:left}table{margin:1em auto}"
            "</style></head><body>"
            '<div class="s">' + s["state"] + "</div>"
            "<p><a href=/open>open</a> | <a href=/close>close</a> | "
            "<a href=/toggle>toggle</a></p>"
            "<table>" + rows + "</table>"
            "<p><a href=/status>json</a> | <a href=/log>log</a></p>"
            "</body></html>")


def _send(cl, code, ctype, body):
    b = body.encode("utf-8")
    hdr = ("HTTP/1.0 %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n"
           "Cache-Control: no-store, no-cache, must-revalidate\r\n"
           "Pragma: no-cache\r\nExpires: 0\r\n"
           "Connection: close\r\n\r\n" % (code, ctype, len(b)))
    cl.write(hdr.encode())
    cl.write(b)


def _send_redirect(cl, location, msg=""):
    body = msg.encode("utf-8")
    hdr = ("HTTP/1.0 303 See Other\r\nLocation: %s\r\n"
           "Content-Type: text/plain; charset=utf-8\r\n"
           "Content-Length: %d\r\n"
           "Cache-Control: no-store, no-cache, must-revalidate\r\n"
           "Pragma: no-cache\r\nExpires: 0\r\n"
           "Connection: close\r\n\r\n" % (location, len(body)))
    cl.write(hdr.encode())
    if body:
        cl.write(body)


def _set_state(new_state):
    if new_state == _state["state"]:
        return False
    old = _state["state"]
    now_ms = mono_ms()
    if _state["state_since_ms"]:
        _state["last_duration_s"] = (
            time.ticks_diff(now_ms, _state["state_since_ms"]) // 1000)
    _state["last_state"] = old
    _state["state"] = new_state
    _state["state_since_ms"] = now_ms
    _state["door_changes"] += 1
    log("door: %s -> %s" % (old, new_state))
    if _led_pin is not None:
        _led_pin.value(1 if new_state == "OPEN" else 0)

    msg = "Garage door %s" % new_state
    if _state["last_state"] and _state["last_duration_s"] > 0:
        msg += "\nwas %s for %s" % (
            _state["last_state"], fmt_dur(_state["last_duration_s"]))
    ts = fmt_local()
    if ts and ts != "clock not set":
        msg += "\n" + ts
    _pending_msgs.append(msg)
    log("queued tg: " + msg.replace("\n", " | "))
    return True


def _serve(cl):
    try:
        cl.settimeout(2)
        req = b""
        while len(req) < 1024:
            try:
                chunk = cl.recv(512)
            except Exception:
                break
            if not chunk:
                break
            req += chunk
            if b"\r\n\r\n" in req:
                break
        parts = req.split(b"\r\n", 1)[0].split()
        path = parts[1].decode() if len(parts) > 1 else "/"
        _state["web_hits"] += 1
        if _web_log[0] < 14:
            _web_log[0] += 1
            log("web: request %s (%d bytes)" % (path, len(req)))
        if path == "/open":
            changed = _set_state("OPEN")
            _send_redirect(cl, "/", "OPEN" + (" (changed)" if changed else ""))
        elif path == "/close":
            changed = _set_state("CLOSED")
            _send_redirect(cl, "/",
                           "CLOSED" + (" (changed)" if changed else ""))
        elif path == "/toggle":
            new = "CLOSED" if _state["state"] == "OPEN" else "OPEN"
            _set_state(new)
            _send_redirect(cl, "/", new)
        elif path.startswith("/status"):
            _send(cl, "200 OK", "application/json",
                  json.dumps(status_dict()))
        elif path.startswith("/log"):
            _send(cl, "200 OK", "text/plain", "\n".join(_log))
        elif path == "/" or path.startswith("/?"):
            _send(cl, "200 OK", "text/html", html_page())
        else:
            _send(cl, "404 Not Found", "text/plain", "not found")
    except Exception as e:
        log("web: %r" % e)
    finally:
        try:
            cl.settimeout(0.2)
            while cl.recv(256):
                pass
        except Exception:
            pass
        try:
            cl.close()
        except Exception:
            pass


def _wait_for_web(srv, poller, ms):
    """Wait up to 'ms' (poll wakes us early when a browser connects), then ALWAYS
    try to accept: a non-blocking accept costs nothing when nobody is waiting, and
    it keeps the web page working even if poll() is missing or misbehaves."""
    if srv is None:
        time.sleep_ms(ms)
        return
    waited = False
    if poller is not None and _poll_ok[0]:
        try:
            poller.poll(ms)
            waited = True
        except Exception as e:
            _poll_ok[0] = False
            log("web: poll() failed (%r) - using plain sleep" % e)
    if not waited:
        time.sleep_ms(ms)
    for _ in range(4):                     # browsers open several connections at once
        try:
            cl, a = srv.accept()
        except OSError as e:
            if e.args and e.args[0] not in (11, 110, 116) and _web_log[0] < 40:
                _web_log[0] += 1                  # 11 = nobody waiting (normal)
                log("web: accept error %r" % e)
            break
        if _web_log[0] < 14:
            _web_log[0] += 1
            log("web: connection from %s" % (a,))
        _serve(cl)


def _web_selftest(srv, ip, port):
    """Connect to our own web server from the inside. If this works but a browser
    still cannot load the page, the network (not this program) is blocking it."""
    for target in (ip, "127.0.0.1"):
        c = None
        try:
            c = socket.socket()
            c.settimeout(2)
            c.connect(socket.getaddrinfo(target, port)[0][-1])
            for _ in range(10):
                try:
                    cl, _a = srv.accept()
                    cl.close()
                    log("web selftest OK via %s: the server accepts connections" % target)
                    return
                except OSError:
                    time.sleep_ms(100)
            log("web selftest via %s: connected but accept() saw nothing" % target)
        except Exception as e:
            log("web selftest via %s FAILED: %r" % (target, e))
        finally:
            try:
                c.close()
            except Exception:
                pass


# ------------------------------------------------------------------ main
def main():
    global _led_pin
    _led_pin = Pin(getattr(config, "LED_PIN", 25), Pin.OUT)
    _led_pin.value(0)

    print("Garage code started!")
    gc.collect()
    log("v%s starting" % VERSION)
    log("code file: %s" % globals().get("__file__", "(run from the editor)"))
    log("mem[boot]: gc free %d, used %d" % (gc.mem_free(), gc.mem_alloc()))
    _idf_log("boot")
    mono_ms()
    _state["state_since_ms"] = mono_ms()

    # ---- WiFi ----
    w = network.WLAN(network.STA_IF)
    _wifi_start(w)
    time.sleep_ms(500)
    try:
        w.config(pm=0)
        log("wifi: pm=0")
    except Exception:
        try:
            w.config(pm=w.PM_NONE)
            log("wifi: pm=PM_NONE")
        except Exception:
            pass
    if not w.isconnected():
        log("wifi: connect %s" % config.WIFI_SSID)
        try:
            w.disconnect()
        except Exception:
            pass
        w.connect(config.WIFI_SSID, config.WIFI_PASSWORD)
        for _ in range(300):
            if w.isconnected():
                break
            time.sleep_ms(100)
    if w.isconnected():
        log("wifi ok %s" % w.ifconfig()[0])
        _state["wifi"] = True
        _state["ip"] = w.ifconfig()[0]
    else:
        log("wifi FAIL")
    _idf_log("post_wifi")

    # ---- NTP ----
    if w.isconnected() and _sync_ntp():
        log("ntp ok: " + fmt_local())
    else:
        log("ntp not synced - will retry")
    _ntp_next[0] = time.ticks_add(time.ticks_ms(), 60000)
    _idf_log("post_ntp")

    # ---- WDT ----
    _wdt_init()

    # ---- stabilise: give WiFi routes/ARP time to establish ----
    if WIFI_STABILISE_MS > 0:
        log("stabilise %d ms" % WIFI_STABILISE_MS)
        time.sleep_ms(WIFI_STABILISE_MS)

    # ---- sensor ----
    _idf_log("pre_sensor")
    _sensor_init()
    _idf_log("post_sensor_init")
    if _sensor_dev is not None:
        log("sensor: first burst")
        mm = _sensor_read_burst()
        if mm is not None:
            initial = ("OPEN" if mm > getattr(config, "OPEN_MM", 200)
                       else "CLOSED")
            _state["state"] = initial
            _state["state_since_ms"] = mono_ms()
            if _led_pin is not None:
                _led_pin.value(1 if initial == "OPEN" else 0)
            log("sensor: initial %s (%d mm)" % (initial, mm))
        else:
            log("sensor: first burst failed, default %s" % _state["state"])
    _idf_log("post_sensor_burst")
    _dht_init()
    _next_sample_ms[0] = time.ticks_add(
        mono_ms(), getattr(config, "SAMPLE_PERIOD_S", 15) * 1000)

    # ---- web server ----
    srv = None
    port = getattr(config, "WEB_PORT", 80)
    try:
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", port))
        srv.listen(4)
        srv.settimeout(0)
        log("web ok port %d" % port)
        _web_selftest(srv, _state["ip"] or "127.0.0.1", port)
    except Exception as e:
        log("web FAIL: %r" % e)
    poller = None
    if srv is not None:
        try:
            poller = select.poll()
            poller.register(srv, select.POLLIN)
        except Exception as e:
            log("web poll unavailable: %r" % e)
            poller = None
    _idf_log("post_web")

    # ---- queue boot message (loop will send when ready) ----
    n_restarts, was_state = _restart_info()
    restored = _load_outbox()
    if restored:
        log("restored %d unsent message(s) from flash" % restored)
    if n_restarts > 0:
        # planned restart to free memory: no "booted" message, send the backlog at once
        log("planned memory restart #%d: boot message skipped" % n_restarts)
        _last_tg_fail_ms[0] = time.ticks_add(mono_ms(), -TG_COOLDOWN_MS - 1)
        if was_state and _state["state"] != was_state:
            _pending_msgs.append("Garage door %s\n(changed while restarting)" % _state["state"])
    else:
        boot_msg = "Garage booted (state %s)" % _state["state"]
        ts = fmt_local()
        if ts and ts != "clock not set":
            boot_msg += "\n" + ts
        _pending_msgs.append(boot_msg)
        log("queued tg: " + boot_msg.replace("\n", " | "))

    # ---- loop ----
    open_alert_ms = int(getattr(config, "OPEN_ALERT_S", 300)) * 1000
    dht_period_ms = int(getattr(config, "DHT_PERIOD_S", 15)) * 1000
    tick = getattr(config, "TICK_MS", 250)
    open_mm = getattr(config, "OPEN_MM", 200)
    sample_period_ms = getattr(config, "SAMPLE_PERIOD_S", 15) * 1000

    while True:
        try:
            _wdt_feed()
            _wait_for_web(srv, poller, tick)
            mono_ms()
            _state["uptime_s"] = mono_ms() // 1000

            # NTP resync
            if time.ticks_diff(time.ticks_ms(), _ntp_next[0]) >= 0:
                if _sync_ntp():
                    log("ntp ok: " + fmt_local())
                    _ntp_next[0] = time.ticks_add(
                        time.ticks_ms(), 6 * 3600 * 1000)
                else:
                    _ntp_next[0] = time.ticks_add(
                        time.ticks_ms(), 60000)

            # sensor burst if due
            if (_sensor_dev is not None
                    and time.ticks_diff(mono_ms(), _next_sample_ms[0]) >= 0):
                _next_sample_ms[0] = time.ticks_add(mono_ms(),
                                                    sample_period_ms)
                mm = _sensor_read_burst()
                if mm is not None:
                    detected = "OPEN" if mm > open_mm else "CLOSED"
                    log("sensor: %d mm -> %s" % (mm, detected))
                    _sensor_handle_reading(detected, mm)

            # temperature / humidity
            if (_dht_dev[0] is not None
                    and time.ticks_diff(mono_ms(), _dht_next[0]) >= 0):
                _dht_read()
                # first 3 readings quickly (2.5 s apart), then every DHT_PERIOD_S
                _dht_next[0] = time.ticks_add(
                    mono_ms(), 2500 if len(_t_win) < 3 else dht_period_ms)

            # "still open" reminder: every OPEN_ALERT_S while the door is OPEN,
            # nothing at all while it is closed
            if _state["state"] == "OPEN" and open_alert_ms > 0:
                now_m = mono_ms()
                if _open_alert_at[0] is None:
                    _open_alert_at[0] = time.ticks_add(now_m, open_alert_ms)
                elif time.ticks_diff(now_m, _open_alert_at[0]) >= 0:
                    _open_alert_at[0] = time.ticks_add(now_m, open_alert_ms)
                    if not any(m.startswith("Garage door STILL OPEN")
                               for m in _pending_msgs):      # never stack reminders
                        alert = "Garage door STILL OPEN\nopen for %s" % fmt_dur(
                            _current_state_duration_s())
                        ts = fmt_local()
                        if ts and ts != "clock not set":
                            alert += "\n" + ts
                        _pending_msgs.append(alert)
                        log("queued tg: " + alert.replace("\n", " | "))
            else:
                _open_alert_at[0] = None

            # TG queue (with cooldown after fail)
            if (_pending_msgs
                    and time.ticks_diff(mono_ms(), _last_tg_fail_ms[0])
                        > TG_COOLDOWN_MS):
                msg = _pending_msgs[0]
                first_ok = not _state["tg_ok"]
                ok, info = tg_send(msg)
                if ok:
                    _pending_msgs.pop(0)
                    _state["tg_ok"] = True
                    if first_ok:
                        _rm(RESTART_FILE)          # memory is fine again
                    log("tg: sent: " + msg.replace("\n", " | "))
                else:
                    _state["tg_fail"] += 1
                    _state["last_error"] = info
                    _last_tg_fail_ms[0] = mono_ms()
                    log("tg: FAIL " + info)
        except KeyboardInterrupt:
            raise
        except Exception as e:
            log("loop: %r" % e)
            time.sleep_ms(1000)


if __name__ in ("__main__", "garage_main"):
    main()