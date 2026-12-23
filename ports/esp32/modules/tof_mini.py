# tof_mini.py - tiny VL53L0X driver: just enough to tell "near" from "far".
# Same interface as the full driver:  VL53L0X(i2c).read()  -> distance in mm
# (8190 or more = nothing in range).
#
# It follows the same start-up steps as the full driver but SKIPS ST's reference-
# spot selection and the ~80 "tuning" registers. Those only improve accuracy,
# so readings are a little rougher - fine for open/closed. About 1 KB of RAM
# instead of ~12 KB.
import time


class VL53L0X:
    def __init__(self, i2c, address=0x29):
        self.i2c = i2c
        self.a = address
        self.stop = 0
        self._init()

    def _w(self, reg, val):
        self.i2c.writeto_mem(self.a, reg, bytes((val,)))

    def _r(self, reg):
        return self.i2c.readfrom_mem(self.a, reg, 1)[0]

    def _wait(self, reg, mask, want_set):
        for _ in range(1000):
            if bool(self._r(reg) & mask) == want_set:
                return
            time.sleep_ms(1)
        raise OSError(116, "VL53L0X timeout")

    def _cal(self, vhv):                      # one reference calibration
        self._w(0x00, 0x01 | vhv)
        self._wait(0x13, 0x07, True)
        self._w(0x0B, 0x01)
        self._w(0x00, 0x00)

    def _init(self):
        w, r = self._w, self._r
        w(0x89, r(0x89) | 0x01)               # 2.8 V I/O
        w(0x88, 0x00)                         # I2C standard mode
        w(0x80, 0x01)
        w(0xFF, 0x01)
        w(0x00, 0x00)
        self.stop = r(0x91)
        w(0x00, 0x01)
        w(0xFF, 0x00)
        w(0x80, 0x00)
        w(0x60, r(0x60) | 0x12)               # relax signal checks
        self.i2c.writeto_mem(self.a, 0x44, b"\x00\x0c")   # signal rate limit
        w(0x01, 0xFF)
        w(0x0A, 0x04)                         # interrupt = new sample ready
        w(0x84, r(0x84) & 0xEF)               # interrupt active low
        w(0x0B, 0x01)
        w(0x01, 0x01)
        self._cal(0x40)                       # VHV calibration
        w(0x01, 0x02)
        self._cal(0x00)                       # phase calibration
        w(0x01, 0xE8)

    def read(self):
        w = self._w
        w(0x80, 0x01)
        w(0xFF, 0x01)
        w(0x00, 0x00)
        w(0x91, self.stop)
        w(0x00, 0x01)
        w(0xFF, 0x00)
        w(0x80, 0x00)
        w(0x00, 0x01)                         # start one measurement
        self._wait(0x00, 0x01, False)
        self._wait(0x13, 0x07, True)
        b = self.i2c.readfrom_mem(self.a, 0x1E, 2)
        w(0x0B, 0x01)
        return (b[0] << 8) | b[1]
