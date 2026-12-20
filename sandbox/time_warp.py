import os
import time

if os.environ.get("AGSRC_TIME_WARP") == "1":
    _orig_sleep = time.sleep
    _offset = 0.0

    def _warped_sleep(secs: float) -> None:
        global _offset
        _offset += max(0.0, float(secs))
        _orig_sleep(min(0.005, max(0.0, float(secs))))

    time.sleep = _warped_sleep
