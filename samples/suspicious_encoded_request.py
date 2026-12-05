import urllib.parse
import urllib.request

def build_request(value):
    params = urllib.parse.urlencode({"value": value})
    request = urllib.request.Request(
        "https://example.invalid/submit",
        data=params.encode("utf-8"),
        method="POST",
    )
    return request