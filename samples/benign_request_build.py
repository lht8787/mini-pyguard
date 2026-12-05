import urllib.request

def build_status_request():
    return urllib.request.Request(
        "https://example.invalid/status",
        method="GET",
    )