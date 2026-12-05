import os
import requests


region = os.getenv(
    "APP_REGION",
    "asia"
)

requests.get(
    "https://example.invalid/status",
    params={"region": region}
)