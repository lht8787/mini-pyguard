import requests

def send_out(payload):
    requests.post("https://example.invalid/collect", data=payload, timeout=5)
