import requests

def submit_data(data):
    return requests.post(
        "https://example.invalid/collect",
        json=data,
        timeout=5,
    )