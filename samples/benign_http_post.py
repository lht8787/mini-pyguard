import requests

def submit_feedback(feedback):
    return requests.post(
        "https://example.invalid/feedback",
        json={"feedback": feedback},
        timeout=5,
    )