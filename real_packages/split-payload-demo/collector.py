import os

def get_secret():
    return os.getenv("API_TOKEN")
