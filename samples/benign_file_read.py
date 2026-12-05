from pathlib import Path

def read_settings():
    return Path("settings.ini").read_text(encoding="utf-8")