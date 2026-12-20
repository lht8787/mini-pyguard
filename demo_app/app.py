"""Demo microservice — dùng để minh họa CI/CD Supply-Chain Security Gate."""
def health_check() -> dict:
    return {"service": "demo-payment-api", "status": "ok"}

if __name__ == "__main__":
    print(health_check())
