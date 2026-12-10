# aegis-sdk-python

Production pure-ASGI middleware SDK for FastAPI / Starlette connecting to **AegisOS** in three lines of code.

## Installation

```bash
pip install aegis-sdk-python
# With optional distributed Redis state support:
pip install "aegis-sdk-python[redis]"
```

## 3-Line Quickstart

```python
import os
from fastapi import FastAPI
from aegis_sdk import AegisMiddleware

app = FastAPI()
app.add_middleware(
    AegisMiddleware,
    engine_url=os.getenv("AEGIS_ENGINE_URL", "http://engine:9000"),
    api_key=os.getenv("AEGIS_SDK_API_KEY", ""),
    service_name="orders-api",
    trust_proxy=True,
    trusted_proxies=["127.0.0.1/32", "10.0.0.0/8"],
)
```
