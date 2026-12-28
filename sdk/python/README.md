# aegis-sdk-python

Production **ASGI (FastAPI / Starlette)** & **PEP 3333 WSGI (Flask / Django / Gunicorn)** middleware SDK connecting Python web applications to the open-source **[AegisOS](https://github.com/ABHIJEET5413/AegisOS)** Autonomous Cyber-Immune & Self-Healing Platform.

- **Sub-millisecond fast-path overhead** on clean requests
- **128 KB streaming body inspection** (configurable up to 256 KB) while streaming multi-MB uploads byte-for-byte intact
- **Anti-IP-spoofing** (`trust_proxy=False` default, right-to-left CIDR `trusted_proxies`)
- **Safe HTTP response caching** (respects `Authorization`, `Cookie`, `Set-Cookie`, `Cache-Control`, `Vary`, and byte budgets)
- **Silent OpenAPI Shadow Honeypot proxying** & real-time WebSocket rule hot-push
- **Database health hooks** for SQLAlchemy and `asyncpg`

## 3-Line Quickstart

```bash
pip install aegis-sdk-python
```

### FastAPI / Starlette (ASGI)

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
)
```

### Flask / Django (WSGI)

```python
import os
from flask import Flask
from aegis_sdk import AegisWSGIMiddleware

app = Flask(__name__)
app.wsgi_app = AegisWSGIMiddleware(
    app.wsgi_app,
    engine_url=os.getenv("AEGIS_ENGINE_URL", "http://engine:9000"),
    api_key=os.getenv("AEGIS_SDK_API_KEY", ""),
    service_name="flask-api",
)
```

Full documentation & benchmarks: [abhijeet5413.github.io/AegisOS](https://abhijeet5413.github.io/AegisOS/) · [GitHub](https://github.com/ABHIJEET5413/AegisOS).
