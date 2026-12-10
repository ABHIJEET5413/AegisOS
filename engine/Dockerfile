FROM python:3.12-slim

WORKDIR /app

# Create non-root runtime user
RUN groupadd -r aegis && useradd -r -g aegis aegis

COPY engine/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY engine ./
RUN mkdir -p /app/data /app/models && chown -R aegis:aegis /app

USER aegis
ENV ENGINE_PORT=9000
EXPOSE 9000

HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9000/health')"

CMD ["python", "main.py"]
