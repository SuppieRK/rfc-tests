FROM python:3.15-slim@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --only-binary=:all: -r requirements.txt
COPY server.py .
USER 65532:65532
CMD ["uvicorn", "server:app", "--host", "0.0.0.0", "--port", "8080", "--no-proxy-headers"]
