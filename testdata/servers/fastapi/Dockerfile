FROM python:3.15-slim@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f AS app
WORKDIR /app/testdata/servers/fastapi
COPY requirements.txt .
RUN pip install --no-cache-dir --only-binary=:all: --require-hashes -r requirements.txt
COPY server.py .

FROM app AS coverage
COPY requirements-coverage.txt .
RUN pip install --no-cache-dir --only-binary=:all: --require-hashes -r requirements-coverage.txt
WORKDIR /app
RUN printf '[run]\nrelative_files = True\ninclude = testdata/servers/fastapi/server.py\n' > .coveragerc
ENV COVERAGE_FILE=/tmp/coverage.dat
USER 65532:65532
STOPSIGNAL SIGINT
CMD ["coverage", "run", "-m", "uvicorn", "server:app", "--app-dir", "testdata/servers/fastapi", "--host", "0.0.0.0", "--port", "8080", "--no-proxy-headers"]

FROM app
USER 65532:65532
CMD ["uvicorn", "server:app", "--host", "0.0.0.0", "--port", "8080", "--no-proxy-headers"]
