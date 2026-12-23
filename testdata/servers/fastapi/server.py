"""Disposable origin for testdata/application.json. Use on a private network."""
from email import policy
from email.parser import BytesHeaderParser

from fastapi import FastAPI, File, Request, Response, WebSocket

app = FastAPI(openapi_url=None)


@app.api_route("/static/file", methods=["GET", "HEAD"])
async def static_file():
    return Response(b"0123456789", media_type="application/octet-stream")


@app.websocket("/websocket")
async def echo_text(socket: WebSocket):
    await socket.accept()
    async for text in socket.iter_text():
        await socket.send_text(text)


@app.get("/events")
async def events():
    return Response("data: ready\n\n", media_type="text/event-stream")


@app.api_route("/echo", methods=["POST", "OPTIONS"])
async def echo(request: Request):
    return Response(await request.body())


@app.post("/upload")
async def upload(file: bytes = File()):
    return Response(file)


@app.get("/field")
async def field(request: Request):
    return Response(request.headers.get("x-example", "").encode("latin-1"))


@app.post("/message")
async def message(request: Request):
    # The body contains a response status line followed by the embedded fields.
    status, separator, fields = (await request.body()).partition(b"\r\n")
    if not separator or not status.startswith(b"HTTP/"):
        return Response(status_code=400)
    headers = BytesHeaderParser(policy=policy.default).parsebytes(fields)
    return Response(str(headers.get("X-Example", "")).encode("latin-1"))


@app.get("/self")
async def self_link(request: Request):
    if request.url.hostname not in {"app.example.test", "other.example.test"}:
        return Response(status_code=400)
    return Response(str(request.url), media_type="text/plain")


@app.get("/busy")
async def busy():
    return Response(status_code=503)


@app.get("/login")
async def login():
    return Response(status_code=401, headers={"WWW-Authenticate": 'Basic realm="example"'})


@app.get("/moved")
async def moved():
    return Response(status_code=302, headers={"Location": "/static/file"})


@app.get("/down")
async def down():
    return Response(status_code=503, headers={"Retry-After": "30"})


@app.get("/headers")
async def sample_headers():
    return Response(headers={"Link": '</static/file>; rel="next"', "Cache-Control": "no-store"})
