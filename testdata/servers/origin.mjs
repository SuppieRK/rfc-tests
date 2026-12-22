import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'

const file = readFileSync('/static/file')
createServer((request, response) => {
  const url = URL.parse(request.url, 'http://origin')
  if (url?.pathname !== '/static/file') {
    response.writeHead(404).end()
  } else if (request.method === 'GET' || request.method === 'HEAD') {
    response.writeHead(200, { 'Content-Length': file.length }).end(file)
  } else {
    response.writeHead(405, { Allow: 'GET, HEAD' }).end()
  }
}).listen(8080, '0.0.0.0')
