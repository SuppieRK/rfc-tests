# Isolated origins serving the same static file.
FROM nginx:mainline-alpine@sha256:25a0ee122bb000ec1286aa01f6dd34c8e01fb1a2c730e723398c513093cdc2c8 AS nginx
RUN sed -i 's/80;/8080;/g' /etc/nginx/conf.d/default.conf
COPY static/file /usr/share/nginx/html/static/file

FROM httpd:2.4-alpine@sha256:5f1037c652aeef1cba075073b478cccb3427c3926acf939f838f3eba33425b34 AS apache
RUN sed -i 's/^Listen 80$/Listen 8080/' /usr/local/apache2/conf/httpd.conf
COPY static/file /usr/local/apache2/htdocs/static/file

FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS node
COPY static/file /static/file
COPY servers/origin.mjs /origin.mjs
USER node
CMD ["node", "/origin.mjs"]

FROM jetty:12-jdk25@sha256:06f55fb7ee5668e0fa5a5b4b98d8f5e0e09c25871fd5b171dafe7d148ed61df9 AS jetty
RUN java -jar "$JETTY_HOME/start.jar" --add-modules=ee10-deploy
COPY static/file /var/lib/jetty/webapps/ROOT/static/file

FROM python:3.14-slim@sha256:f184ac0582d6fbb935f7398493e0e2dc0a378afb0ee0ce9fe9cf42529e419f76 AS websockets
COPY servers/requirements.txt /requirements.txt
RUN pip install --no-cache-dir --only-binary=:all: --require-hashes -r /requirements.txt
COPY servers/echo.py /echo.py
USER 65532:65532
CMD ["python", "/echo.py"]
