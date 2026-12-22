# Isolated static origins for the same minimal HTTP/1.1 contract.
FROM nginx:stable-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce AS nginx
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

FROM jetty:12-jre21@sha256:cfd57c89498e1c90d99102a4f3ef67ba2f1d959be7c49c6378fa175e474bf7a1 AS jetty
RUN java -jar "$JETTY_HOME/start.jar" --add-modules=ee10-deploy
COPY static/file /var/lib/jetty/webapps/ROOT/static/file
