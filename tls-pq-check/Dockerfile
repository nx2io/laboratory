FROM alpine:3.23

RUN apk add --no-cache openssl
WORKDIR /opt/tls-pq-check
COPY check.sh local_server.sh demo.sh test.sh ./
RUN chmod +x check.sh local_server.sh demo.sh test.sh && ./test.sh

ENTRYPOINT ["/opt/tls-pq-check/demo.sh"]
