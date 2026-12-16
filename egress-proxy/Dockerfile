FROM alpine:3.20

RUN apk add --no-cache squid && mkdir -p /var/log/squid && chown -R squid:squid /var/log/squid

COPY squid.conf /etc/squid/squid.conf

USER squid
EXPOSE 3128
CMD ["squid", "-N", "-f", "/etc/squid/squid.conf"]
