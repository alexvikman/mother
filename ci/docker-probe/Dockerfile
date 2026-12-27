FROM alpine:3.21

RUN apk add --no-cache \
    bash \
    bind-tools \
    caddy \
    curl \
    dnsmasq \
    iproute2 \
    iputils \
    mariadb \
    mariadb-client \
    mosquitto \
    mosquitto-clients \
    netcat-openbsd \
    openssh-client \
    openssh-server \
    openssl \
    postgresql16 \
    postgresql16-client \
    redis \
    tcpdump \
    && mkdir -p /var/run/sshd /run/postgresql /run/mysqld \
    && chown postgres:postgres /run/postgresql \
    && chown mysql:mysql /run/mysqld \
    && adduser -D -s /bin/bash probe

COPY entrypoint.sh /usr/local/bin/mother-probe-entrypoint.sh
RUN chmod +x /usr/local/bin/mother-probe-entrypoint.sh

ENTRYPOINT ["/usr/local/bin/mother-probe-entrypoint.sh"]
