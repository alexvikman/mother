#!/usr/bin/env bash
set -euo pipefail

ROLE="${PROBE_ROLE:?PROBE_ROLE is required}"
LAB_PASS="${LAB_PASS:-}"

case "${ROLE}" in
  dns)
    WEB_IP="$(getent ahostsv4 web | awk '{print $1; exit}')"
    cat > /etc/dnsmasq.conf <<EOF
no-resolv
no-hosts
keep-in-foreground
log-facility=-
user=root
local=/mother.test/
address=/web.mother.test/${WEB_IP}
address=/split.mother.test/${WEB_IP}
address=/quic.mother.test/${WEB_IP}
address=/plain.mother.test/${WEB_IP}
EOF
    exec dnsmasq -C /etc/dnsmasq.conf
    ;;

  web)
    mkdir -p /srv/www /run/probe-certs
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -keyout /run/probe-certs/server.key \
      -out /run/probe-certs/server.crt \
      -days 1 \
      -subj "/CN=web.mother.test" \
      -addext "subjectAltName=DNS:web.mother.test,DNS:split.mother.test,DNS:quic.mother.test,DNS:alt-quic.mother.test,DNS:any-quic.mother.test" \
      >/dev/null 2>&1
    # 2 MiB deterministic bulk file so HTTPS download tests BPF bulk-payload shedding.
    dd if=/dev/urandom of=/srv/www/bulk.bin bs=65536 count=32 status=none
    printf 'MOTHER_LAB_OK\n' > /srv/www/index.txt

    cat > /etc/caddy/Caddyfile <<'EOF'
{
    auto_https off
    admin off
    servers {
        protocols h1 h2 h3
    }
}

:80 {
    handle /missing {
        respond "not found" 404
    }
    handle /down {
        respond "unavailable" 503
    }
    handle {
        respond "plain ok" 200
    }
}

:443, :4443, :8443 {
    tls /run/probe-certs/server.crt /run/probe-certs/server.key
    handle /bulk {
        root * /srv/www
        rewrite * /bulk.bin
        file_server
    }
    handle {
        respond "tls ok" 200
    }
}
EOF
    exec caddy run --config /etc/caddy/Caddyfile
    ;;

  openssh)
    echo "probe:${LAB_PASS}" | chpasswd
    ssh-keygen -q -t ed25519 -N "" -f /etc/ssh/ssh_host_ed25519_key
    cat > /etc/ssh/sshd_config <<'EOF'
Port 22
ListenAddress 0.0.0.0
HostKey /etc/ssh/ssh_host_ed25519_key
PermitRootLogin no
PasswordAuthentication yes
UseDNS no
LogLevel INFO
EOF
    exec /usr/sbin/sshd -D -e -f /etc/ssh/sshd_config
    ;;

  openssh-legacy)
    echo "probe:${LAB_PASS}" | chpasswd
    ssh-keygen -q -t rsa -b 2048 -N "" -f /etc/ssh/ssh_host_rsa_key
    cat > /etc/ssh/sshd_config <<'EOF'
Port 22
ListenAddress 0.0.0.0
HostKey /etc/ssh/ssh_host_rsa_key
HostKeyAlgorithms +ssh-rsa
KexAlgorithms diffie-hellman-group14-sha1
Ciphers aes128-cbc
MACs hmac-sha1-96
PermitRootLogin no
PasswordAuthentication yes
UseDNS no
LogLevel INFO
EOF
    exec /usr/sbin/sshd -D -e -f /etc/ssh/sshd_config
    ;;

  services)
    # 1. Redis with cleartext AUTH password.
    redis-server --bind 0.0.0.0 --port 6379 --requirepass "${LAB_PASS}" --save "" --appendonly no &
    PIDS="$!"

    # 2. Mosquitto MQTT broker with username/password.
    touch /tmp/mosq.pw
    mosquitto_passwd -b /tmp/mosq.pw probe "${LAB_PASS}"
    cat > /tmp/mosquitto.conf <<'EOF'
listener 1883 0.0.0.0
allow_anonymous false
password_file /tmp/mosq.pw
EOF
    mosquitto -c /tmp/mosquitto.conf &
    PIDS="${PIDS} $!"

    # 3. PostgreSQL configured for cleartext password authentication.
    mkdir -p /tmp/pgdata
    chown postgres:postgres /tmp/pgdata
    chmod 700 /tmp/pgdata
    su -s /bin/sh postgres -c "initdb -D /tmp/pgdata --username=postgres --auth=trust >/dev/null"
    cat > /tmp/pgdata/pg_hba.conf <<'EOF'
local all all trust
host all all 0.0.0.0/0 password
EOF
    echo "listen_addresses = '*'" >> /tmp/pgdata/postgresql.conf
    echo "ssl = off" >> /tmp/pgdata/postgresql.conf
    su -s /bin/sh postgres -c "postgres -D /tmp/pgdata" &
    PIDS="${PIDS} $!"

    # 4. MariaDB / MySQL real server greeting on TCP 3306.
    mkdir -p /tmp/mysqldata
    chown mysql:mysql /tmp/mysqldata
    mariadb-install-db --user=mysql --datadir=/tmp/mysqldata --auth-root-authentication-method=normal >/dev/null 2>&1
    mariadbd --user=mysql --datadir=/tmp/mysqldata --bind-address=0.0.0.0 --port=3306 --skip-networking=0 --skip-grant-tables &
    PIDS="${PIDS} $!"

    # 5. Lightweight FTP (21, 2121), SMTP (587) and HTTP proxy CONNECT (3128) listeners.
    (while true; do printf '220 mother-ftp ready\r\n331 ok\r\n230 ok\r\n' | nc -l -p 21 -w 2 >/dev/null 2>&1 || true; done) &
    PIDS="${PIDS} $!"
    (while true; do printf '220 mother-alt-ftp ready\r\n331 ok\r\n230 ok\r\n' | nc -l -p 2121 -w 2 >/dev/null 2>&1 || true; done) &
    PIDS="${PIDS} $!"
    (while true; do printf '220 mother-smtp ready\r\n250 ok\r\n235 ok\r\n' | nc -l -p 587 -w 2 >/dev/null 2>&1 || true; done) &
    PIDS="${PIDS} $!"
    (while true; do printf 'HTTP/1.1 200 Connection Established\r\n\r\n' | nc -l -p 3128 -w 2 >/dev/null 2>&1 || true; done) &
    PIDS="${PIDS} $!"

    # shellcheck disable=SC2064
    trap "kill ${PIDS} 2>/dev/null || true" EXIT TERM INT
    wait
    ;;

  client)
    PCAP="/run/probe-out/capture.pcap"
    rm -f "${PCAP}"

    CLIENT_IP="$(ip -4 -o addr show dev eth0 | awk '{print $4}' | cut -d/ -f1 | head -n1)"
    printf '%s\n' "${CLIENT_IP}" > /run/probe-out/client.ip

    DNS_IP="$(getent ahostsv4 dns | awk '{print $1; exit}')"
    WEB_IP="$(getent ahostsv4 web | awk '{print $1; exit}')"
    SSH_IP="$(getent ahostsv4 openssh | awk '{print $1; exit}')"
    LEGACY_IP="$(getent ahostsv4 openssh-legacy | awk '{print $1; exit}')"
    SVC_IP="$(getent ahostsv4 services | awk '{print $1; exit}')"

    # Capture real wire traffic on eth0 (Ethernet DLT=1, full snaplen) while running clients.
    tcpdump -i eth0 -U -s 0 -w "${PCAP}" >/tmp/tcpdump.log 2>&1 &
    TCPDUMP_PID=$!
    sleep 0.5

    stop_capture() {
      kill -INT "${TCPDUMP_PID}" 2>/dev/null || true
      wait "${TCPDUMP_PID}" 2>/dev/null || true
    }
    trap stop_capture EXIT

    echo "[client] 1. DNS queries (UDP + TCP, OK + NXDOMAIN)"
    dig +time=2 +tries=1 "@${DNS_IP}" web.mother.test A >/dev/null || true
    dig +time=2 +tries=1 "@${DNS_IP}" missing.mother.test A >/dev/null || true
    dig +tcp +time=2 +tries=1 "@${DNS_IP}" tcp-dns.mother.test A >/dev/null || true

    echo "[client] 2. HTTPS TLS 1.3 (web.mother.test) + 2 MiB bulk download"
    curl -ksS --resolve "web.mother.test:443:${WEB_IP}" https://web.mother.test/ >/dev/null
    curl -ksS --resolve "web.mother.test:443:${WEB_IP}" https://web.mother.test/bulk -o /dev/null

    echo "[client] 3. Split/MTU-constrained TLS ClientHello (split.mother.test) + tc netem chaos"
    if ip link set dev eth0 mtu 576 2>/dev/null; then
      echo "[client] Lowered eth0 MTU to 576 to force multi-segment ClientHello"
    fi
    if tc qdisc replace dev eth0 root netem delay 5ms 2ms reorder 15% 2>/dev/null; then
      echo "[client] Applied tc netem delay/reorder chaos"
    fi
    printf 'GET / HTTP/1.1\r\nHost: split.mother.test\r\nConnection: close\r\n\r\n' \
      | openssl s_client -quiet -no_ign_eof -servername split.mother.test -groups ffdhe4096:X25519 -connect "${WEB_IP}:443" >/dev/null 2>&1 || true
    tc qdisc del dev eth0 root 2>/dev/null || true
    ip link set dev eth0 mtu 1500 2>/dev/null || true

    echo "[client] 4. Real HTTP/3 QUIC handshakes (443 + 8443 + non-standard 4443) + TLS fatal alert"
    printf 'Q' | openssl s_client -quic -alpn h3 -servername quic.mother.test -connect "${WEB_IP}:443" >/dev/null 2>&1 || true
    printf 'Q' | openssl s_client -quic -alpn h3 -servername alt-quic.mother.test -connect "${WEB_IP}:8443" >/dev/null 2>&1 || true
    printf 'Q' | openssl s_client -quic -alpn h3 -servername any-quic.mother.test -connect "${WEB_IP}:4443" >/dev/null 2>&1 || true
    # Force an incompatible TLS 1.2 RSA-only cipher against Caddy's ECDSA cert to trigger a real fatal Alert (40).
    printf 'Q' | openssl s_client -tls1_2 -cipher AES128-SHA -servername alert.mother.test -connect "${WEB_IP}:443" >/dev/null 2>&1 || true

    echo "[client] 5. Plain HTTP (Host, Basic Auth, split-packet POST JSON password, 404, 503)"
    curl -sS --resolve "plain.mother.test:80:${WEB_IP}" -u "probe:${LAB_PASS}" http://plain.mother.test/ >/dev/null || true
    # Send HTTP POST headers and JSON password body in two separate TCP segments.
    (
      exec 3<>"/dev/tcp/${WEB_IP}/80"
      body="{\"password\":\"${LAB_PASS}\"}"
      printf 'POST /login HTTP/1.1\r\nHost: post.mother.test\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n' "${#body}" >&3
      sleep 0.1
      printf '%s' "${body}" >&3
      cat <&3 >/dev/null 2>&1 || true
      exec 3>&-
    ) || true
    # Split-segment HTTP GET with Host + Basic Auth in segment 2, plus HTTP CONNECT + Proxy-Authorization.
    (
      exec 3<>"/dev/tcp/${WEB_IP}/80"
      printf 'GET / HTTP/1.1\r\nUser-Agent: probe\r\n' >&3
      sleep 0.1
      printf 'Host: splitget.mother.test\r\nAuthorization: Basic c2VjcmV0\r\nConnection: close\r\n\r\n' >&3
      cat <&3 >/dev/null 2>&1 || true
      exec 3>&-
    ) || true
    (
      exec 3<>"/dev/tcp/${SVC_IP}/3128"
      printf 'CONNECT tunnel.mother.test:443 HTTP/1.1\r\nHost: tunnel.mother.test:443\r\nProxy-Authorization: Basic c2VjcmV0\r\n\r\n' >&3
      cat <&3 >/dev/null 2>&1 || true
      exec 3>&-
    ) || true
    curl -sS --resolve "plain.mother.test:80:${WEB_IP}" http://plain.mother.test/missing >/dev/null || true
    curl -sS --resolve "plain.mother.test:80:${WEB_IP}" http://plain.mother.test/down >/dev/null || true

    echo "[client] 5b. FTP cleartext PASS (21 + alt 2121) + SMTP cleartext AUTH PLAIN"
    (
      exec 3<>"/dev/tcp/${SVC_IP}/21"
      printf 'USER probe\r\n' >&3
      sleep 0.1
      printf 'PASS %s\r\n' "${LAB_PASS}" >&3
      sleep 0.1
      printf 'QUIT\r\n' >&3
      exec 3>&-
    ) || true
    (
      exec 3<>"/dev/tcp/${SVC_IP}/2121"
      printf 'USER probe\r\n' >&3
      sleep 0.1
      printf 'PASS %s\r\n' "${LAB_PASS}" >&3
      sleep 0.1
      printf 'QUIT\r\n' >&3
      exec 3>&-
    ) || true
    (
      exec 3<>"/dev/tcp/${SVC_IP}/587"
      printf 'EHLO client.mother.test\r\n' >&3
      sleep 0.1
      printf 'AUTH PLAIN AHByb2JlAHNlY3JldA==\r\n' >&3
      sleep 0.1
      printf 'QUIT\r\n' >&3
      exec 3>&-
    ) || true

    echo "[client] 6. Modern OpenSSH + Legacy Weak OpenSSH handshakes"
    ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=3 \
      "probe@${SSH_IP}" true >/dev/null 2>&1 || true
    ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=3 \
      -o KexAlgorithms=+diffie-hellman-group14-sha1 \
      -o Ciphers=+aes128-cbc \
      -o MACs=+hmac-sha1-96 \
      -o HostKeyAlgorithms=+ssh-rsa \
      "probe@${LEGACY_IP}" true >/dev/null 2>&1 || true

    echo "[client] 7. Redis cleartext AUTH"
    redis-cli -h "${SVC_IP}" -p 6379 -a "${LAB_PASS}" --no-auth-warning PING >/dev/null 2>&1 || true

    echo "[client] 8. Mosquitto MQTT cleartext CONNECT password"
    mosquitto_pub -h "${SVC_IP}" -p 1883 -u probe -P "${LAB_PASS}" -t mother/probe -m ok >/dev/null 2>&1 || true

    echo "[client] 9. PostgreSQL cleartext password challenge"
    PGPASSWORD="${LAB_PASS}" PGSSLMODE=disable psql -h "${SVC_IP}" -p 5432 -U postgres -c "SELECT 1;" >/dev/null 2>&1 || true

    echo "[client] 10. MariaDB / MySQL real server greeting"
    mariadb --skip-ssl -h "${SVC_IP}" -P 3306 -u root -e "SELECT 1;" >/dev/null 2>&1 || true

    echo "[client] 11. TCP RST (closed port) + large covert ICMP Echo"
    nc -z -w 1 "${WEB_IP}" 44444 >/dev/null 2>&1 || true
    ping -c 3 -s 256 "${WEB_IP}" >/dev/null 2>&1 || true

    sleep 1
    stop_capture
    trap - EXIT
    echo "[client] Capture complete: $(wc -c < "${PCAP}") bytes"
    ;;

  *)
    echo "Unknown PROBE_ROLE: ${ROLE}" >&2
    exit 2
    ;;
esac
