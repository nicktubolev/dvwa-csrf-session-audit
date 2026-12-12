#!/usr/bin/env bash
# Запуск ізольованого стенда РГР (варіант 16): усі служби слухають лише 127.0.0.1.
set -euo pipefail
cd "$(dirname "$0")/../.."
mkdir -p /run/mysqld && chown mysql:mysql /run/mysqld 2>/dev/null || true
pgrep -x mariadbd >/dev/null || pgrep -x mysqld >/dev/null || \
  (mysqld_safe --bind-address=127.0.0.1 >/tmp/mysqld.log 2>&1 &)
for i in $(seq 1 20); do mysqladmin ping --silent 2>/dev/null && break; sleep 1; done
mysql -uroot -e "CREATE DATABASE IF NOT EXISTS dvwa;
  CREATE USER IF NOT EXISTS 'dvwa'@'localhost' IDENTIFIED BY 'p@ssw0rd';
  GRANT ALL ON dvwa.* TO 'dvwa'@'localhost'; FLUSH PRIVILEGES;"
[ -f config/config.inc.php ] || cp config/config.inc.php.dist config/config.inc.php
pgrep -f "php -S 127.0.0.1:8081" >/dev/null || \
  (php -S 127.0.0.1:8081 -t . >/tmp/php.log 2>&1 &)
sleep 1
curl -s -o /dev/null -w "DVWA: HTTP %{http_code}\n" http://127.0.0.1:8081/login.php
