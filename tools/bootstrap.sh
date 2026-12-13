#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
[ "$(id -u)" != 0 ] || { echo "Run as your normal sudo-capable user."; exit 1; }
[ -f /etc/debian_version ] && [ "$(dpkg --print-architecture)" = amd64 ] && grep -qx 'VERSION_CODENAME=trixie' /etc/os-release || { echo "Requires Debian 13 amd64"; exit 1; }
[ ! -d /etc/home-gateway ] || { echo "Existing deployment. Use manage.py check or resume"; exit 1; }
[ "$#" -eq 2 ] || { echo "Usage: sh tools/bootstrap.sh FIRST LAST"; exit 1; }
sudo apt-get update
sudo apt-get install -y --no-install-recommends python3 ca-certificates curl iproute2 iputils-ping nftables dnsmasq-base gpgv tzdata
python3 -B manage.py init "$1" "$2"
python3 -B manage.py plan
sudo python3 -B manage.py preflight
printf 'Confirm static IP, upstream DNS and DHCP pool. Type INSTALL to proceed: '
read -r answer
[ "$answer" = INSTALL ] || exit 1
sudo python3 -B manage.py install

