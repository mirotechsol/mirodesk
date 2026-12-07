#!/usr/bin/env bash
# MiroDesk – hardening of the RustDesk server (hbbs + hbbr) on the Oracle Cloud VM (Ubuntu).
# Run on the server:  curl -fsSL https://raw.githubusercontent.com/mirotechsol/mirodesk/main/deploy/server-harden.sh | sudo bash
# Safe to run again. What it does:
#   1. Only clients that carry YOUR public key may use the server (hbbs/hbbr -k _)
#   2. Closes ports 21118/21119 (RustDesk web client – not used by MiroDesk)
#   3. Automatic security updates every night (reboots at 04:00 only when an update needs it)
#   4. fail2ban: blocks IPs that keep failing to log in over SSH
#   5. SSH by key only (no passwords, no root login) – only if a key is already set up, so you can't be locked out
#   6. Weekly update of the RustDesk server image (Sunday 04:30)
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
[ "$(id -u)" = 0 ] || { echo "Run with sudo"; exit 1; }
ok() { echo "  ✔ $*"; }

echo "== 1. RustDesk server: key required =="
[ -f /opt/rustdesk/id_ed25519.pub ] || { echo "No /opt/rustdesk key – is this the RustDesk server?"; exit 1; }
docker pull -q rustdesk/rustdesk-server:latest >/dev/null
for n in hbbs hbbr; do docker rm -f $n >/dev/null 2>&1 || true; done
docker run -d --name hbbs --restart unless-stopped --net=host -v /opt/rustdesk:/root rustdesk/rustdesk-server:latest hbbs -k _ >/dev/null
docker run -d --name hbbr --restart unless-stopped --net=host -v /opt/rustdesk:/root rustdesk/rustdesk-server:latest hbbr -k _ >/dev/null
ok "hbbs + hbbr accept only clients with the key"

echo "== 2. Firewall: 21115-21117 TCP, 21116 UDP; 21118/21119 closed =="
while iptables -C INPUT -p tcp -m multiport --dports 21115:21119 -j ACCEPT 2>/dev/null; do iptables -D INPUT -p tcp -m multiport --dports 21115:21119 -j ACCEPT; done
iptables -C INPUT -p tcp -m multiport --dports 21115:21117 -j ACCEPT 2>/dev/null || iptables -I INPUT 5 -p tcp -m multiport --dports 21115:21117 -j ACCEPT
iptables -C INPUT -p udp --dport 21116 -j ACCEPT 2>/dev/null || iptables -I INPUT 5 -p udp --dport 21116 -j ACCEPT
command -v netfilter-persistent >/dev/null || apt-get install -y -qq iptables-persistent >/dev/null
netfilter-persistent save >/dev/null 2>&1
ok "ports updated and saved"

echo "== 3. Automatic security updates =="
apt-get update -qq && apt-get install -y -qq unattended-upgrades fail2ban >/dev/null
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
cat > /etc/apt/apt.conf.d/52mirodesk-upgrades <<'EOF'
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "04:00";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
EOF
systemctl enable --now unattended-upgrades >/dev/null 2>&1 || true
ok "nightly security updates on (reboot at 04:00 only if needed; RustDesk starts again by itself)"

echo "== 4. fail2ban for SSH =="
cat > /etc/fail2ban/jail.d/mirodesk.local <<'EOF'
[sshd]
enabled = true
backend = systemd
maxretry = 5
findtime = 10m
bantime = 1h
EOF
systemctl enable fail2ban >/dev/null 2>&1; systemctl restart fail2ban
ok "5 failed SSH logins → blocked for an hour"

echo "== 5. SSH: key only =="
U="${SUDO_USER:-ubuntu}"; H=$(getent passwd "$U" | cut -d: -f6)
if [ -s "$H/.ssh/authorized_keys" ]; then
  cat > /etc/ssh/sshd_config.d/60-mirodesk.conf <<'EOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
EOF
  if sshd -t; then systemctl reload ssh 2>/dev/null || systemctl reload sshd; ok "SSH by key only, no root"; else rm -f /etc/ssh/sshd_config.d/60-mirodesk.conf; echo "  ! sshd test failed – SSH left as it was"; fi
else
  echo "  ! no SSH key for $U – SSH left as it was"
fi

echo "== 6. Weekly RustDesk server update =="
cat > /etc/cron.d/mirodesk-rustdesk-update <<'EOF'
30 4 * * 0 root docker pull -q rustdesk/rustdesk-server:latest >/dev/null && for n in hbbs hbbr; do docker rm -f $n >/dev/null; done && docker run -d --name hbbs --restart unless-stopped --net=host -v /opt/rustdesk:/root rustdesk/rustdesk-server:latest hbbs -k _ >/dev/null && docker run -d --name hbbr --restart unless-stopped --net=host -v /opt/rustdesk:/root rustdesk/rustdesk-server:latest hbbr -k _ >/dev/null
EOF
ok "every Sunday 04:30"

sleep 2
echo; echo "== Status =="
docker ps --format '  {{.Names}}  {{.Status}}'
echo "  fail2ban: $(systemctl is-active fail2ban)   auto-updates: $(systemctl is-active unattended-upgrades)"
echo "  Public key (must match RD_KEY in the Worker):"; echo "  $(cat /opt/rustdesk/id_ed25519.pub)"
echo; echo "Done."
