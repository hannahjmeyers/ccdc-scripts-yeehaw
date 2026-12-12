#!/usr/bin/env bash
# nop-default.sh - put nopCommerce's services back to the stock config. No snapshot needed.
#
#   sudo ./nop-default.sh
#
# Resets: systemd unit (stock nopCommerce unit, drop-ins/masks removed), nginx (clean nginx.conf +
# stock reverse-proxy site, other vhosts moved aside), dotnet link, ownership/perms, immutable
# flags, SELinux boolean, firewall 80/443, rogue listeners on the app/web ports.
# Does NOT touch the app files' contents, appsettings.json, or the database.
# Everything it replaces is copied to /root/nop-default-<timestamp>/ first.
#
# Overrides: NOP_DIR=/var/www/nopCommerce NOP_SVC=nopCommerce NOP_USER=nop APP_PORT=5000 sudo -E ./nop-default.sh

# drop inherited function/alias hijacks (e.g. a fake systemctl exported from /etc/profile.d)
for f in $(compgen -A function); do unset -f "$f"; done
unalias -a 2>/dev/null
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
set -uo pipefail

NOP_DIR=${NOP_DIR:-}
NOP_SVC=${NOP_SVC:-}
NOP_USER=${NOP_USER:-}
APP_PORT=${APP_PORT:-5000}

G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; B=$'\e[1m'; N=$'\e[0m'
step() { echo; echo "${B}==> $*${N}"; }
ok()   { echo "${G}  ok${N} $*"; }
warn() { echo "${Y}  !!${N} $*"; }
bad()  { echo "${R}  XX${N} $*"; }
die()  { echo "${R}FATAL:${N} $*"; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root"
BK=/root/nop-default-$(date +%Y%m%d-%H%M%S)
mkdir -p "$BK"
exec > >(tee -a "$BK/run.log") 2>&1

if command -v apt-get >/dev/null; then PM=apt; NGX_USER=www-data; else PM=dnf; NGX_USER=nginx; fi
command -v dnf >/dev/null || [[ $PM == apt ]] || PM=yum

# ---------- detect ----------
step "Detect"
if [[ -z $NOP_DIR ]]; then
  dll=$(find /var/www /opt /srv /home /usr/share -maxdepth 4 -name Nop.Web.dll 2>/dev/null | head -1)
  [[ -n $dll ]] && NOP_DIR=$(dirname "$dll")
fi
[[ -n $NOP_DIR && -f $NOP_DIR/Nop.Web.dll ]] || die "Nop.Web.dll not found; rerun with NOP_DIR=/path/to/nopCommerce"

if [[ -z $NOP_SVC ]]; then
  NOP_SVC=$(systemctl list-unit-files --type=service --no-legend 2>/dev/null | awk '{print $1}' | grep -i '^nop' | head -1)
  NOP_SVC=${NOP_SVC%.service}
  NOP_SVC=${NOP_SVC:-nopCommerce}
fi
UNIT=/etc/systemd/system/$NOP_SVC.service

if [[ -z $NOP_USER ]]; then
  NOP_USER=$(systemctl show "$NOP_SVC" -p User --value 2>/dev/null)
  [[ -z $NOP_USER || $NOP_USER == root ]] && NOP_USER=$(stat -c %U "$NOP_DIR" 2>/dev/null)
  [[ -z $NOP_USER || $NOP_USER == root || $NOP_USER == UNKNOWN ]] && NOP_USER=nop
fi
if ! id "$NOP_USER" &>/dev/null; then
  useradd -r -M -d "$NOP_DIR" -s "$(command -v nologin || echo /bin/false)" "$NOP_USER" && warn "created missing user $NOP_USER"
fi
NOP_GROUP=$(id -gn "$NOP_USER")
id "$NGX_USER" &>/dev/null || NGX_USER=nobody
ok "dir=$NOP_DIR  service=$NOP_SVC  user=$NOP_USER:$NOP_GROUP  port=$APP_PORT  backups=$BK"

# ---------- backup ----------
systemctl cat "$NOP_SVC" > "$BK/unit-before.txt" 2>&1
cp -a /etc/nginx "$BK/nginx" 2>/dev/null

# ---------- stop + rogue listeners ----------
free_port() {  # free_port <port> <regex of allowed process names>
  local port=$1 allow=$2 pid comm unit
  for pid in $(ss -Hltnp "sport = :$port" 2>/dev/null | grep -oP 'pid=\K[0-9]+' | sort -u); do
    comm=$(cat "/proc/$pid/comm" 2>/dev/null)
    [[ -n $allow && $comm =~ $allow ]] && continue
    unit=$(ps -o unit= -p "$pid" 2>/dev/null | tr -d ' ')
    { echo "port $port pid $pid comm=$comm unit=$unit exe=$(readlink "/proc/$pid/exe")"
      ps -o user=,cmd= -p "$pid"; } >> "$BK/rogue-listeners.txt"
    if [[ $unit == *.service && $unit != user@* && $unit != "$NOP_SVC.service" && $unit != nginx.service ]]; then
      systemctl disable --now "$unit" &>/dev/null
      warn "stopped+disabled $unit (pid $pid, $comm) - it was holding port $port"
    fi
    kill -9 "$pid" 2>/dev/null && warn "killed pid $pid ($comm) holding port $port - details in $BK/rogue-listeners.txt"
  done
}

step "Stop service, clear port $APP_PORT"
systemctl stop "$NOP_SVC" &>/dev/null
sleep 1
free_port "$APP_PORT" ""
ok "port $APP_PORT free"

# ---------- immutable flags ----------
step "Clear immutable/append-only flags"
chattr -R -ia "$NOP_DIR" 2>/dev/null
for p in "$UNIT" "/etc/systemd/system/$NOP_SVC.service.d" /etc/nginx /etc/systemd/system/nginx.service.d; do
  [[ -e $p ]] && chattr -R -ia "$p" 2>/dev/null
done
ok "done"

# ---------- dotnet ----------
step "dotnet runtime"
is_elf() { [[ -f $1 && "$(head -c4 "$1" 2>/dev/null)" == $'\x7fELF' ]]; }
valid_dotnet() { is_elf "$1" && [[ -d $(dirname "$1")/shared/Microsoft.AspNetCore.App ]]; }
DOTNET=
real=$(readlink -f /usr/bin/dotnet 2>/dev/null)
if [[ -n $real ]] && valid_dotnet "$real"; then
  DOTNET=$real
else
  for c in /usr/share/dotnet/dotnet /usr/lib64/dotnet/dotnet /usr/lib/dotnet/dotnet /opt/dotnet/dotnet; do
    valid_dotnet "$c" && { DOTNET=$c; break; }
  done
  [[ -n $DOTNET ]] || die "no dotnet with the ASP.NET Core runtime found - reinstall it (nop-build.sh does this)"
  if [[ -e /usr/bin/dotnet || -L /usr/bin/dotnet ]]; then
    chattr -ia /usr/bin/dotnet 2>/dev/null
    mv /usr/bin/dotnet "$BK/usr-bin-dotnet.bad" && warn "/usr/bin/dotnet was not the real dotnet; moved to $BK"
  fi
  ln -s "$DOTNET" /usr/bin/dotnet && ok "relinked /usr/bin/dotnet -> $DOTNET"
fi
have=$(ls "$(dirname "$DOTNET")/shared/Microsoft.AspNetCore.App" 2>/dev/null | tr '\n' ' ')
need=$(grep -A2 'Microsoft.AspNetCore.App' "$NOP_DIR/Nop.Web.runtimeconfig.json" 2>/dev/null | grep -oP '"version"\s*:\s*"\K[0-9]+' | head -1)
ok "dotnet=$DOTNET  ASP.NET Core: $have"
[[ -n $need && " $have" != *" $need."* ]] && warn "nopCommerce needs ASP.NET Core $need.x but it isn't installed - the service won't start until it is"

# ---------- ownership / perms ----------
step "Ownership and permissions"
mkdir -p "$NOP_DIR/bin" "$NOP_DIR/logs"
chown -R "$NOP_USER:$NOP_GROUP" "$NOP_DIR"
find "$NOP_DIR" -type d -exec chmod 755 {} +
find "$NOP_DIR" -type f -exec chmod 644 {} +
chmod 750 "$NOP_DIR/App_Data" 2>/dev/null
chmod 640 "$NOP_DIR"/App_Data/*.json 2>/dev/null          # DB creds: not world-readable
d=$NOP_DIR; while [[ $d != / ]]; do d=$(dirname "$d"); chmod o+x "$d"; done   # parents traversable
ok "$NOP_USER:$NOP_GROUP, dirs 755, files 644, App_Data 750, App_Data/*.json 640"

# ---------- systemd unit ----------
step "systemd unit -> default"
systemctl revert "$NOP_SVC" &>/dev/null     # removes drop-ins + set-property overrides, unmasks
systemctl unmask "$NOP_SVC" &>/dev/null
systemctl daemon-reload
for dp in $(systemctl show "$NOP_SVC" -p DropInPaths --value 2>/dev/null); do
  chattr -ia "$dp" 2>/dev/null; mv "$dp" "$BK/" && warn "removed drop-in $dp"
done
rm -f "$UNIT"    # also kills a mask symlink to /dev/null
cat > "$UNIT" <<EOF
[Unit]
Description=nopCommerce
After=network-online.target
Wants=network-online.target

[Service]
WorkingDirectory=$NOP_DIR
ExecStart=$DOTNET $NOP_DIR/Nop.Web.dll
Restart=always
# Restart service after 10 seconds if the dotnet service crashes:
RestartSec=10
KillSignal=SIGINT
SyslogIdentifier=nopCommerce
User=$NOP_USER
Group=$NOP_GROUP
Environment=ASPNETCORE_ENVIRONMENT=Production
Environment=ASPNETCORE_URLS=http://127.0.0.1:$APP_PORT
Environment=DOTNET_PRINT_TELEMETRY_MESSAGE=false

[Install]
WantedBy=multi-user.target
EOF
chmod 644 "$UNIT"
restorecon "$UNIT" 2>/dev/null
systemctl daemon-reload
frag=$(systemctl show "$NOP_SVC" -p FragmentPath --value 2>/dev/null)
if [[ -n $frag && $frag != "$UNIT" ]]; then
  warn "systemd was loading $frag instead of $UNIT - moving it aside"
  mv "$frag" "$BK/" && systemctl daemon-reload
fi
systemctl enable "$NOP_SVC" &>/dev/null && ok "wrote + enabled $UNIT"

# ---------- nginx ----------
step "nginx -> default reverse proxy"
if ! command -v nginx >/dev/null; then
  if [[ $PM == apt ]]; then apt-get install -y -q nginx; else $PM install -y -q nginx; fi
fi
systemctl revert nginx &>/dev/null
systemctl unmask nginx &>/dev/null
systemctl daemon-reload

# keep HTTPS if the old config had a cert that still exists
CRT=$(grep -rhoP '^\s*ssl_certificate\s+\K[^;]+' "$BK/nginx" 2>/dev/null | head -1)
KEY=$(grep -rhoP '^\s*ssl_certificate_key\s+\K[^;]+' "$BK/nginx" 2>/dev/null | head -1)
TLS=; [[ -n $CRT && -n $KEY && -f $CRT && -f $KEY ]] && TLS=1

# move aside every other vhost (red-team sites, distro default site)
mkdir -p "$BK/nginx-disabled" /var/log/nginx
for f in /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/*; do
  [[ -e $f || -L $f ]] || continue
  grep -qs 'listen' "$f" && mv "$f" "$BK/nginx-disabled/" && echo "  moved aside $f"
done

cat > /etc/nginx/nginx.conf <<EOF
user $NGX_USER;
worker_processes auto;
error_log /var/log/nginx/error.log;
pid /run/nginx.pid;
$([[ -d /usr/share/nginx/modules ]] && echo 'include /usr/share/nginx/modules/*.conf;')
$([[ -d /etc/nginx/modules-enabled ]] && echo 'include /etc/nginx/modules-enabled/*.conf;')

events { worker_connections 1024; }

http {
    $([[ -f /etc/nginx/mime.types ]] && echo 'include /etc/nginx/mime.types;')
    default_type application/octet-stream;
    access_log /var/log/nginx/access.log;
    sendfile on;
    keepalive_timeout 65;
    server_tokens off;
    client_max_body_size 100m;
    include /etc/nginx/conf.d/*.conf;
}
EOF

LOC="    location / {
        proxy_pass         http://127.0.0.1:$APP_PORT;
        proxy_http_version 1.1;
        proxy_set_header   Upgrade \$http_upgrade;
        proxy_set_header   Connection keep-alive;
        proxy_set_header   Host \$host;
        proxy_cache_bypass \$http_upgrade;
        proxy_set_header   X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header   X-Forwarded-Proto \$scheme;
    }"
V6=; [[ -f /proc/net/if_inet6 ]] && V6=1
{
  printf 'server {\n    listen 80 default_server;\n'
  [[ $V6 ]] && printf '    listen [::]:80 default_server;\n'
  printf '    server_name _;\n\n%s\n}\n' "$LOC"
  if [[ $TLS ]]; then
    printf '\nserver {\n    listen 443 ssl default_server;\n'
    [[ $V6 ]] && printf '    listen [::]:443 ssl default_server;\n'
    printf '    server_name _;\n    ssl_certificate     %s;\n    ssl_certificate_key %s;\n\n%s\n}\n' "$CRT" "$KEY" "$LOC"
  fi
} > /etc/nginx/conf.d/nopCommerce.conf
chmod 644 /etc/nginx/nginx.conf /etc/nginx/conf.d/nopCommerce.conf
restorecon -R /etc/nginx 2>/dev/null

NGINX_OK=
if nginx -t 2>&1; then
  NGINX_OK=1
  systemctl stop nginx &>/dev/null
  free_port 80 '^nginx'
  [[ $TLS ]] && free_port 443 '^nginx'
  systemctl enable nginx &>/dev/null
  systemctl restart nginx && ok "nginx: :80 ${TLS:+and :443 (cert $CRT) }-> 127.0.0.1:$APP_PORT"
else
  bad "nginx -t failed - see above. Original config is in $BK/nginx"
fi

# ---------- SELinux ----------
if command -v getenforce >/dev/null && [[ $(getenforce) != Disabled ]]; then
  step "SELinux"
  if [[ $(getsebool httpd_can_network_connect 2>/dev/null) != *on ]]; then
    setsebool -P httpd_can_network_connect 1 && ok "httpd_can_network_connect=on (nginx -> app)"
  else
    ok "httpd_can_network_connect already on"
  fi
  restorecon -R "$NOP_DIR" 2>/dev/null
fi

# ---------- firewall ----------
step "Firewall: allow web ports in"
PORTS="80"; [[ $TLS ]] && PORTS="80 443"
UFW=
if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q 'Status: active'; then
  UFW=1; for p in $PORTS; do ufw allow "$p/tcp" >/dev/null; done; ok "ufw: allowed $PORTS"
fi
if systemctl is-active -q firewalld 2>/dev/null; then
  for p in $PORTS; do firewall-cmd -q --permanent --add-port="$p/tcp"; done
  firewall-cmd -q --reload && ok "firewalld: allowed $PORTS"
fi
if [[ -z $UFW ]] && command -v iptables >/dev/null && iptables -S INPUT 2>/dev/null | grep -q '^-P INPUT DROP'; then
  for p in $PORTS; do
    iptables -C INPUT -p tcp --dport "$p" -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport "$p" -j ACCEPT
  done
  ok "iptables: allowed $PORTS (runtime)"
fi
# raw nftables default-drop chains (nftbuild etc.) - runtime rules, add them to your ruleset to persist
if command -v nft >/dev/null; then
  while read -r fam tbl ch hook; do
    [[ $tbl == firewalld || $ch =~ ^[A-Z]+$ ]] && continue     # firewalld / iptables-nft own those
    rules=$(nft list chain "$fam" "$tbl" "$ch" 2>/dev/null)
    added=()
    if [[ $hook == input ]]; then
      grep -q 'iifname "lo" accept' <<<"$rules" || { nft insert rule "$fam" "$tbl" "$ch" iifname lo accept; added+=("iifname lo accept"); }
      for p in $PORTS; do
        grep -qE "dport .*\b$p\b.*accept" <<<"$rules" || { nft insert rule "$fam" "$tbl" "$ch" tcp dport "$p" accept; added+=("tcp dport $p accept"); }
      done
    else
      grep -q 'oifname "lo" accept' <<<"$rules" || { nft insert rule "$fam" "$tbl" "$ch" oifname lo accept; added+=("oifname lo accept"); }
    fi
    grep -q 'ct state.*established' <<<"$rules" || { nft insert rule "$fam" "$tbl" "$ch" ct state established,related accept; added+=("ct state established,related accept"); }
    for a in "${added[@]}"; do warn "nft add: $fam $tbl $ch -> $a  (runtime only; add to nftbuild to persist)"; done
    [[ ${#added[@]} -eq 0 ]] && ok "nft $fam $tbl $ch ($hook, policy drop) already allows it"
  done < <(nft list chains 2>/dev/null | awk '/^table/{fam=$2; tbl=$3} /^[ \t]*chain/{ch=$2} /hook (input|output)/ && /policy drop/{match($0,/hook (input|output)/); print fam, tbl, ch, substr($0,RSTART+5,RLENGTH-5)}')
fi

# ---------- start ----------
step "Start $NOP_SVC"
systemctl restart "$NOP_SVC"
code=000; end=$((SECONDS + 150))
while (( SECONDS < end )); do
  code=$(curl -s -o /dev/null -m 20 -w '%{http_code}' "http://127.0.0.1:$APP_PORT/" 2>/dev/null) || true
  [[ $code != 000 ]] && break
  systemctl is-failed -q "$NOP_SVC" && break
  sleep 3
done

# ---------- verify ----------
step "Verify"
explain() {
  case $1 in
    2??) echo "OK" ;;
    30?) echo "redirect (normal: /install if not set up yet, or http->https)" ;;
    500) echo "app error - usually the DB connection in App_Data/appsettings.json" ;;
    502|504) echo "nginx can't reach the app on $APP_PORT" ;;
    000) echo "nothing answering" ;;
    *) echo "unexpected" ;;
  esac
}
st=$(systemctl is-active "$NOP_SVC"); en=$(systemctl is-enabled "$NOP_SVC" 2>/dev/null)
[[ $st == active ]] && ok "$NOP_SVC: $st / $en" || bad "$NOP_SVC: $st / $en"
[[ $code == 2?? || $code == 30? ]] && ok "app  127.0.0.1:$APP_PORT -> $code $(explain "$code")" \
                                   || bad "app  127.0.0.1:$APP_PORT -> $code $(explain "$code")"
if [[ $NGINX_OK ]]; then
  c=$(curl -s -o /dev/null -m 20 -w '%{http_code}' http://127.0.0.1/ 2>/dev/null) || true
  [[ $c == 2?? || $c == 30? ]] && ok "http  :80  -> $c $(explain "$c")" || bad "http  :80  -> $c $(explain "$c")"
  if [[ $TLS ]]; then
    c=$(curl -sk -o /dev/null -m 20 -w '%{http_code}' https://127.0.0.1/ 2>/dev/null) || true
    [[ $c == 2?? || $c == 30? ]] && ok "https :443 -> $c $(explain "$c")" || bad "https :443 -> $c $(explain "$c")"
  fi
fi

# things a config reset can't fix but will still break the service
[[ -s /etc/ld.so.preload ]] && warn "/etc/ld.so.preload is set (injects into dotnet/nginx): $(tr '\n' ' ' < /etc/ld.so.preload)"
grep -qs '"Kestrel"' "$NOP_DIR/App_Data/appsettings.json" "$NOP_DIR/appsettings.json" \
  && warn "appsettings has a \"Kestrel\" section - it overrides the listen address/port"
grep -qE '^\s*127\.0\.0\.1\s+.*\blocalhost\b' /etc/hosts || warn "/etc/hosts has no '127.0.0.1 localhost' line"

if [[ $st != active || $code == 000 || $code == 5?? ]]; then
  echo; echo "${B}Last service log lines:${N}"
  journalctl -u "$NOP_SVC" -n 25 --no-pager 2>/dev/null
fi

echo
echo "Backups + log: $BK"
echo "Logs: journalctl -u $NOP_SVC -f    nginx: /var/log/nginx/error.log"
