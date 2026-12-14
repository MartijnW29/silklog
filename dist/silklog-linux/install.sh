#!/bin/sh
# SilkLog - installatie op Linux (systemd)
# (c) 2026 Martijn Wening. Alle rechten voorbehouden.
#
# Gebruik: sudo ./install.sh [--firewall] [--binary PAD]
#   --firewall     voeg zelf een NFLOG-regel toe voor nieuwe inkomende SYN's
#                  (nftables, anders iptables): de firewall geeft ze via netlink
#                  rechtstreeks aan SilkLog, zonder limiet en zonder kernellog;
#                  wordt bij elke start van de dienst opnieuw gezet en bij
#                  stoppen weer weggehaald
#   --binary PAD   gebruik deze silklog-binary (standaard ./silklog naast dit script)
set -eu

HIER=$(cd "$(dirname "$0")" && pwd)
BIN="$HIER/silklog"
FIREWALL=0

while [ $# -gt 0 ]; do
    case "$1" in
        --firewall) FIREWALL=1 ;;
        --binary) [ $# -ge 2 ] || { echo "fout: --binary heeft een pad nodig" >&2; exit 2; }; BIN=$2; shift ;;
        -h|--help) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "fout: onbekende optie '$1' (zie --help)" >&2; exit 2 ;;
    esac
    shift
done

[ "$(id -u)" -eq 0 ] || { echo "fout: start dit script met sudo of als root" >&2; exit 1; }
command -v systemctl >/dev/null 2>&1 || { echo "fout: systemd niet gevonden; start silklog dan zelf, zie LEESMIJ.md" >&2; exit 1; }
command -v journalctl >/dev/null 2>&1 || { echo "fout: journalctl niet gevonden" >&2; exit 1; }
[ -f "$BIN" ] || { echo "fout: binary niet gevonden: $BIN (bouw hem eerst, zie LEESMIJ.md)" >&2; exit 1; }
if [ "$(head -c 4 "$BIN" | od -An -c | tr -d ' ')" != '177ELF' ]; then
    echo "fout: $BIN is geen Linux-programma (ELF); silklog.exe werkt hier niet" >&2
    exit 1
fi

echo "SilkLog installeren..."
install -m 0755 "$BIN" /usr/local/bin/silklog
install -d -m 0755 /usr/local/share/doc/silklog
[ -f "$HIER/LEESMIJ.md" ] && install -m 0644 "$HIER/LEESMIJ.md" /usr/local/share/doc/silklog/LEESMIJ.md
install -m 0644 "$HIER/silklog.service" /etc/systemd/system/silklog.service

DROPIN=/etc/systemd/system/silklog.service.d
if [ "$FIREWALL" -eq 1 ]; then
    install -d -m 0755 "$DROPIN" /etc/silklog
    if command -v nft >/dev/null 2>&1; then
        NFT=$(command -v nft)
        cat > /etc/silklog/firewall.nft <<'NFT'
# SilkLog: log elke nieuwe inkomende TCP-SYN (niet van lo); de rest van je firewall blijft gelijk.
table inet silklog
delete table inet silklog
table inet silklog {
    chain input {
        type filter hook input priority -10; policy accept;
        iifname "lo" return
        tcp flags & (fin|syn|rst|ack) == syn log group 7455 snaplen 80 queue-threshold 64
    }
}
NFT
        cat > "$DROPIN/firewall.conf" <<CONF
# Gemaakt door install.sh --firewall
[Service]
ExecStartPre=+$NFT -f /etc/silklog/firewall.nft
ExecStopPost=+-$NFT delete table inet silklog
CONF
        printf '%s
' "$NFT list table inet silklog >/dev/null 2>&1 || { $NFT -f /etc/silklog/firewall.nft && echo 'firewall-regel was weg (bijv. door een firewall-reload); teruggezet'; }" > /etc/silklog/herstel.sh
        NFLOG=1
        echo "  firewall: nftables-tabel 'inet silklog' (logt nieuwe inkomende SYN's)"
    elif command -v iptables >/dev/null 2>&1; then
        cat > /etc/silklog/firewall.sh <<'IPT'
#!/bin/sh
# SilkLog: NFLOG-regel voor nieuwe inkomende TCP-SYN's. Gebruik: firewall.sh aan|uit|herstel
REGEL="! -i lo -p tcp --syn -j NFLOG --nflog-group 7455 --nflog-size 80 --nflog-threshold 64"
for T in iptables ip6tables; do
    command -v "$T" >/dev/null 2>&1 || continue
    if [ "${1:-aan}" = herstel ]; then
        # shellcheck disable=SC2086
        $T -C INPUT $REGEL 2>/dev/null || { $T -I INPUT 1 $REGEL && echo "$T-regel was weg (bijv. door een firewall-reload); teruggezet"; }
        continue
    fi
    # shellcheck disable=SC2086
    while $T -D INPUT $REGEL 2>/dev/null; do :; done
    # shellcheck disable=SC2086
    [ "${1:-aan}" = aan ] && $T -I INPUT 1 $REGEL
done
exit 0
IPT
        chmod 0755 /etc/silklog/firewall.sh
        cat > "$DROPIN/firewall.conf" <<'CONF'
# Gemaakt door install.sh --firewall
[Service]
ExecStartPre=+/etc/silklog/firewall.sh aan
ExecStopPost=+-/etc/silklog/firewall.sh uit
CONF
        echo '/etc/silklog/firewall.sh herstel' > /etc/silklog/herstel.sh
        NFLOG=1
        echo "  firewall: iptables/ip6tables NFLOG-regel bovenaan INPUT"
    else
        echo "let op: nft en iptables niet gevonden; firewall-regel niet toegevoegd" >&2
    fi
    if [ -f /etc/silklog/herstel.sh ]; then
        # Elke 30 s: staat de regel er nog? Een ufw/firewalld/nftables-reload kan hem weghalen.
        { echo '#!/bin/sh'; echo 'systemctl is-active -q silklog.service || exit 0'; cat /etc/silklog/herstel.sh; } > /etc/silklog/herstel.tmp
        mv /etc/silklog/herstel.tmp /etc/silklog/herstel.sh
        chmod 0755 /etc/silklog/herstel.sh
        cat > /etc/systemd/system/silklog-herstel.service <<'UNIT'
[Unit]
Description=SilkLog - firewall-regel terugzetten als hij weg is
[Service]
Type=oneshot
ExecStart=/etc/silklog/herstel.sh
UNIT
        cat > /etc/systemd/system/silklog-herstel.timer <<'UNIT'
[Unit]
Description=SilkLog - controleer elke 30 s de firewall-regel
[Timer]
OnActiveSec=30s
OnUnitActiveSec=30s
AccuracySec=5s
[Install]
WantedBy=timers.target
UNIT
        HERSTEL=1
    fi
    if [ "${NFLOG:-0}" -eq 1 ]; then
        # SilkLog leest de NFLOG-groep zelf (netlink) in plaats van de kernellog
        cat > "$DROPIN/nflog.conf" <<'CONF'
# Gemaakt door install.sh --firewall
[Service]
ExecStart=
ExecStart=/usr/local/bin/silklog watch nflog:7455 /var/lib/silklog --web 127.0.0.1:7455
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
CONF
    fi
else
    rm -f "$DROPIN/firewall.conf" "$DROPIN/nflog.conf"
fi

systemctl daemon-reload
systemctl enable --now silklog.service
systemctl restart silklog.service
if [ "${HERSTEL:-0}" -eq 1 ]; then
    systemctl enable --now silklog-herstel.timer
else
    systemctl disable --now silklog-herstel.timer 2>/dev/null || true
fi

echo
echo "Klaar. SilkLog draait als dienst 'silklog'."
echo "  status:     systemctl status silklog   of   sudo silklog status"
echo "  alarmen:    journalctl -u silklog -f"
echo "  dashboard:  http://127.0.0.1:7455/ (alleen vanaf deze computer)"
if [ "$FIREWALL" -eq 0 ]; then
    cat <<'TXT'

Let op: SilkLog ziet alleen verbindingspogingen die je firewall naar de
kernel-log schrijft. Heb je nog geen LOG-regel voor nieuwe inkomende SYN's,
draai dan opnieuw met --firewall, of zet zelf zo'n regel:

  nftables:
    nft add table inet silklog
    nft add chain inet silklog input '{ type filter hook input priority -10; policy accept; }'
    nft add rule inet silklog input iifname != "lo" tcp flags \& \(fin\|syn\|rst\|ack\) == syn \
        limit rate 50/second burst 100 packets log prefix '"silklog: "' level info
  iptables:
    iptables -I INPUT 1 ! -i lo -p tcp --syn -m limit --limit 50/second \
        --limit-burst 100 -j LOG --log-prefix "silklog: " --log-level 6

Deze handmatige regels blijven niet bewaard na een herstart.
TXT
fi
