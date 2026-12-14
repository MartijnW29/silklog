#!/bin/sh
# SilkLog - verwijderen op Linux
# (c) 2026 Martijn Wening. Alle rechten voorbehouden.
#
# Gebruik: sudo ./uninstall.sh [--data-weg | --data-houden]
#   zonder optie wordt gevraagd of de gegevens in /var/lib/silklog weg mogen
set -eu

DATA=vraag
case "${1:-}" in
    --data-weg) DATA=weg ;;
    --data-houden) DATA=houden ;;
    "") ;;
    *) echo "fout: onbekende optie '$1'" >&2; exit 2 ;;
esac

[ "$(id -u)" -eq 0 ] || { echo "fout: start dit script met sudo of als root" >&2; exit 1; }

echo "SilkLog verwijderen..."
if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now silklog-herstel.timer 2>/dev/null || true
    systemctl disable --now silklog.service 2>/dev/null || true
fi
# Firewall-regel van --firewall (normaal al weg door het stoppen van de dienst)
if command -v nft >/dev/null 2>&1; then
    nft delete table inet silklog 2>/dev/null || true
fi
[ -x /etc/silklog/firewall.sh ] && /etc/silklog/firewall.sh uit
rm -f /etc/systemd/system/silklog.service /etc/systemd/system/silklog-herstel.service /etc/systemd/system/silklog-herstel.timer
rm -rf /etc/systemd/system/silklog.service.d /etc/silklog
command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload
rm -f /usr/local/bin/silklog
rm -rf /usr/local/share/doc/silklog

if [ "$DATA" = vraag ]; then
    if [ -t 0 ]; then
        printf 'Gegevens in /var/lib/silklog (100 dagen geheugen, alarmen) ook verwijderen? [j/N] '
        read -r A || A=
        case "$A" in j|J|ja|Ja|JA) DATA=weg ;; *) DATA=houden ;; esac
    else
        DATA=houden
    fi
fi
if [ "$DATA" = weg ]; then
    # DynamicUser bewaart de echte map onder /var/lib/private
    rm -rf /var/lib/silklog /var/lib/private/silklog
    echo "Gegevens verwijderd."
else
    echo "Gegevens bewaard in /var/lib/silklog (bij opnieuw installeren gaat SilkLog daar verder)."
fi
echo "SilkLog is verwijderd."
