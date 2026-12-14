# Status SilkLog (vroeger fwmem/Olifant)

## Stand 13-12-2026
- Versie 1.0.0 uitgebracht: privé repo MartijnW29/silklog, release v1.0.0.
- All-in-one `silklog.exe`: menu, ingebouwde installer, live dashboard op 127.0.0.1:7455, Obsidian-vault en alarmen.log.
- Geheugenvenster: 100 dagen.
- Benchmark: SilkLog 8 van 8 scans gevangen, Zeek en psd 1 van 8, met 0 valse alarmen. Snelheid ~3 M pogingen/s, geheugen vast ~64 MB.
- Linux-pakket klaar en in release (statische binary + install.sh/uninstall.sh), getest in een systemd-container; beveiligingsreview gedaan (qa/beveiliging.md).

## Voor later (stand 14-12-2026)
- ~~**Linux, firewall-reload haalt regel weg**~~ opgelost 14-12: timer `silklog-herstel` controleert elke 30 s en zet de regel terug (getest na `nft flush ruleset`; iptables-route ook getest, in een container). Ook de nftables-route had dit (`nft flush ruleset` bij een reload).
- **14-12: NFLOG-invoer.** Met `--firewall` leest SilkLog via netlink (groep 7455) i.p.v. kernellog; 50/s-limiet weg. Test: 743.866 flood-SYN's, 0 verlies (generator was de grens, ~74k/s). Een test op hogere snelheid (echte hardware, >1 M/s) staat nog open.
- Vergelijking met echte Snort 3, Suricata en Zeek afmaken (vergelijking/, uitkomst + RESULTAAT.md).
- DOCENT.md en docs/LESDEMO.md nakijken.
- Windows-pop-up bij een nieuw alarm.
- Echte installatie op Windows met UAC testen.
- Launchvideo (niet gemaakt).

---
Hieronder de oude nachttaak-status (historie).

# Status nachttaak (stop bij 88% weekly of 14-12 09:00)

Limiet-ping: trigger trig_017S6zNrEFLHK2jFFFPaAZns om 05:35Z. Annuleren met delete_trigger als alles af is.
Usage aflezen: mcp__ccd_session_mgmt__get_usage (werkt beter dan Chrome).

## Klaar
- PLAN.md (hoofddocument), fwmem/ engine + io + sim + sweep, tests 7/7 (`python -c "import tests.test_basic as t; ..."`; pytest is niet geïnstalleerd)
- demo-vault/ (sim, dec 2026, met campagnes)
- Kernwaarden geverifieerd: Zeek 5min/15/25, psd 3s/21, Snort low 60s
- Lab: T4- en T1-scan live gevangen (lab/alerts.jsonl, oude code)

## Open (nachttaak afgerond 13-12 ~03:15, eindbericht verstuurd, ping verwijderd)
1. Lab ronde 1 klaar (lab/RESULTAAT.md)
2. Lab ronde 2 klaar: verspreid gevangen via prefix (RESULTAAT.md)
3. Follower gestopt, lab down (klaar)
4. Research: Gemini-search zat de hele nacht op de free-limiet; bronnen zijn via Firecrawl in PLAN.md gezet (klaar)
5. Nachtronde 2 klaar (ernst, koude laag preciezer, lab ronde 2). Eindbericht + ping annuleren bij 88% of 09:00
Let op: Bash-heredocs verminken `\n` in Python-strings, gebruik daarvoor Edit.

## Nachtronde 2 (klaar)
- ernst laag/hoog, koude laag + exact aantal (15 B), long_days=100 standaard, snapshot-fixes (FWM2), evaluatiefix doel-tier → 0 valse alerts bij normale ruis, 1 ernst-hoog bij zware ruis. Tests 9/9.
- IPv6-labtest klaar: /64 gevangen na 3,4 min (lab/RESULTAAT.md)
- Drempel-jitter (8-10, keyed) + labels per CIDR klaar; benchmarks herhaald
- #19 logconfig klaar (PLAN.md), parser leest nu tijd uit syslog/ISO. Rest: eindbericht + ping verwijderen.
- Benchmarks nu: normaal 9/9, 0 vals; zwaar 9/9, 44 vals, 3 hoog. Tests 10/10.
- Rust-versie in rust/: 3,3 M events/s (sneller dan Zeek/psd in Rust), 8/8 scenario's, 0 vals, geheugen vast ~65 MB
- 13-12: Rust-versie bewaart nu over herstarts (state.fwr, getest identiek), exporteert naar Obsidian en maakt dashboard.html; opslag vast ≤ ~61 MB ongeacht aantal pogingen (zie PLAN.md).
- 13-12: geheugenvenster 60 → 100 dagen (Rust + Python), tests groen.
