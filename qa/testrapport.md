# Testrapport Olifant/SilkLog: zwakke plekken (tussenstand)

**Status: onvolledig.** Alleen de ontwijkingssuite (`test_evasion.py`) is gedraaid. De scripts voor valse alarmen (`test_falsepos.py`) en robuustheid (`test_robust.py`) zijn geschreven maar nog niet gedraaid. Prestaties, het Docker-lab met nmap, de fix-experimenten en `watch` zijn nog niet gedaan (zie "Nog te doen").

- Geteste binary: kopie van `rust/target/release/fwmem.exe` (13-12, 10:20), `FWMEM_SEED=12345` (qalib zet die).
- Basislijn: `bench` 8/8 met 0 valse ernst-hoog, `demo` geeft IDENTIEK, snapshot 57,7 MB, opslaan 0,09 s, laden 0,14 s.
- Reproductie van alles hieronder: `python qa/tests/test_evasion.py --bin <exe> --work <werkmap> --json uit.json`
  (genereert logs van 0,5 tot 40 miljoen regels in de werkmap; reken op enkele GB vrije schijf en RAM).
- De live `rust/src/main.rs` is intussen veranderd: hernoemd naar SilkLog, en `if g > e.gen` zorgt dat een klok die terugspringt de weekbits niet meer wist. Dat laatste test `test_robust.py` R2a straks.

## Bevindingen, ernstigste eerst

| # | Ernst | Wat | Gemeten | Verwacht |
|---|---|---|---|---|
| 1 | hoog | Portier wordt weggespoeld door gespoofte eenmalige bronnen (E8) | trage scanners gevangen: 50/50 zonder flood, 49/50 bij 300k/dag, **36/50 bij 1M/dag (12/s), 11/50 bij 3M/dag (35/s)** | 50/50 |
| 2 | hoog | Geheugen wissen met een korte burst (E11) | 2M gespoofte bronnen × 7 poorten (1 per /24) in 2 uur: **11/50** trage scanners over, en de flood zelf gaf 29 alarmen | 50/50 |
| 3 | hoog | `replay` leest de hele log in het RAM (`read_to_string`) | piek **680 MB** (5,6M regels), **1,47 GB** (13,6M), **4,04 GB** (39,6M) | ≤ 65 MB |
| 4 | hoog? (onbevestigd) | Zeer trage scans gemist (E1a–d, E3a/b) | 1 poort/dag × 30 dagen, 1 per 3, 9 of 11 dagen, 20 poorten willekeurig in 14 dagen, 15 in 60 dagen: **allemaal gemist** | alarm |
| 5 | midden | 100-dagengeheugen gedraagt zich omgekeerd (E2a/E2b), en een oude bron meldt nooit meer (E13a) | 7+7 poorten met 101 dagen stilte: **wel** alarm; met 98 dagen stilte: **geen** alarm. 20 poorten, 120 dagen stil, dan 500 poorten: geen nieuw alarm | omgekeerd; 2 alarmen |
| 6 | midden | Verspreide scans (E5, E5b, E6) | 20 IP's in 20 /24's van één /16 × 7 poorten: 0 alarmen. 7 /24's × 3 IP's × 7 poorten: 0. IPv6 met elke probe een nieuw /64 binnen één /48, 100 poorten: 0 | alarm op /16, /48 of doel |
| 7 | midden | Horizontale scan (sweep) (E10, E10b) | poort 9999 op 256 hosts: 0 alarmen; 3389 op 256 hosts: 0 | alarm (sweep) |
| 8 | midden | Ernst vergiftigd door volgorde (E7b) | eerst 8 populaire, dan 40 zeldzame poorten: **ernst laag** | hoog |
| 9 | midden | Ruisleerder te vergiftigen (E12) | 0,1 ev/s gespoofd verkeer naar 30 doelpoorten (dag 3–7): /24-netwerkalarm verdwijnt (zonder vergiftiging wel alarm); bronalarm blijft hoog | netwerkalarm blijft |
| 10 | laag | Decoys (E4, nmap -D) | echte bron gevangen, maar alle 20 decoys krijgen ook een eigen ernst-hoog-alarm (21 alarmen, geen groepering) | 1 campagne met 21 bronnen |

In orde: 0 valse ernst-hoog in 130 dagen ruis bij 0,5 ev/s (L-fp) en in 21 dagen bij 2 ev/s (M-fp). E7a (alleen 15 populaire poorten) geeft ernst laag, zoals ontworpen. Een gealarmeerde bron die uit de tabel wordt verdrongen en terugkomt, alarmeert niet dubbel (E13b). Onder tabeldruk van 300k actieve bronnen (tabel 100k) worden 48/50 trage scanners gevangen (E9).

## Toelichting en voorgestelde fixes

Geen enkele fix hieronder is al gemeten. Elke fix moet daarna nog `bench` 8/8 met 0 vals-hoog halen en `demo` IDENTIEK geven.

1. **Portier (E8).** De directe 2^20-slots-portier overschrijft een slot altijd met een nieuwe vingerafdruk. Daardoor is de eerste poort van een bron vaak al weg voor zijn tweede probe binnenkomt. De gemeten vangst volgt de theorie (overleving per dag 0,75 / 0,39 / 0,06). Een aanvaller hoeft alleen 12 gespoofte SYN's per seconde te sturen.
   *Fix:* buckets van 4 met een geheime, leeftijdsgewogen vervanging (oudste slot alleen met kans p overschrijven), en de "blindheid" meten en tonen (overschreven slots per dag in stats/dashboard, met een waarschuwing boven 25%).
2. **Wissen (E11).** Elke gespoofte bron met 2 of meer poorten wordt gepromoveerd, verdringt tabelentries en overschrijft koude sloten (`cnt <= cnt` vervangt).
   *Fix:* bij vervanging in de koude laag bewijs met een lange tijdspanne (first–last over dagen) zwaarder laten wegen dan een burst van 1 uur. Daarnaast een token-bucket op promoties per minuut, waarbij overloop als floodgebeurtenis wordt gelogd in plaats van entries te verdringen.
3. **Geheugen bij grote logs.** `std::fs::read_to_string(log)` laadt alles.
   *Fix:* `BufReader` met `read_until(b'\n')`, `String::from_utf8_lossy`, een maximale regellengte (bijv. 64 KB) en ongeldige regels tellen. Dit lost ook kapotte UTF-8 op (R1a in `test_robust.py`). `watch` is nog niet getest.
4. **Zeer trage scans: eerst verifiëren.** Ook de controle-scans M-ctl (20 poorten, 1 per uur) en E6b (IPv6 binnen één /64) zijn gemist. Dat wijst mogelijk op een fout in de generator of in de test, niet in de engine. Volgende stap: alleen de regels van die bronnen apart replayen, met en zonder achtergrond.
   *Hypothese bij engine-oorzaak:* de achtergrond heeft 100k terugkerende bronnen met veel hosts. Een scanner op 1 doel-host scoort dan het laagst (ports·4 + hosts·2 + hits/…) en wordt meteen verdrongen, en zijn koude slot raakt overschreven.
5. **100 dagen / sticky alarm.** Vermoedelijk wordt de 100-dagengrens alleen in de koude laag gecontroleerd, niet voor een entry die nog in de tabel staat. Daarnaast blijft `alerted` voor altijd waar.
   *Fix:* de verloopcheck ook op entries in de tabel toepassen, `alerted` resetten wanneer al het bewijs verlopen is, en de alerted-bit in de koude laag bewaren (E13b moet blijven slagen). Oorzaak van E2a/E2b nog bevestigen.
6. **Verspreid.** De prefix-tier kijkt alleen naar /24 (en /64), met ≥ 25 zeldzame poorten en ≥ 3 bronnen, en heeft geen lang geheugen.
   *Fix:* extra sleutels voor /16 en /48, en de doel-tier uit de Python-versie terugzetten: per doel-host het aantal verschillende poorten van verschillende bronnen.
7. **Sweep.** De Rust-versie mist de sweep-regel uit Python, en de portier promoveert alleen bij een andere poort, nooit bij een andere host.
   *Fix:* ook promoveren bij dezelfde poort op een andere host (aux = host-hash), en een sweep-alarm bij ≥ 32 hosts op ≤ 2 poorten. Ernst laag voor populaire poorten, hoog voor zeldzame.
8. **Ernst.** De ernst kijkt alleen naar de eerste 8 poorten (`samp`).
   *Fix:* de zeldzame poorten apart tellen (een kleine bitmap of teller) en de ernst daarop baseren, bijvoorbeeld hoog bij ≥ 3 zeldzame poorten.
9. **Vergiftiging.** `pw[port]` telt elk event.
   *Fix:* per bron (of per /24) maximaal één bijdrage per poort per dag, en een poort pas "gewoon" noemen als hij over minstens N dagen en veel /16's verspreid is.
10. **Decoys.** *Fix:* alarmen met (bijna) dezelfde poortset binnen hetzelfde tijdvenster samenvoegen tot één campagne met een lijst van bronnen (in de vault en het dashboard).

## Nog te doen

- `test_falsepos.py` draaien (F1 webserver, F2 NAT, F3 BitTorrent, F4 Windows-LAN, F5 monitoring, F6 passieve FTP/games, F7 opwarmen).
- `test_robust.py` draaien (kapotte, binaire en enorme regels, UTF-16/BOM, inf/nan-tijden, IPv6-notaties, SYN-varianten zoals `[SE]`/`[SEW]`, klok terug, tijd ver in de toekomst, 19 vijandige `state.fwr`-varianten, herstart midden in een scan, syslog zonder epoch).
- `test_perf.py` schrijven (10^8 events, doorvoer, piekgeheugen, snapshottijden, groei van de alarmlijst).
- Docker-lab: nmap `-T0`, `-T1`, `-D RND:20`, `--scanflags SYNECE`.
- Fixes 1–3 en 5 proberen in een kladkopie met eigen `--target-dir` en het effect meten.
- `watch` testen (positie.txt, periodiek opslaan, logrotatie, `--eenmalig`), plus de parsers voor pfirewall.log en syslog/RFC3339, zodra die binary klaar is.
- `qalib.default_bin()` zoekt nog naar olifant.exe/fwmem.exe. Bij een build als silklog.exe: `--bin` meegeven.
