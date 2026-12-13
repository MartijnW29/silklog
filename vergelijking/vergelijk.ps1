# Vergelijking: trage poortscans tegen Snort 3, Suricata 8, Zeek 9 en SilkLog.
# Eén commando:  powershell -ExecutionPolicy Bypass -File vergelijking\vergelijk.ps1
# Nodig: Docker, Python 3, rust\target\release\silklog.exe
$ErrorActionPreference = 'Stop'
$V = ($PSScriptRoot -replace '\\', '/')
$silk = Join-Path $PSScriptRoot '..\rust\target\release\silklog.exe'
$uit = Join-Path $PSScriptRoot 'uitvoer'
$scanStart = [datetime]'2026-11-01 01:00:00'   # eerste scanprobe (UTC) in elk scenario

Write-Host 'pcap-bestanden maken...'
python (Join-Path $PSScriptRoot 'maak_pcap.py') (Join-Path $PSScriptRoot 'pcap') | Out-Host
if (Test-Path $uit) { Remove-Item -Recurse -Force $uit }
New-Item -ItemType Directory $uit | Out-Null

$scenarios = 'a_snel_1000_in_10s','b_1_per_uur_30','c_1_per_6uur_30','d_nmap_T0_100','e_verspreid_25ip','z_alleen_achtergrond'
$snort = '/home/snorty/snort3/bin/snort'
$snortConf = '/home/snorty/snort3/etc/snort/snort.lua'
$tools = 'Snort3 (med, 90 s)','Snort3 (low, 600 s)','Suricata (60 s)','Zeek (5 min)','SilkLog (100 d)'

function Get-Resultaat($tijden) {
    # tijden: lijst [datetime] van alarmen over scannerverkeer (203.0.113.x)
    if (-not $tijden -or $tijden.Count -eq 0) { return 'nee' }
    $eerste = ($tijden | Sort-Object)[0]
    $d = $eerste - $scanStart
    $na = if ($d.TotalMinutes -lt 1) { '{0:N0} s' -f $d.TotalSeconds } elseif ($d.TotalHours -lt 2) { '{0:N0} min' -f $d.TotalMinutes } else { '{0:N1} uur' -f $d.TotalHours }
    "ja ($($tijden.Count)x, na $na)"
}

$rijen = @()
foreach ($s in $scenarios) {
    Write-Host "== $s"
    $d = Join-Path $uit $s; New-Item -ItemType Directory $d, "$d/suricata", "$d/zeek" | Out-Null
    $dv = ($d -replace '\\', '/')
    $r = [ordered]@{ Scenario = $s }

    # Snort 3: standaard snort.lua (port_scan = default_med_port_scan), builtin-regels aan
    foreach ($var in @(@{n='Snort3 (med, 90 s)'; x=@()}, @{n='Snort3 (low, 600 s)'; x=@('--lua','port_scan = default_low_port_scan')})) {
        $a = docker run --rm -v "${V}/pcap:/p:ro" --entrypoint $snort ciscotalos/snort3 -c $snortConf -r "/p/$s.pcap" -A alert_fast -q -k none --lua 'ips = { enable_builtin_rules = true }' @($var.x) 2>&1
        $a | Set-Content "$d/$($var.n -replace '[^a-z0-9]','_').txt"
        $t = @($a | Where-Object { $_ -match '^\d\d/\d\d-[\d:.]+ .*\b203\.0\.113\.' } | ForEach-Object { [datetime]::ParseExact('2026/' + $_.Substring(0, 14), 'yyyy/MM/dd-HH:mm:ss', $null) })
        $r[$var.n] = Get-Resultaat $t
    }

    # Suricata 8: drempelregel (Suricata heeft geen ingebouwde poortscandetector)
    docker run --rm -v "${V}/pcap:/p:ro" -v "${V}/regels:/r:ro" -v "${dv}/suricata:/o" jasonish/suricata:latest -r "/p/$s.pcap" -S /r/suricata.rules -l /o -k none 2>&1 | Out-Null
    $t = @(Get-Content "$d/suricata/fast.log" -ErrorAction SilentlyContinue | Where-Object { $_ -match '\{TCP\} 203\.0\.113\.' } | ForEach-Object { [datetime]::ParseExact($_.Substring(0, 19), 'MM/dd/yyyy-HH:mm:ss', $null) })
    $r['Suricata (60 s)'] = Get-Resultaat $t

    # Zeek 9: navolging van het verwijderde scan.zeek (15 poorten / 5 min)
    docker run --rm -v "${V}/pcap:/p:ro" -v "${V}/regels:/r:ro" -v "${dv}/zeek:/o" -w /o zeek/zeek:latest zeek -C -r "/p/$s.pcap" /r/scan.zeek 2>&1 | Out-Null
    $t = @(Get-Content "$d/zeek/notice.log" -ErrorAction SilentlyContinue | Where-Object { $_ -notmatch '^#' -and $_ -match 'Port_Scan' -and $_ -match '203\.0\.113\.' } | ForEach-Object { [datetimeoffset]::FromUnixTimeSeconds([long][double]($_.Split("`t")[0])).UtcDateTime })
    $r['Zeek (5 min)'] = Get-Resultaat $t

    # SilkLog: pcap -> tcpdump-tekst -> silklog replay met verse lege map
    $txt = "$d/tcpdump.txt"
    docker run --rm -v "${V}/pcap:/p:ro" nicolaka/netshoot tcpdump -tttt -n -r "/p/$s.pcap" 2>$null | Set-Content -Encoding ascii $txt
    & $silk replay $txt "$d/silklog" 2>&1 | Out-Null
    $t = @(Get-Content "$d/silklog/alarmen.log" -ErrorAction SilentlyContinue | Where-Object { $_ -match '203\.0\.113\.' } | ForEach-Object { [datetime]::ParseExact($_.Substring(0, 16), 'yyyy-MM-dd HH:mm', $null) })
    $r['SilkLog (100 d)'] = Get-Resultaat $t

    # vals alarm: alarmen over achtergrondverkeer (198.51.100.x)
    $fp = 0
    $fp += @(Get-ChildItem "$d/Snort3*.txt" | Get-Content | Select-String '198\.51\.100\.').Count
    $fp += @(Get-Content "$d/suricata/fast.log" -ErrorAction SilentlyContinue | Select-String '\{TCP\} 198\.51\.100\.').Count
    $fp += @(Get-Content "$d/zeek/notice.log" -ErrorAction SilentlyContinue | Select-String 'Port_Scan.*198\.51\.100\.').Count
    $fp += @(Get-Content "$d/silklog/alarmen.log" -ErrorAction SilentlyContinue | Select-String '198\.51\.100\.').Count
    $r['Vals alarm'] = $fp
    $rijen += [pscustomobject]$r
}

$tabel = $rijen | Format-Table -AutoSize | Out-String -Width 250
Write-Host $tabel
$tabel | Set-Content (Join-Path $uit 'tabel.txt')
# markdown-versie voor RESULTAAT.md
$kol = @('Scenario') + $tools + @('Vals alarm')
$md = @('| ' + ($kol -join ' | ') + ' |', '|' + ('---|' * $kol.Count))
foreach ($r in $rijen) { $md += '| ' + (($kol | ForEach-Object { $r.$_ }) -join ' | ') + ' |' }
$md | Set-Content (Join-Path $uit 'tabel.md')
Write-Host "tabel ook in $uit\tabel.md"
