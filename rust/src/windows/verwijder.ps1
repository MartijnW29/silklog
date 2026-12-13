# SilkLog - verwijderen van Windows
# Wordt gestart door 'silklog.exe verwijder' (ook via Apps en onderdelen of verwijder.bat).
# Vraagt zelf om beheerdersrechten.
param([string]$Bron)

$ErrorActionPreference = 'Stop'

function Opruimen-Script {
    if ($PSCommandPath -and $PSCommandPath.StartsWith([IO.Path]::GetTempPath(), [StringComparison]::OrdinalIgnoreCase)) {
        Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue
    }
}

# --- 1. Beheerdersrechten regelen -------------------------------------------
$identiteit = [Security.Principal.WindowsIdentity]::GetCurrent()
$isBeheerder = (New-Object Security.Principal.WindowsPrincipal($identiteit)).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isBeheerder) {
    Write-Host 'SilkLog verwijderen vraagt beheerdersrechten. Klik op "Ja" in het Windows-venster dat nu verschijnt.' -ForegroundColor Yellow
    try {
        Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @(
            '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-Bron', "`"$Bron`"")
    } catch {
        Write-Host ''
        Write-Host 'Verwijderen is niet gestart: er zijn geen beheerdersrechten gegeven.' -ForegroundColor Red
        Read-Host 'Druk op Enter om af te sluiten'
        Opruimen-Script
    }
    exit
}

# --- Vaste paden -------------------------------------------------------------
$programmaMap  = Join-Path $env:ProgramFiles 'SilkLog'
$dataMap       = Join-Path $env:ProgramData 'SilkLog'
$exe           = Join-Path $programmaMap 'silklog.exe'
$bewaarBestand = Join-Path $dataMap 'firewall-instellingen-voor-installatie.json'
$taakNaam      = 'SilkLog'
$appsSleutel   = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\SilkLog'
$snelkoppelingen = @(
    (Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'SilkLog dashboard.lnk'),
    (Join-Path ([Environment]::GetFolderPath('Desktop')) 'SilkLog dashboard.lnk'),
    (Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'SilkLog.lnk')
)

function Stap($tekst) { Write-Host ''; Write-Host "==> $tekst" -ForegroundColor Cyan }
function Klaar($tekst) { Write-Host "    $tekst" -ForegroundColor Green }
function Let($tekst) { Write-Host "    $tekst" -ForegroundColor Yellow }

try {
    Write-Host ''
    Write-Host '  SilkLog verwijderen' -ForegroundColor White
    Write-Host '  ===================' -ForegroundColor White

    # --- 2. Taak en programma stoppen ------------------------------------------
    Stap 'Geplande taak "SilkLog" stoppen en verwijderen'
    if (Get-ScheduledTask -TaskName $taakNaam -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $taakNaam -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $taakNaam -Confirm:$false
        Klaar 'Taak verwijderd.'
    } else {
        Klaar 'Geen taak gevonden.'
    }
    Start-Sleep -Seconds 1   # het menu dat dit script startte sluit zichzelf af
    $draaiend = Get-Process -Name 'silklog' -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and ($_.Path -ieq $exe) }
    if ($draaiend) {
        $draaiend | Stop-Process -Force
        Start-Sleep -Seconds 2
        Klaar 'Draaiende silklog.exe afgesloten.'
    }

    # --- 3. Firewall-instellingen terugzetten ---------------------------------
    Stap 'Firewall-loginstellingen terugzetten'
    if (Test-Path -LiteralPath $bewaarBestand) {
        $oud = Get-Content -LiteralPath $bewaarBestand -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($p in @($oud)) {
            Set-NetFirewallProfile -Profile $p.Name `
                -LogBlocked $p.LogBlocked -LogAllowed $p.LogAllowed `
                -LogFileName $p.LogFileName -LogMaxSizeKilobytes ([uint64]$p.LogMaxSizeKilobytes)
            Klaar "Profiel $($p.Name): teruggezet (geblokkeerd loggen: $($p.LogBlocked), toegestaan loggen: $($p.LogAllowed))."
        }
    } else {
        Let 'Geen bewaarde instellingen gevonden. De firewall-logging blijft zoals hij nu is.'
        Let 'Uitzetten kan in "Windows Defender Firewall met geavanceerde beveiliging" > Eigenschappen > Logboekregistratie.'
    }

    # --- 4. Programma, snelkoppelingen en Apps-vermelding --------------------
    Stap "Programmamap verwijderen: $programmaMap"
    if (Test-Path -LiteralPath $programmaMap) {
        for ($i = 0; $i -lt 10 -and (Test-Path -LiteralPath $programmaMap); $i++) {
            Remove-Item -LiteralPath $programmaMap -Recurse -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $programmaMap) { Start-Sleep -Seconds 1 }
        }
        if (Test-Path -LiteralPath $programmaMap) {
            # nog in gebruik: opruimen zodra alles dicht is
            Start-Process -FilePath 'cmd.exe' -WindowStyle Hidden -ArgumentList "/c ping -n 8 127.0.0.1 >nul & rmdir /s /q `"$programmaMap`""
            Let 'Nog in gebruik; de map wordt over een paar seconden opgeruimd.'
        } else {
            Klaar 'Verwijderd.'
        }
    } else {
        Klaar 'Was al weg.'
    }

    Stap 'Snelkoppelingen en vermelding in Apps verwijderen'
    foreach ($lnk in $snelkoppelingen) {
        if (Test-Path -LiteralPath $lnk) { Remove-Item -LiteralPath $lnk -Force }
    }
    if (Test-Path -LiteralPath $appsSleutel) { Remove-Item -LiteralPath $appsSleutel -Recurse -Force }
    Klaar 'Klaar.'

    # --- 5. Gegevens: vragen -------------------------------------------------
    Write-Host ''
    if (Test-Path -LiteralPath $dataMap) {
        Write-Host "  In $dataMap staan het geheugen, de Obsidian-vault en alarmen.log." -ForegroundColor White
        Write-Host '  Als je ze bewaart, gaat SilkLog bij een nieuwe installatie verder waar het was.'
        $antwoord = Read-Host '  Wil je deze gegevens ook verwijderen? (j/N)'
        if ($antwoord -match '^\s*(j|ja|y|yes)\s*$') {
            # Gewone gebruikers mogen in vault\.obsidian schrijven en kunnen daar een
            # koppeling (junction) neerzetten. Remove-Item -Recurse van Windows PowerShell 5.1
            # kan zo'n koppeling volgen; rmdir /s haalt alleen de koppeling zelf weg.
            $r = & (Join-Path $env:SystemRoot 'System32\cmd.exe') /d /c "rmdir /s /q `"$dataMap`"" 2>&1
            if (Test-Path -LiteralPath $dataMap) { throw "Gegevensmap kon niet helemaal worden verwijderd: $r" }
            Klaar 'Gegevens verwijderd.'
        } else {
            Klaar "Gegevens bewaard in $dataMap"
        }
    }

    Write-Host ''
    Write-Host '  SilkLog is verwijderd.' -ForegroundColor Green
    Write-Host ''
} catch {
    Write-Host ''
    Write-Host '  Er ging iets mis tijdens het verwijderen:' -ForegroundColor Red
    Write-Host "  $($_.Exception.Message)" -ForegroundColor Red
    Write-Host ''
    Write-Host '  Je kunt het verwijderen gewoon opnieuw starten.' -ForegroundColor Yellow
    Write-Host ''
}

Read-Host 'Druk op Enter om af te sluiten'
Opruimen-Script
