$ErrorActionPreference = 'Stop'
$securePassword = Read-Host 'Choisissez le mot de passe Web (8 caracteres minimum)' -AsSecureString
$passwordPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePassword)
try {
    $plainPassword = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($passwordPointer)
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($passwordPointer)
}

if ($plainPassword.Length -lt 8) {
    Write-Host 'Le mot de passe doit contenir au moins 8 caracteres.' -ForegroundColor Red
    Read-Host 'Appuyez sur Entree pour fermer'
    exit 1
}

$env:ABRACADABRA_WEB_PASSWORD = $plainPassword
try {
    Start-Process -FilePath (Join-Path $PSScriptRoot 'AbracaDABra.exe') -ArgumentList @(
        '--web-server', '--web-lan', '--web-port', '18082'
    )
} finally {
    Remove-Item Env:ABRACADABRA_WEB_PASSWORD -ErrorAction SilentlyContinue
    $plainPassword = $null
}

Write-Host ''
Write-Host 'Demarrage du serveur Web AbracaDABra...' -ForegroundColor Cyan
$serverReady = $false
for ($attempt = 0; $attempt -lt 90; $attempt++) {
    $client = [Net.Sockets.TcpClient]::new()
    try {
        $client.Connect('127.0.0.1', 18082)
        $serverReady = $true
        break
    } catch {
        Start-Sleep -Seconds 1
    } finally {
        $client.Dispose()
    }
}
if ($serverReady) {
    Start-Process 'http://localhost:18082/'
} else {
    Write-Host 'Le serveur ne repond pas. Verifiez que le port 18082 est libre.' -ForegroundColor Red
}

$addresses = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object {
        $_.IPAddress -notlike '127.*' -and
        $_.IPAddress -notlike '169.254.*' -and
        $_.AddressState -eq 'Preferred'
    } |
    Select-Object -ExpandProperty IPAddress -Unique

Write-Host ''
Write-Host 'Utilisateur : abracadabra' -ForegroundColor Green
Write-Host 'Adresses a ouvrir depuis un autre appareil :' -ForegroundColor Green
foreach ($address in $addresses) {
    Write-Host ('  http://{0}:18082/' -f $address)
}
Write-Host ''
Write-Host 'Si Windows le demande, autorisez AbracaDABra uniquement sur les reseaux prives.'
Write-Host 'Pour un acces depuis Internet, utilisez un VPN prive et ne transferez pas directement le port 18082.'
Read-Host 'Appuyez sur Entree pour fermer cette fenetre'
