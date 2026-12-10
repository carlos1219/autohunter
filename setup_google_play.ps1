# Configura la descarga automática de apps desde Google Play (fuente oficial) para AutoHunter.
# Lo ejecutas TÚ: tus credenciales nunca pasan por Claude ni se guardan en el repo.
#
# Antes de ejecutarlo:
#   1. Usa preferiblemente una cuenta de Google SECUNDARIA (la descarga automatizada puede hacer que Google la marque).
#   2. Abre https://accounts.google.com/EmbeddedSetup en Chrome, F12 → pestaña Network, e inicia sesión.
#   3. En la última petición a accounts.google.com → Cookies → copia el valor de `oauth_token` (empieza por oauth2_4/).
#      Es de un solo uso: este script lo canjea por un "AAS token" de larga duración.
#
# Resultado: ~/.config/apkeep/apkeep.ini dentro de WSL (permisos 600). Para revocar: borra ese fichero
# y cierra la sesión del dispositivo en https://myaccount.google.com/device-activity

$email = Read-Host "Email de la cuenta de Google"
$sec   = Read-Host "oauth_token (oauth2_4/...)" -AsSecureString
$oauth = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))

Write-Host "Canjeando el token con apkeep (WSL)..."
$out = wsl -d Ubuntu -- bash -lc "~/bin/apkeep -e '$email' --oauth-token '$oauth' 2>&1"
$oauth = $null
$aas = ($out | Select-String -Pattern "aas_et/[A-Za-z0-9_\-\.=/+]+" -AllMatches).Matches | Select-Object -First 1
if (-not $aas) {
    Write-Host "No se obtuvo el AAS token. Salida de apkeep:" -ForegroundColor Red
    $out | Select-Object -Last 5
    exit 1
}
$ini = "[google]`nemail = $email`naas_token = $($aas.Value)`n"
$ini | wsl -d Ubuntu -- bash -lc "mkdir -p ~/.config/apkeep && umask 077 && cat > ~/.config/apkeep/apkeep.ini"
Write-Host "Listo: ~/.config/apkeep/apkeep.ini creado. Probando una descarga pequeña..." -ForegroundColor Green
wsl -d Ubuntu -- bash -lc "mkdir -p /tmp/apktest && ~/bin/apkeep -a com.google.android.calculator -d google-play -i ~/.config/apkeep/apkeep.ini /tmp/apktest 2>&1 | tail -2; ls -la /tmp/apktest; rm -rf /tmp/apktest"
Write-Host "AutoHunter descargará las apps en scope en la próxima ronda (máx. 1 vez/semana por app)."
