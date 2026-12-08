$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$pythonExe = $null
$pythonArgs = @()
$check = 'import sys; sys.exit(0 if sys.version_info >= (3,10) and sys.maxsize > 4294967296 else 1)'

function Test-PythonRuntime($exe, $prefix) {
    # In Windows PowerShell 5.1 native stderr must not abort discovery.
    $oldPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $exe @prefix -c $check 2>$null
        return ($LASTEXITCODE -eq 0)
    } finally { $ErrorActionPreference = $oldPreference }
}

# Prefer an already installed Python runtime. Do not modify existing installs.
$launcher = Get-Command py.exe -ErrorAction SilentlyContinue
if ($launcher) {
    if (Test-PythonRuntime $launcher.Source @('-3')) { $pythonExe = $launcher.Source; $pythonArgs = @('-3') }
}
if (-not $pythonExe) {
    $candidate = Get-Command python.exe -ErrorAction SilentlyContinue
    # Ignore the Windows Store execution alias, which may open the Store instead.
    if ($candidate -and $candidate.Source -notmatch '[\\/]WindowsApps[\\/]') {
        if (Test-PythonRuntime $candidate.Source @()) { $pythonExe = $candidate.Source; $pythonArgs = @() }
    }
}

$privatePython = Join-Path $env:LOCALAPPDATA 'RiftLobby\Python313\python.exe'
if (-not $pythonExe -and (Test-Path -LiteralPath $privatePython)) {
    if (Test-PythonRuntime $privatePython @()) { $pythonExe = $privatePython; $pythonArgs = @() }
}

if (-not $pythonExe) {
    if (-not [Environment]::Is64BitOperatingSystem) { throw 'This launcher needs 64-bit Windows.' }
    $arch = $env:PROCESSOR_ARCHITECTURE
    if ($env:PROCESSOR_ARCHITEW6432) { $arch = $env:PROCESSOR_ARCHITEW6432 }
    $file = if ($arch -eq 'ARM64') { 'python-3.13.9-arm64.exe' } else { 'python-3.13.9-amd64.exe' }
    $url = 'https://www.python.org/ftp/python/3.13.9/' + $file
    $installer = Join-Path $env:TEMP ('RiftLobby-Python-' + [guid]::NewGuid().ToString('N') + '.exe')
    Write-Host 'No compatible Python 3 (64-bit, version 3.10+) found.'
    Write-Host 'Downloading Python 3.13.9 from python.org for the current Windows user...'
    Write-Host 'Internet is required. Existing Python installations and PATH will not be modified.'
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $url -OutFile $installer -UseBasicParsing
        $signature = Get-AuthenticodeSignature -FilePath $installer
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'Python Software Foundation') {
            throw 'The Python installer signature could not be verified; installation was cancelled.'
        }
        $target = Join-Path $env:LOCALAPPDATA 'RiftLobby\Python313'
        Write-Host 'Installing Python for the current user...'
        $arguments = @('/quiet','InstallAllUsers=0',('TargetDir="' + $target + '"'),'PrependPath=0','Include_launcher=0','Include_test=0','Include_pip=1')
        $process = Start-Process -FilePath $installer -ArgumentList $arguments -Wait -PassThru
        if ($process.ExitCode -ne 0) { throw ('Python installer returned error code ' + $process.ExitCode) }
        if (-not (Test-Path -LiteralPath $privatePython)) { throw 'Python was not found after installation.' }
        if (-not (Test-PythonRuntime $privatePython @())) { throw 'The installed Python cannot be started.' }
        $pythonExe = $privatePython
        $pythonArgs = @()
    }
    finally { Remove-Item -LiteralPath $installer -Force -ErrorAction SilentlyContinue }
}

$venvPython = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $venvPython)) {
    Write-Host 'Creating local environment...'
    & $pythonExe @pythonArgs -m venv '.venv'
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the local Python environment.' }
}
$marker = Join-Path $PSScriptRoot '.venv\rift-dependencies-ok'
if (-not (Test-Path -LiteralPath $marker)) {
    Write-Host 'Installing dependencies. Internet is required on the first launch...'
    & $venvPython -m pip install -r 'requirements.txt'
    if ($LASTEXITCODE -ne 0) { throw 'Could not install dependencies. Check internet access and try again.' }
    Set-Content -LiteralPath $marker -Value 'OK'
}
Write-Host 'Starting Rift Lobby...'
& $venvPython 'local_run.py'
if ($LASTEXITCODE -ne 0) { throw ('The local server stopped with error code ' + $LASTEXITCODE) }
