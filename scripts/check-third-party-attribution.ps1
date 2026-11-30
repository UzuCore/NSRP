[CmdletBinding()]
param()

# Preserve the existing native-tool notices and validate the exact runtime
# GUI dependency inventory. The archived legacy GUI is not a build input.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$mbedtls = Join-Path $root 'licenses\mbedtls-Apache-2.0.txt'
$sevenz = Join-Path $root 'licenses\sevenz-rust2-Apache-2.0.txt'
$notice = Join-Path $root 'THIRD_PARTY_NOTICES.md'
$inventoryPath = Join-Path $root 'licenses\runtime-crates.json'
foreach($path in @($mbedtls,$sevenz,$notice,$inventoryPath,
    (Join-Path $root 'licenses\hactool-ISC.txt'),
    (Join-Path $root 'licenses\hacbuild-MIT.txt'),
    (Join-Path $root 'bin\LibHac_LICENSE.txt'))) {
    if(-not(Test-Path -LiteralPath $path -PathType Leaf)){throw "Missing attribution input: $path"}
}
$expectedMbedTLS = 'CFC7749B96F63BD31C3C42B5C471BF756814053E847C10F3EB003417BC523D30'
$actualMbedTLS = (Get-FileHash -LiteralPath $mbedtls -Algorithm SHA256).Hash
if ($actualMbedTLS -cne $expectedMbedTLS) {
    throw "Mbed TLS Apache-2.0 license changed: $actualMbedTLS"
}
$expected7zLicense = '43070E2D4E532684DE521B885F385D0841030EFA2B1A20BAFB76133A5E1379C1'
if ((Get-FileHash -LiteralPath $sevenz -Algorithm SHA256).Hash -cne $expected7zLicense) {
    throw 'Pinned sevenz-rust2 Apache-2.0 license changed'
}
$cargo = [IO.File]::ReadAllText((Join-Path $root 'Cargo.toml'))
$lock = [IO.File]::ReadAllText((Join-Path $root 'Cargo.lock'))
if($cargo -match '(?im)^slint(?:-build|-ui)?\s*=' -or $lock -match '(?im)^name\s*=\s*"(?:slint[^"]*|i-slint[^"]*|femtovg[^"]*)"'){
    throw 'Retired GUI dependency returned'
}
if($cargo -notmatch 'eframe\s*=\s*\{\s*version\s*=\s*"=0\.37\.0"'){throw 'Review changed egui/eframe version'}
if($cargo -notmatch 'sevenz-rust2\s*=\s*\{\s*version\s*=\s*"=0\.25\.0"'){throw 'Review changed sevenz-rust2 version'}
$inventory = [IO.File]::ReadAllText($inventoryPath) | ConvertFrom-Json
if($inventory.schema -ne 1 -or $inventory.target -cne 'x86_64-pc-windows-msvc' -or @($inventory.missing).Count -ne 0){throw 'Runtime license inventory incomplete'}
$expected = @{}
foreach($package in $inventory.packages){
    $key = "$($package.name) v$($package.version)"
    if($expected.ContainsKey($key) -or @($package.notice_sha256).Count -eq 0){throw "Incomplete or duplicate package: $key"}
    $expected[$key]=$package.license
}
Push-Location $root
try {
    $tree=@(& cargo tree --locked --target x86_64-pc-windows-msvc -e normal --prefix none --format '{p}|{l}')
    if($LASTEXITCODE -ne 0){throw 'Cannot verify active runtime license graph'}
} finally {Pop-Location}
$actual=@{}
foreach($line in $tree){
    if($line -match '^([^ ]+ v[^ |]+)\|(.+?)(?: \(\*\))?$'){$actual[$Matches[1]]=$Matches[2]}
}
if($actual.Count -ne $expected.Count){throw 'Runtime dependency count changed; re-review notices'}
foreach($key in $actual.Keys){if(!$expected.ContainsKey($key) -or $actual[$key] -cne $expected[$key]){throw "Runtime license graph changed: $key"}}
$noticeText = [IO.File]::ReadAllText($notice)
foreach ($marker in @('egui / eframe 0.37.0',
    'licenses/hactool-ISC.txt','licenses/hacbuild-MIT.txt',
    'licenses/LibHac-MIT.txt','licenses/mbedtls-Apache-2.0.txt',
    'licenses/sevenz-rust2-Apache-2.0.txt')) {
    if (-not $noticeText.Contains($marker)) {
        throw "Missing third-party notice: $marker"
    }
}

$normalized=$noticeText.Replace("`r`n","`n")
$hasher=[Security.Cryptography.SHA256]::Create()
try{$hash=[BitConverter]::ToString($hasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($normalized))).Replace('-','').ToLowerInvariant()}
finally{$hasher.Dispose()}
if($hash -cne $inventory.notice_sha256){throw 'Reviewed notice document hash changed'}
foreach($package in $inventory.packages){
    foreach($hash in $package.notice_sha256){if(!$noticeText.Contains("Notice $hash")){throw "Missing notice text for $($package.name)"}}
}
Write-Output "[OK] egui/eframe runtime licenses: $($expected.Count) packages, $($inventory.notice_count) notice texts; no retired GUI dependencies"
if(!$inventory.egui_exact_revision_verified){
    if($inventory.egui_release_tag_verified -and $inventory.eframe_exact_revision_verified){
        Write-Output '[OK] egui 0.37.0 release tag and pinned eframe source revision license texts match'
    }else{
        throw 'No release-version provenance for the reviewed GUI licenses'
    }
}
Write-Output '[OK] Existing external tool and sevenz-rust2 notices retained'
