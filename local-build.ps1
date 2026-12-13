$ErrorActionPreference = "Stop"

$ver   = "2.2.2"
$asset = "WinDivert-$ver-A.zip"
$url   = "https://github.com/basil00/WinDivert/releases/download/v$ver/$asset"

# Toolchain (rust-toolchain.toml'u okur)
rustup show

# WinDivert'i assets/ altına aç (zaten varsa atla)
if (-not (Test-Path "assets/WinDivert-$ver-A/x64")) {
    Invoke-WebRequest -Uri $url -OutFile windivert.zip
    Expand-Archive -Path windivert.zip -DestinationPath assets -Force
    Remove-Item windivert.zip
}

# CI'daki kontroller (istersen atlayabilirsin)
cargo fmt --all --check
cargo clippy --workspace --locked
cargo test --workspace --locked

# Asıl build
cargo build --workspace --profile release-dist --locked

# WinDivert runtime'ı exe'nin yanına kopyala
$src = "assets/WinDivert-$ver-A/x64"
$dst = "target/release-dist"
Copy-Item "$src/WinDivert.dll"   $dst -Force
Copy-Item "$src/WinDivert64.sys" $dst -Force

# Smoke test
& "$dst/bosphorus.exe" --version
& "$dst/bosphorus.exe" --check-filters

# dist/ klasörünü hazırla
New-Item -ItemType Directory -Force -Path dist | Out-Null
Copy-Item "$dst/bosphorus.exe" dist/ -Force
Copy-Item "$src/WinDivert.dll" dist/ -Force
Copy-Item "$src/WinDivert64.sys" dist/ -Force

Write-Host "Hazır: $(Resolve-Path dist)"
