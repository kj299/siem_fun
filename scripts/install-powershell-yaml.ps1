# Installs the one PowerShell module the validator needs: for a person, and
# for every job of .github/workflows/validate.yml that runs the validator
# (windows, linux-environment, mutations and windows-powershell-mutations).
# One file, so that the version, the digest and the retries are written once
# however many jobs there are.
#
#   pwsh -NoProfile -File ./scripts/install-powershell-yaml.ps1
#
# The validator parses helper YAML with a real parser instead of regexes.
#
# The package is held to the SHA-256 below, and nothing in it is unpacked, let
# alone run, unless the file is that one. Until 2027-01-02 this was
# `Install-Module` with a version and no digest: a version says which release
# was asked for, not what came, so whoever could replace the file at the
# PowerShell Gallery would have run code in four jobs of every pull request
# and on the machine of everyone who followed the README. The digest was taken
# on 2027-01-02 from a download that had the SHA-512 the Gallery itself
# publishes for this version.
#
# The download is retried, because the Gallery fails transiently: on
# 2026-09-02 the install answered "No match was found for ...
# 'powershell-yaml'" on the same runner image that had installed it three days
# earlier, and that one blip took down the whole job -- validator, unit suite,
# and mutation harness -- on a docs-only PR. The weekly schedule exists to
# surface real drift; it should not be indistinguishable from a bad five
# seconds at the Gallery. Three attempts, short backoff. A genuine failure
# still fails the job with the last error. A file with another digest is not
# asked for again: that is an answer and not a blip.
#
# One version, named here: the newest release is not installed unseen.
# Dependabot does not read the PowerShell Gallery, so to move it, change the
# version and the digest together. The Gallery's page for a version gives its
# SHA-512 and not this number, so download the file, check that one first
# (`Get-FileHash -Algorithm SHA512`), then write down the SHA-256 of the same
# file.
param(
    # The three are for the tests: a file to install in place of the download,
    # the digest it has to have, and the folder modules are installed under.
    [string]$Package = "",
    [string]$Sha256 = "d4602bc7a4a093766520422d53ca8b09acde162286fae11e2ee6c8edfea07810",
    [string]$ModuleRoot = ""
)

$ErrorActionPreference = "Stop"

$name = "powershell-yaml"
$version = "0.4.12"
$url = "https://www.powershellgallery.com/api/v2/package/$name/$version"

if ($ModuleRoot -eq "") {
    # The current user's own folder is the first place PowerShell looks.
    $ModuleRoot = ($env:PSModulePath -split [System.IO.Path]::PathSeparator)[0]
}

$work = Join-Path ([System.IO.Path]::GetTempPath()) ("$name-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $work -Force | Out-Null

try {
    $file = Join-Path $work "package.zip"

    if ($Package -ne "") {
        Copy-Item -LiteralPath $Package -Destination $file
    } else {
        $attempts = 3
        for ($i = 1; $i -le $attempts; $i++) {
            try {
                Invoke-WebRequest -Uri $url -OutFile $file -TimeoutSec 60
                Write-Host "$name $version downloaded on attempt $i"
                break
            } catch {
                Write-Host "Attempt $i of ${attempts} failed: $($_.Exception.Message)"
                if ($i -eq $attempts) { throw }
                Start-Sleep -Seconds (10 * $i)
            }
        }
    }

    $found = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($found -cne $Sha256) {
        throw "the package for $name $version has the SHA-256 $found, not $Sha256. It is not the file this repository was checked with, and nothing in it was unpacked."
    }

    $place = Join-Path $ModuleRoot $name $version
    if (Test-Path -LiteralPath $place) {
        # As `Install-Module -Force` did: this version's folder is written new.
        Remove-Item -LiteralPath $place -Recurse -Force
    }
    New-Item -ItemType Directory -Path $place -Force | Out-Null
    [System.IO.Compression.ZipFile]::ExtractToDirectory($file, $place)
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}

# "Installed but not importable" is a failure, and so is a module that loads
# and does not do the one thing it is for.
Import-Module (Join-Path $place "$name.psd1") -Force
$read = ConvertFrom-Yaml "answer: [1, 2]"
if (@($read.answer).Count -ne 2) {
    throw "$name $version was installed at $place and does not parse YAML."
}
Write-Host "$name $version installed at $place, SHA-256 checked"
