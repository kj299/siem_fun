# Installs the one PowerShell module the validator needs, for the CI jobs that
# run the validator: the Windows job, every part of the mutation run and every
# Windows leg of the validator mutations (see
# .github/workflows/validate.yml). One file, so that the version and the
# retries are written once however many jobs there are.
#
#   pwsh -NoProfile -File ./scripts/install-powershell-yaml.ps1
#
# The validator parses helper YAML with a real parser instead of regexes.
#
# Retried, because PSGallery lookups fail transiently: on 2026-09-02 this
# exact line returned "No match was found for ... 'powershell-yaml'" on the
# same runner image that had installed it three days earlier, and that one
# blip took down the whole job -- validator, unit suite, and mutation
# harness -- on a docs-only PR. The weekly schedule exists to surface real
# drift; it should not be indistinguishable from a bad five seconds at
# PSGallery. Three attempts, short backoff. A genuine failure still fails
# the job with the last error, and "installed but not importable" is
# treated as a failure rather than trusting Install-Module's return.
#
# One version, named here: the newest release is not installed unseen.
# Dependabot does not read the PowerShell Gallery, so to move it, change
# the number here and wherever a test says it must match.
$ErrorActionPreference = "Stop"

$attempts = 3
for ($i = 1; $i -le $attempts; $i++) {
    try {
        Install-Module powershell-yaml -RequiredVersion 0.4.12 -Scope CurrentUser -Force -AllowClobber -ErrorAction Stop
        if (Get-Module -ListAvailable -Name powershell-yaml) {
            Write-Host "powershell-yaml installed on attempt $i"
            exit 0
        }
        throw "Install-Module returned but the module is not importable"
    } catch {
        Write-Host "Attempt $i of ${attempts} failed: $($_.Exception.Message)"
        if ($i -eq $attempts) { throw }
        Start-Sleep -Seconds (10 * $i)
    }
}
