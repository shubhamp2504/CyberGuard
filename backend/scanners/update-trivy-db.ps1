# Refresh the offline Trivy vulnerability database volume used by CyberGuard.
# Scans themselves ALWAYS run with --network none and mount this volume read-only.
param(
    [string]$VolumeName = "cyberguard-trivy-cache",
    [string]$TrivyImage = "aquasec/trivy:0.58.2"
)

docker volume create $VolumeName | Out-Null
docker run --rm -v "${VolumeName}:/root/.cache/trivy" $TrivyImage fs --download-db-only
if ($LASTEXITCODE -ne 0) {
    Write-Error "Failed to download Trivy DB into volume $VolumeName"
    exit 1
}
Write-Host "Trivy offline DB updated cleanly in volume '$VolumeName'."
