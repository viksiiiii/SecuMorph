param()

$ErrorActionPreference = 'Stop'
$externalRoot = Join-Path $PSScriptRoot 'external'
New-Item -ItemType Directory -Path $externalRoot -Force | Out-Null

$sources = @(
    @{ Name = 'flask-security-audit'; Url = 'https://github.com/hu-herrera/flask-security-audit.git'; Commit = '81a6d1f1bd385d8d0e9b42c9f56bb0c30bdef262' },
    @{ Name = 'vulnerable-python-app'; Url = 'https://github.com/ryanmcmorrowsnyk/vulnerable-python-app.git'; Commit = 'bf9c954b327a5ec872b7fd65642760b3837af531' },
    @{ Name = 'final-flask-holdout2'; Url = 'https://github.com/thomasbeo/WebApplicationSecurityAssessmentLab.git'; Commit = 'c7a274622b17ef47a7a43ffcbd4591171085ddbe' },
    @{ Name = 'vulnctf-owasp-learning-lab'; Url = 'https://github.com/guchchi/VulnCTF-OWASP-Learning-Lab.git'; Commit = '9e143be628073bb263448e7878933df1da6d68fa' }
)

foreach ($source in $sources) {
    $target = Join-Path $externalRoot $source.Name
    if (-not (Test-Path -LiteralPath $target)) {
        git clone $source.Url $target
        if ($LASTEXITCODE -ne 0) { throw "Не удалось скачать $($source.Name)" }
    }
    $currentCommit = (git -C $target rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0) { throw "Каталог $target не является Git-репозиторием" }
    if ($currentCommit -ne $source.Commit) {
        git -C $target checkout --detach $source.Commit
        if ($LASTEXITCODE -ne 0) { throw "Не удалось закрепить $($source.Name) на $($source.Commit)" }
    }
    Write-Output "$($source.Name): $($source.Commit)"
}
