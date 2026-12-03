[CmdletBinding()]
param(
    [string] $QtDirectory,
    [string] $LibffiDirectory,
    [string] $DeployDirectory,
    [string] $PlatformToolset = 'v145'
)

$ErrorActionPreference = 'Stop'

if (!$QtDirectory) { $QtDirectory = Join-Path $PSScriptRoot '.deps\Qt\5.15.2\msvc2019_64' }
if (!$LibffiDirectory) { $LibffiDirectory = Join-Path $PSScriptRoot '.deps\libffi' }
$localDeployDirectory = Join-Path $PSScriptRoot 'bin\win-x64'
if (!$DeployDirectory) { $DeployDirectory = $localDeployDirectory }

function Invoke-BuildTool {
    param([string] $Executable, [string[]] $ToolArguments)
    & $Executable @ToolArguments
    if ($LASTEXITCODE -ne 0) {
        throw "$([IO.Path]::GetFileName($Executable)) exited with code $LASTEXITCODE."
    }
}

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$vs) { throw 'Install Visual Studio with the Desktop development with C++ workload and Windows 10 or 11 SDK.' }
$msbuild = Join-Path $vs 'MSBuild\Current\Bin\amd64\MSBuild.exe'
$redistVersion = (Get-Content -LiteralPath (Join-Path $vs 'VC\Auxiliary\Build\Microsoft.VCRedistVersion.default.txt')).Trim()
$redistRoot = Join-Path $vs "VC\Redist\MSVC\$redistVersion\x64"
$crtDirectory = Get-ChildItem -LiteralPath $redistRoot -Directory -Filter 'Microsoft.VC*.CRT' | Select-Object -First 1
if (!$crtDirectory) { throw "The x64 Visual C++ redistributable files are missing from $redistRoot." }

$qtBin = Join-Path $QtDirectory 'bin'
$windeployqt = Join-Path $qtBin 'windeployqt.exe'
$helpGenerator = Join-Path $qtBin 'qhelpgenerator.exe'
if (!(Test-Path -LiteralPath $windeployqt) -or !(Test-Path -LiteralPath $helpGenerator)) {
    throw 'Set QtDirectory to the Qt 5.15 x64 MSVC kit with Qt Help and Qt Win Extras.'
}
if (!(Test-Path -LiteralPath (Join-Path $LibffiDirectory 'lib\ffi.lib'))) {
    throw 'Set LibffiDirectory to the vcpkg libffi installation for x64-windows-static-md.'
}

$QtDirectory = (Resolve-Path -LiteralPath $QtDirectory).Path
$LibffiDirectory = (Resolve-Path -LiteralPath $LibffiDirectory).Path
$DeployDirectory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DeployDirectory)
$previousCl = $env:_CL_
$previousPath = $env:PATH
try {
    # The original C++ files use Windows-1251.
    $env:_CL_ = "$previousCl /source-charset:.1251 /execution-charset:.1251".Trim()
    $env:PATH = "$qtBin;$previousPath"
    Invoke-BuildTool $msbuild @(
        (Join-Path $PSScriptRoot 'vmprotect.sln'),
        '/t:VMProtectSDK;VMProtectCon;VMProtect',
        '/p:Configuration=Ultimate',
        '/p:Platform=x64',
        "/p:PlatformToolset=$PlatformToolset",
        '/p:WindowsTargetPlatformVersion=10.0',
        "/p:VmpQtDir=$QtDirectory",
        "/p:VmpLibffiDir=$LibffiDirectory",
        '/nologo', '/verbosity:minimal', '/nr:false'
    )

    $binDirectory = Join-Path $PSScriptRoot 'bin\64'
    $artifacts = @('Ultimate\VMProtect.exe', 'Ultimate\VMProtectCon.exe', 'Release\VMProtectSDK64.dll')
    $sourceFiles = $artifacts | ForEach-Object { Join-Path $binDirectory $_ }
    New-Item -ItemType Directory -Path $DeployDirectory -Force | Out-Null
    $licenseSource = Join-Path $PSScriptRoot 'core\VMProtectLicense.ini'
    if ($DeployDirectory.TrimEnd('\') -eq $localDeployDirectory -and (Test-Path -LiteralPath $licenseSource -PathType Leaf)) {
        Copy-Item -LiteralPath $licenseSource -Destination $localDeployDirectory -Force
        Write-Output 'Copied VMProtectLicense.ini to bin\win-x64.'
    }

    foreach ($sourceFile in $sourceFiles) {
        $destination = Join-Path $DeployDirectory (Split-Path -Leaf $sourceFile)
        if ($sourceFile -ne $destination) {
            Copy-Item -LiteralPath $sourceFile -Destination $destination -Force
        }
    }

    $crtFiles = (Get-ChildItem -LiteralPath $crtDirectory.FullName -File -Filter '*.dll').FullName
    Copy-Item -LiteralPath $crtFiles -Destination $DeployDirectory -Force
    Invoke-BuildTool $windeployqt @(
        '--release', '--no-compiler-runtime', '--no-translations', '--no-opengl-sw',
        '--dir', $DeployDirectory, (Join-Path $DeployDirectory 'VMProtect.exe')
    )

    $languageDirectory = Join-Path $DeployDirectory 'langs'
    New-Item -ItemType Directory -Path $languageDirectory -Force | Out-Null
    $languageFiles = (Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'langs') -File -Filter '*.lng').FullName
    Copy-Item -LiteralPath $languageFiles -Destination $languageDirectory -Force

    $helpDirectory = Join-Path $DeployDirectory 'Help'
    $helpTemp = Join-Path $PSScriptRoot 'tmp\qt-help'
    New-Item -ItemType Directory -Path $helpDirectory, $helpTemp -Force | Out-Null
    foreach ($language in 'en', 'ru') {
        $helpSource = Join-Path $PSScriptRoot "help\$language"
        $collection = [xml](Get-Content -LiteralPath (Join-Path $helpSource "$language.qhcp") -Raw)
        $helpFiles = $collection.QHelpCollectionProject.docFiles
        $helpFiles.generate.file.input = (Join-Path $helpSource "$language.qhp").Replace('\', '/')
        $helpFiles.generate.file.output = (Join-Path $helpDirectory "$language.qch").Replace('\', '/')
        $helpFiles.register.file = $helpFiles.generate.file.output
        $collectionFile = Join-Path $helpTemp "$language.qhcp"
        $collection.Save($collectionFile)
        Invoke-BuildTool $helpGenerator @($collectionFile, '-o', (Join-Path $helpDirectory "$language.qhc"))
    }

    $libffiNotice = Join-Path $LibffiDirectory 'share\libffi\copyright'
    if (Test-Path -LiteralPath $libffiNotice) {
        Copy-Item -LiteralPath $libffiNotice -Destination (Join-Path $DeployDirectory 'libffi-license.txt') -Force
    }

    Write-Output "Deployment ready at $DeployDirectory"
} finally {
    $env:_CL_ = $previousCl
    $env:PATH = $previousPath
}
