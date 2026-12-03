[CmdletBinding()]
param(
    [ValidateSet('Console', 'Core', 'Test')]
    [string] $Target = 'Console',
    [string] $LibffiDirectory,
    [string] $DeployDirectory,
    [string] $RegionVMSolver,
    [string] $TestEvidenceDirectory,
    [string] $PlatformToolset = 'v145',
    [ValidateSet('Release', 'Debug')]
    [string] $Configuration = 'Release'
)

$ErrorActionPreference = 'Stop'

if ($TestEvidenceDirectory) {
    if ($Target -ne 'Test' -or $Configuration -ne 'Debug') {
        throw '-TestEvidenceDirectory requires -Target Test -Configuration Debug.'
    }
    $TestEvidenceDirectory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($TestEvidenceDirectory)
    if (Test-Path -LiteralPath $TestEvidenceDirectory) {
        throw "Test evidence directory already exists: $TestEvidenceDirectory"
    }
}

if (!$LibffiDirectory) { $LibffiDirectory = Join-Path $PSScriptRoot '.deps\libffi' }
$isDebug = $Configuration -eq 'Debug'
$deploymentFolder = if ($isDebug) { 'bin\win-x64-debug' } else { 'bin\win-x64' }
$localDeployDirectory = Join-Path $PSScriptRoot $deploymentFolder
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
if (!$vs) { throw 'Install Visual Studio with the Desktop development with C++ workload and a Windows SDK.' }
$msbuild = Join-Path $vs 'MSBuild\Current\Bin\amd64\MSBuild.exe'

$ffiLibrary = if ($isDebug) { 'debug\lib\ffi.lib' } else { 'lib\ffi.lib' }
foreach ($file in 'include\ffi.h', $ffiLibrary) {
    if (!(Test-Path -LiteralPath (Join-Path $LibffiDirectory $file) -PathType Leaf)) {
        throw "Missing $file in $LibffiDirectory. Set -LibffiDirectory to the vcpkg libffi:x64-windows-static-md installation."
    }
}
$LibffiDirectory = (Resolve-Path -LiteralPath $LibffiDirectory).Path
$projects = switch ($Target) {
    'Core'    { 'core' }
    'Console' { 'VMProtectCon' }
    'Test'    { 'VMProtectCon', 'unit-tests', 'win_runtime.Tests' }
}
foreach ($project in $projects) {
    Invoke-BuildTool $msbuild @(
        (Join-Path $PSScriptRoot "vcproj\$project.vcxproj"),
        "/p:Configuration=$Configuration", '/p:Platform=x64',
        "/p:PlatformToolset=$PlatformToolset", '/p:WindowsTargetPlatformVersion=10.0',
        "/p:VmpLibffiDir=$LibffiDirectory", '/nologo', '/verbosity:minimal', '/nr:false'
    )
}
if ($Target -eq 'Core') { return }

$binDirectory = Join-Path $PSScriptRoot "bin\64\$Configuration"
$licenseSource = Join-Path $PSScriptRoot 'core\VMProtectLicense.ini'
$hasLocalLicense = Test-Path -LiteralPath $licenseSource -PathType Leaf
if ($isDebug -and $hasLocalLicense) {
    Copy-Item -LiteralPath $licenseSource -Destination $binDirectory -Force
}
if ($Target -eq 'Test') {
    $testArguments = @(
        (Join-Path $PSScriptRoot 'tests\run_tests.py'),
        (Join-Path $binDirectory 'VMProtectCon.exe'),
        (Join-Path $binDirectory 'unit-tests.exe'),
        (Join-Path $binDirectory 'win_runtime.Tests.exe')
    )
    if ($isDebug) {
        $testArguments += @(
            '--regionvm-msbuild', $msbuild,
            '--regionvm-vsdevcmd', (Join-Path $vs 'Common7\Tools\VsDevCmd.bat'),
            '--regionvm-libffi', $LibffiDirectory,
            '--regionvm-toolset', $PlatformToolset
        )
        if ($RegionVMSolver) {
            $testArguments += @('--regionvm-solver', $RegionVMSolver)
        }
    }
    if ($TestEvidenceDirectory) {
        $testArguments += @('--test-evidence-directory', $TestEvidenceDirectory)
    }
    Invoke-BuildTool 'python' $testArguments
    return
}

$DeployDirectory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DeployDirectory)
New-Item -ItemType Directory -Force -Path $DeployDirectory | Out-Null
foreach ($name in 'VMProtectCon.exe', 'VMProtectSDK64.dll') {
    $source = Join-Path $binDirectory $name
    if ($source -ne (Join-Path $DeployDirectory $name)) {
        Copy-Item -LiteralPath $source -Destination $DeployDirectory -Force
    }
}
# Debug builds use the debug CRT installed with the Visual Studio C++ workload.
if (!$isDebug) {
    $redistVersion = (Get-Content -LiteralPath (Join-Path $vs 'VC\Auxiliary\Build\Microsoft.VCRedistVersion.default.txt')).Trim()
    $redistRoot = Join-Path $vs "VC\Redist\MSVC\$redistVersion\x64"
    $crt = Get-ChildItem -LiteralPath $redistRoot -Directory -Filter 'Microsoft.VC*.CRT' | Select-Object -First 1
    if (!$crt) { throw "The x64 Visual C++ redistributable files are missing from $redistRoot." }
    Get-ChildItem -LiteralPath $crt.FullName -File -Filter '*.dll' | Copy-Item -Destination $DeployDirectory -Force
}

$languageDirectory = Join-Path $DeployDirectory 'langs'
New-Item -ItemType Directory -Path $languageDirectory -Force | Out-Null
Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'langs') -File -Filter '*.lng' | Copy-Item -Destination $languageDirectory -Force

if ($DeployDirectory.TrimEnd('\') -eq $localDeployDirectory -and $hasLocalLicense) {
    Copy-Item -LiteralPath $licenseSource -Destination $DeployDirectory -Force
}
$notice = Join-Path $LibffiDirectory 'share\libffi\copyright'
if (Test-Path -LiteralPath $notice) {
    Copy-Item -LiteralPath $notice -Destination (Join-Path $DeployDirectory 'libffi-license.txt') -Force
}
Write-Output "Console deployment ready at $DeployDirectory"
