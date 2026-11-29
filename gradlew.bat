@rem
@rem Copyright 2015 the original author or authors.
@rem
@rem Licensed under the Apache License, Version 2.0 (the "License");
@rem you may not use this file except in compliance with the License.
@rem You may obtain a copy of the License at
@rem
@rem      https://www.apache.org/licenses/LICENSE-2.0
@rem
@rem Unless required by applicable law or agreed to in writing, software
@rem distributed under the License is distributed on an "AS IS" BASIS,
@rem WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
@rem See the License for the specific language governing permissions and
@rem limitations under the License.
@rem

@if "%DEBUG%"=="" @echo off
@rem ##########################################################################
@rem
@rem  Gradle startup script for Windows
@rem
@rem ##########################################################################

@rem Set local scope for the variables with windows NT shell
if "%OS%"=="Windows_NT" setlocal

set DIRNAME=%~dp0
if "%DIRNAME%"=="" set DIRNAME=.
set APP_BASE_NAME=%~n0
set APP_HOME=%DIRNAME%

@rem Resolve any "." and ".." in APP_HOME to make it shorter.
for %%i in ("%APP_HOME%") do set "APP_HOME=%%~fi"
if "%APP_HOME:~-1%"=="\" set "APP_HOME=%APP_HOME:~0,-1%"

@rem Add default JVM options here. You can also use JAVA_OPTS and GRADLE_OPTS to pass JVM options to this script.
set DEFAULT_JVM_OPTS="-Xmx64m" "-Xms64m"

@rem Find java.exe
if defined JAVA_HOME goto findJavaFromJavaHome

set JAVA_EXE=java.exe
%JAVA_EXE% -version >NUL 2>&1
if %ERRORLEVEL% equ 0 goto execute

echo. 1>&2
echo ERROR: JAVA_HOME is not set and no 'java' command could be found in your PATH. 1>&2
echo. 1>&2
echo Please set the JAVA_HOME variable in your environment to match the 1>&2
echo location of your Java installation. 1>&2

set EXIT_CODE=1
goto failWithCode

:findJavaFromJavaHome
set JAVA_HOME=%JAVA_HOME:"=%
set JAVA_EXE=%JAVA_HOME%/bin/java.exe

if exist "%JAVA_EXE%" goto execute

echo. 1>&2
echo ERROR: JAVA_HOME is set to an invalid directory: %JAVA_HOME% 1>&2
echo. 1>&2
echo Please set the JAVA_HOME variable in your environment to match the 1>&2
echo location of your Java installation. 1>&2

set EXIT_CODE=1
goto failWithCode

:execute
@rem Map non-ASCII workspace paths via a persistent %TEMP% NTFS junction so JDK libjli / Gradle workers work on non-UTF8 Windows codepages.
set "WORK_HOME=%APP_HOME%"
set "PUSHED_JUNCTION=0"
for /f "usebackq delims=" %%J in (`powershell -NoProfile -NonInteractive -Command "$p = $env:APP_HOME.TrimEnd('\'); if ($p -notmatch '[^\x00-\x7F]') { Write-Output $p; exit 0 }; $b = [Text.Encoding]::UTF8.GetBytes($p.ToLowerInvariant()); $h = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)).Replace('-','').Substring(0,8).ToLowerInvariant(); $j = Join-Path ([IO.Path]::GetTempPath()) ('purerun-ws-' + $h); if (Test-Path -LiteralPath $j) { $it = Get-Item -LiteralPath $j -Force; $tg = ($it.Target | Select-Object -First 1); if ($it.LinkType -ne 'Junction' -or [string]::IsNullOrEmpty($tg) -or $tg.TrimEnd('\') -ne $p) { cmd /c rmdir $j >$null 2>&1 } }; if (-not (Test-Path -LiteralPath $j)) { New-Item -ItemType Junction -Path $j -Target $p | Out-Null }; Write-Output $j"`) do set "WORK_HOME=%%J"

if /i not "%WORK_HOME%"=="%APP_HOME%" (
    pushd "%WORK_HOME%"
    set "PUSHED_JUNCTION=1"
)

set "CLASSPATH=%WORK_HOME%\gradle\wrapper\gradle-wrapper.jar"

@rem Forward -Dhttp.proxy* / -Dhttps.proxy* from GRADLE_OPTS to Gradle CLI so the forked Daemon also inherits caller proxy flags when org.gradle.jvmargs is set.
set "FORWARDED_PROXY_ARGS="
if defined GRADLE_OPTS (
    for /f "usebackq delims=" %%P in (`powershell -NoProfile -NonInteractive -Command "$m = [regex]::Matches($env:GRADLE_OPTS, '-Dhttps?\.proxy(?:Host|Port|User|Password|NonProxyHosts)=[^\s\""]+'); if ($m.Count -gt 0) { Write-Output (($m | ForEach-Object { $_.Value }) -join ' ') }"`) do set "FORWARDED_PROXY_ARGS=%%P"
)

@rem Execute Gradle
"%JAVA_EXE%" %DEFAULT_JVM_OPTS% %JAVA_OPTS% %GRADLE_OPTS% "-Dorg.gradle.appname=%APP_BASE_NAME%" -classpath "%CLASSPATH%" org.gradle.wrapper.GradleWrapperMain %FORWARDED_PROXY_ARGS% %*
set EXIT_CODE=%ERRORLEVEL%
if "%PUSHED_JUNCTION%"=="1" popd
if %EXIT_CODE% equ 0 goto mainEnd

:failWithCode
if %EXIT_CODE% equ 0 set EXIT_CODE=1
if not ""=="%GRADLE_EXIT_CONSOLE%" exit %EXIT_CODE%
exit /b %EXIT_CODE%

:mainEnd
if "%OS%"=="Windows_NT" endlocal

:omega