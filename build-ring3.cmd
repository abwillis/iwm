@echo off
rem Open Watcom 2.0 ring-3 firmware-loader build.
rem Quick build only: no version numbers are passed and no BLDLEVEL is
rem written, so both programs report build 0.  For versioned programs use
rem   wmake -f makefile.wat ring3
if "%WATCOM%" == "" goto nowatcom
if not exist build mkdir build
wcl386 -q -bt=os2 -i=include -fe=build\iwmfwld.exe tools\iwmfwld.c core\iwm_crc32.c
if errorlevel 1 goto failed
wcl386 -q -bt=os2 -l=os2v2 -i=include -fe=build\ssidconnect.exe tools\ssidconnect.c core\iwm_crypto.c
if errorlevel 1 goto failed
echo Built build\iwmfwld.exe and build\ssidconnect.exe
goto end
:nowatcom
echo WATCOM is not set.
goto end
:failed
echo Build failed.
:end


