@ECHO OFF
echo version.bat: generating build number...

SET version_h=%1core\version.h

SET major=1
SET minor=0
SET patch=0
SET build=0

IF "%bamboo_VMP_MAJOR%" neq "" SET major=%bamboo_VMP_MAJOR%
IF "%bamboo_VMP_MINOR%" neq "" SET minor=%bamboo_VMP_MINOR%
IF "%bamboo_VMP_SUBMINOR%" neq "" SET patch=%bamboo_VMP_SUBMINOR%
IF "%bamboo_buildNumber%" neq "" SET build=%bamboo_buildNumber%

SET has_major=
SET has_minor=
SET has_patch=
SET has_build=
 
if EXIST %version_h% (
 for /f "tokens=1-3 delims= " %%A in (%version_h%) do (
 	IF "%%B"=="VER_MAJOR" (
 		SET has_major=%%C
 	)
 	IF "%%B"=="VER_MINOR" (
 		SET has_minor=%%C
 	)
 	IF "%%B"=="VER_PATCH" (
 		SET has_patch=%%C
 	)
 	IF "%%B"=="VER_BUILD" (
 		SET has_build=%%C
 	)
 )
)

if "%major%.%minor%.%patch%.%build%" neq "%has_major%.%has_minor%.%has_patch%.%has_build%" (
 ECHO  version.bat: build number incremented to %major%.%minor%.%patch%.%build% at %version_h%
 ECHO #define VER_MAJOR %major% > %version_h%
 ECHO #define VER_MINOR %minor% >> %version_h%
 ECHO #define VER_PATCH %patch% >> %version_h%
 ECHO #define VER_BUILD %build% >> %version_h%
 ECHO #define VER_FILE "%major%.%minor%.%patch%.%build%" >> %version_h%
 ECHO #define VER_PRODUCT "%major%.%minor%.%patch%" >> %version_h%
) else (
 ECHO  version.bat: build number at %version_h% = %major%.%minor%.%patch%.%build% is up to date
)
