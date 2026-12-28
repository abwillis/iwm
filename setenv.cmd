if %environment == 1 goto skip
call e:\compilers\WATCOM\owsetenv.cmd
path=%PATH%;D:\SYS\INSTALL\WARPIN
set beginlibpath=%BEGINLIBPATH%;D:\SYS\INSTALL\WARPIN
set environment=1
:skip