/* tools\bldlevel.cmd -- append the BLDLEVEL description to a wlink */
/* response file, so that "bldlevel IWM32.OS2" shows vendor, version, build */
/* date/time and host. */
/* */
/*   bldlevel.cmd file,vendor,major.minor.build,description */
/* */
/*   @#vendor:version#@##1## date time host:asd:::build::fixpack@@description */
/* (date/time padded to 25, host to 10; ASD and fixpack left empty; the build */
/* field is the third part of the version).  The '#' characters are built here */
/* because wmake treats '#' in makefile.wat as the start of a comment. */
parse arg file','vendor','version','desc
file    = strip(file)
vendor  = strip(vendor)
version = strip(version)
desc    = strip(desc)
if file = '' | vendor = '' | version = '' then do
  say 'usage: bldlevel.cmd file,vendor,major.minor.build,description'
  exit 1
end
parse var version major'.'minor'.'build
if major = '' | minor = '' | build = '' then do
  say 'bldlevel.cmd: version "'version'" is not major.minor.build'
  exit 1
end
if pos("'", vendor||version||desc) > 0 then do
  say 'bldlevel.cmd: a single quote cannot appear in the description'
  exit 1
end
host  = value('HOSTNAME',, 'OS2ENVIRONMENT')
stamp = left(date()' 'time(), 25)||left(host, 10)
bl = '@#'vendor':'version'#@##1## 'stamp'::::'build'::@@'desc
if lineout(file, "option description '"bl"'") <> 0 then do
  say 'bldlevel.cmd: cannot write' file
  exit 1
end
call lineout file
say 'BLDLEVEL' bl
exit 0
