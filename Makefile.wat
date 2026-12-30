# Open Watcom 2.0 / wmake build for the Drv32 OS/2 driver.
# Override paths on the command line, for example:
#   wmake -f makefile.wat OS2TK=D:\OS2TK45 WATCOM=E:\compilers\watcom

!ifndef WATCOM
WATCOM = $(%WATCOM)
!endif
!ifndef OS2TK
OS2TK = E:\OS2TK45
!endif
!ifndef MINIDDK
MINIDDK = $(OS2TK)\miniddk
!endif
!ifndef DDK
DDK = $(OS2TK)\ddk
!endif
!ifndef DRV32
DRV32 = $(OS2TK)\drv32\kit
!endif
!ifndef DRV16
DRV16 = $(OS2TK)\drv16
!endif
!ifndef ACPITK
ACPITK = $(OS2TK)\acpi
!endif
# Message compiler (OS/2 Toolkit bin).  Override if it is not on PATH:
#   wmake -f makefile.wat MKMSGF=E:\OS2TK45\bin\mkmsgf.exe
# DDK and MiniDDK each have mkmsfg.exe under tools (though the date is older)
!ifndef MKMSGF
MKMSGF = $(MINIDDK)\tools\mkmsgf
!endif

MINIDDK_H = $(MINIDDK)\base\h
DDK_H     = $(DDK)\base\h
DRV32_H   = $(DRV32)
OS2TK_H   = $(OS2TK)\h
OS2TK_LIB = $(OS2TK)\lib
ACPITK_H  = $(ACPITK)\h
WATCOM_H  = $(WATCOM)\h;$(WATCOM)\h\os2
DRV32LIB  = $(DRV32)\Drv32.lib
KEELIB    = $(MINIDDK)\base32\lib\kee.lib

# Driver version, set only here.  It goes to the compiler (include\iwm_version.h:
# the "iwm: M1 probe build" and "iwm: fw build" log lines and the Resource
# Manager version) and into the BLDLEVEL description of IWM32.OS2 written by
# tools\bldlevel.cmd, so "bldlevel build\IWM32.OS2" shows the same version.
# Raise IWM_VER_BUILD for every build handed out.  Override for a test build:
#   wmake -f makefile.wat driver IWM_VER_BUILD=134
!ifndef IWM_VER_MAJOR
IWM_VER_MAJOR = 1
!endif
!ifndef IWM_VER_MINOR
IWM_VER_MINOR = 1
!endif
!ifndef IWM_VER_BUILD
IWM_VER_BUILD = 0
!endif
IWM_VERSION = $(IWM_VER_MAJOR).$(IWM_VER_MINOR).$(IWM_VER_BUILD)
IWM_VER_DEFS = -dIWM_VER_MAJOR=$(IWM_VER_MAJOR) -dIWM_VER_MINOR=$(IWM_VER_MINOR) -dIWM_VER_BUILD=$(IWM_VER_BUILD)
# BLDLEVEL vendor and description.  No '#' (wmake comment) and no single quote.
IWM_BLD_VENDOR = Andy Willis
IWM_BLD_DESC = IWM32 Intel Wireless-AC 9560 OS/2 NDIS MAC driver
BLDLEVEL_CMD = tools\bldlevel.cmd

# Ring-3 programs.  IWMFWLD.EXE is part of the driver package and carries the
# driver version (IWM_VERSION).  SSIDCONNECT.EXE keeps its own major.minor
# (CHANGES-SSIDConnect.md); the build field is the driver build, so
# "bldlevel build\SSIDCONNECT.EXE" shows for example 0.17.133.  The
# major.minor here must match SSIDCON_SRC_MAJOR/MINOR in tools\ssidconnect.c;
# the compiler stops with an error when they differ.
SSIDCON_VER_MAJOR = 1
SSIDCON_VER_MINOR = 0
SSIDCON_VERSION = $(SSIDCON_VER_MAJOR).$(SSIDCON_VER_MINOR).$(IWM_VER_BUILD)
SSIDCON_VER_DEFS = -dSSIDCON_VER_MAJOR=$(SSIDCON_VER_MAJOR) -dSSIDCON_VER_MINOR=$(SSIDCON_VER_MINOR)
IWMFWLD_BLD_DESC = IWMFWLD firmware loader for IWM32
SSIDCON_BLD_DESC = SSIDCONNECT GenMAC wireless connect utility
# SSIDCGUI.EXE (PM front end for SSIDCONNECT.EXE).  major.minor must match
# APP_VERSION in tools\ssidcgui.c; the build field is the driver build.
SSIDCGUI_VER_MAJOR = 1
SSIDCGUI_VER_MINOR = 1
SSIDCGUI_VERSION = $(SSIDCGUI_VER_MAJOR).$(SSIDCGUI_VER_MINOR).$(IWM_VER_BUILD)
SSIDCGUI_BLD_DESC = SSIDCGUI PM front end for SSIDCONNECT
# SSIDAUTO.EXE (background auto-connect for saved connections).  major.minor
# must match AUTO_VERSION in tools\ssidauto.c.
SSIDAUTO_VER_MAJOR = 1
SSIDAUTO_VER_MINOR = 0
SSIDAUTO_VERSION = $(SSIDAUTO_VER_MAJOR).$(SSIDAUTO_VER_MINOR).$(IWM_VER_BUILD)
SSIDAUTO_BLD_DESC = SSIDAUTO auto-connect for SSIDCONNECT
# SSIDWGT.DLL (XCenter widget for SSIDAUTO).  The build field is the driver
# build.
SSIDWGT_VER_MAJOR = 1
SSIDWGT_VER_MINOR = 0
SSIDWGT_VERSION = $(SSIDWGT_VER_MAJOR).$(SSIDWGT_VER_MINOR).$(IWM_VER_BUILD)
SSIDWGT_BLD_DESC = SSIDWGT XCenter widget for SSIDAUTO

# Extra compiler defines, e.g. wmake -f makefile.wat driver IWM_DEFS=-dIWM_INIT_SPLIT_GLOBAL=1
!ifndef IWM_DEFS
IWM_DEFS =
!endif
CC = wcc386
LINK = wlink
# Objects and the linker response file go to $(O); linked files (the
# driver, the executables and the driver map) go to $(B).
O = obj
B = build
DRIVER = $(B)\IWM32.OS2
LOADER = $(B)\IWMFWLD.EXE
SSIDCON = $(B)\SSIDCONNECT.EXE
SSIDCGUI = $(B)\SSIDCGUI.EXE
SSIDAUTO = $(B)\SSIDAUTO.EXE
SSIDWGT = $(B)\SSIDWGT.DLL
# lantran.log message file read by NdisInit()/NdisLogMsg(); install it
# beside IWM32.OS2 in \IBMCOM\MACS.
MSGSRC = os2\iwm32.acs
MSGFILE = $(B)\IWM32.MSG
LNKFILE = $(O)\IWM32.lnk
LOADER_LNK = $(O)\IWMFWLD.lnk
SSIDCON_LNK = $(O)\SSIDCON.lnk
SSIDCGUI_LNK = $(O)\SSIDCGUI.lnk
SSIDAUTO_LNK = $(O)\SSIDAUTO.lnk
SSIDWGT_LNK = $(O)\SSIDWGT.lnk

INC_R0 = -i=include -i=os2 -i=$(DRV32_H) -i=$(MINIDDK_H) -i=$(OS2TK_H) &
         -i=$(ACPITK_H) -i=$(DDK_H) -i=$(WATCOM_H)
INC_R3 = -i=include -i=$(OS2TK_H) -i=$(WATCOM_H)

# Do not add -zu: Drv32 interfaces intentionally accept addresses of locals
# through near pointers on the 32-bit stack.
CF_R0 = -q -bt=os2 -zq -wx -6s -zp4 -d__OS2__ -d1 -6 -obilmr -s &
        -zp=1 -zl -ei -zff -zgf -dIWM_RING0 -fi=Dev32lib.h $(INC_R0) &
        $(IWM_VER_DEFS) $(IWM_DEFS)
CF_R3 = -q -bt=os2 -zq -wx -6s -zp4 -d__OS2__ -bm -obilmr -we -ei &
        -zm -ox $(INC_R3) $(IWM_VER_DEFS)
# ssidconnect and its copy of iwm_crypto.c: the same options build-ring3.cmd
# gives wcl386 (wcc386 defaults; no -wx/-we, which the ring-3 build of these
# two files has not been run with).
CF_SC = -q -bt=os2 -zq -d__OS2__ $(INC_R3) $(IWM_VER_DEFS) $(SSIDCON_VER_DEFS)
# ssidcgui: PM program with a worker thread, so -bm (multithreaded runtime).
CF_GUI = -q -bt=os2 -zq -bm -d__OS2__ $(INC_R3) $(IWM_VER_DEFS)
# ssidwgt: XCenter plug-in DLL loaded into the WPS process.  -bd builds for
# a DLL; -s turns stack checking off because the window procedure runs on
# the WPS thread, whose stack the Watcom runtime does not know.  The DLL
# gets its own ssidprof object (r3w_) built with these options.
CF_WGT = -q -bt=os2 -zq -bm -bd -s -d__OS2__ $(INC_R3) $(IWM_VER_DEFS)

R0_OBJS = $(O)\r0_strat.obj $(O)\r0_m1.obj $(O)\r0_rm.obj $(O)\r0_bar.obj $(O)\r0_fw.obj $(O)\r0_ioctl.obj &
          $(O)\r0_d32_ndis.obj $(O)\r0_ndis.obj $(O)\r0_devices.obj $(O)\r0_crc32.obj $(O)\r0_fw_stream.obj $(O)\r0_fw_image.obj &
           $(O)\r0_fw_loader.obj $(O)\r0_transport.obj $(O)\r0_hw.obj $(O)\r0_rings.obj &
           $(O)\r0_rx.obj $(O)\r0_tx.obj $(O)\r0_genmac.obj $(O)\r0_init_fw.obj $(O)\r0_rt_fw.obj $(O)\r0_rt_seq.obj $(O)\r0_scan.obj $(O)\r0_assoc.obj $(O)\r0_sta.obj $(O)\r0_sta_seq.obj $(O)\r0_data.obj &
           $(O)\r0_crypto.obj $(O)\r0_pmf.obj $(O)\r0_supp.obj $(O)\r0_ecc.obj $(O)\r0_sae.obj $(O)\r0_caps.obj $(O)\r0_roam.obj
R3_OBJS = $(O)\r3_iwmfwld.obj $(O)\r3_crc32.obj
SC_OBJS = $(O)\r3_ssidconnect.obj $(O)\r3_crypto.obj
GUI_OBJS = $(O)\r3_ssidcgui.obj $(O)\r3_ssidprof.obj
AUTO_OBJS = $(O)\r3_ssidauto.obj $(O)\r3_ssidprof.obj
WGT_OBJS = $(O)\r3w_ssidwgt.obj $(O)\r3w_ssidprof.obj

all: .SYMBOLIC check ring3 driver
ring3: .SYMBOLIC dirs $(LOADER) $(SSIDCON) $(SSIDCGUI) $(SSIDAUTO) $(SSIDWGT)
ssidcgui: .SYMBOLIC dirs $(SSIDCGUI)
ssidauto: .SYMBOLIC dirs $(SSIDAUTO)
xcwidget: .SYMBOLIC dirs $(SSIDWGT)
driver: .SYMBOLIC check dirs $(DRIVER) $(MSGFILE)
msg: .SYMBOLIC dirs $(MSGFILE)

dirs: .SYMBOLIC
    @if not exist $(O) mkdir $(O)
    @if not exist $(B) mkdir $(B)

check: .SYMBOLIC
!ifeq WATCOM
    @echo WATCOM is not set.
    @%abort
!endif
    @if not exist $(DRV32_H)\Dev32lib.h echo Missing $(DRV32_H)\Dev32lib.h
    @if not exist $(DRV32_H)\Dev32ndis.h echo Missing $(DRV32_H)\Dev32ndis.h
    @if not exist $(DRV32LIB) echo Missing $(DRV32LIB)
    @if not exist $(MINIDDK_H)\strategy.h echo Missing $(MINIDDK_H)\strategy.h
    @if not exist $(KEELIB) echo Missing $(KEELIB)

$(O)\r0_strat.obj: os2\iwm_d32_strat.c os2\iwm_d32.h include\iwm_version.h makefile.wat .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ os2\iwm_d32_strat.c
$(O)\r0_m1.obj: os2\iwm_d32_m1.c os2\iwm_d32.h include\iwm_bar.h .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ os2\iwm_d32_m1.c
$(O)\r0_rm.obj: os2\iwm_d32_rm.c os2\iwm_d32.h include\iwm_version.h makefile.wat .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ os2\iwm_d32_rm.c
$(O)\r0_bar.obj: core\iwm_bar.c include\iwm_bar.h .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_bar.c
$(O)\r0_fw.obj: os2\iwm_d32_fw.c os2\iwm_d32.h include\iwm_fw_loader.h include\iwm_version.h makefile.wat .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ os2\iwm_d32_fw.c
$(O)\r0_ioctl.obj: os2\iwm_os2_ioctl.c .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ os2\iwm_os2_ioctl.c
$(O)\r0_d32_ndis.obj: os2\iwm_d32_ndis.c os2\iwm_d32.h include\iwm_ndis.h .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ os2\iwm_d32_ndis.c
$(O)\r0_ndis.obj: core\iwm_ndis.c include\iwm_ndis.h .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_ndis.c
$(O)\r0_devices.obj: core\iwm_devices.c .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_devices.c
$(O)\r0_crc32.obj: core\iwm_crc32.c .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_crc32.c
$(O)\r0_fw_stream.obj: core\iwm_fw_stream.c .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_fw_stream.c
$(O)\r0_fw_image.obj: core\iwm_fw_image.c .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_fw_image.c
$(O)\r0_fw_loader.obj: core\iwm_fw_loader.c include\iwm_fw_loader.h .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_fw_loader.c
$(O)\r0_transport.obj: core\iwm_transport.c .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_transport.c
$(O)\r0_hw.obj: core\iwm_hw.c .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_hw.c
$(O)\r0_rings.obj: core\iwm_rings.c .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_rings.c
$(O)\r0_rx.obj: core\iwm_rx.c include\iwm_rx.h .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_rx.c
$(O)\r0_tx.obj: core\iwm_tx.c include\iwm_tx.h .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_tx.c
$(O)\r0_genmac.obj: core\iwm_genmac.c .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_genmac.c

$(O)\r0_init_fw.obj: core\iwm_init_fw.c include\iwm_init_fw.h .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_init_fw.c

$(O)\r0_rt_fw.obj: core\iwm_rt_fw.c include\iwm_rt_fw.h .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_rt_fw.c

$(O)\r0_rt_seq.obj: core\iwm_rt_seq.c include\iwm_rt_fw.h .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_rt_seq.c

$(O)\r0_scan.obj: core\iwm_scan.c include\iwm_scan.h .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_scan.c

$(O)\r0_assoc.obj: core\iwm_assoc.c include\iwm_assoc.h .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_assoc.c

$(O)\r0_sta.obj: core\iwm_sta.c include\iwm_sta.h .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_sta.c

$(O)\r0_sta_seq.obj: core\iwm_sta_seq.c include\iwm_sta.h .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_sta_seq.c

$(O)\r0_data.obj: core\iwm_data.c include\iwm_data.h .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_data.c

$(O)\r0_crypto.obj: core\iwm_crypto.c include\iwm_crypto.h .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_crypto.c

$(O)\r0_pmf.obj: core\iwm_pmf.c include\iwm_pmf.h include\iwm_crypto.h .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_pmf.c

$(O)\r0_supp.obj: core\iwm_supp.c include\iwm_supp.h include\iwm_crypto.h .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_supp.c

$(O)\r0_ecc.obj: core\iwm_ecc.c include\iwm_ecc.h .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_ecc.c

$(O)\r0_sae.obj: core\iwm_sae.c include\iwm_sae.h include\iwm_ecc.h include\iwm_crypto.h .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_sae.c

$(O)\r0_caps.obj: core\iwm_caps.c include\iwm_caps.h .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_caps.c

$(O)\r0_roam.obj: core\iwm_roam.c include\iwm_roam.h include\iwm_genmac.h include\iwm_assoc.h .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\iwm_roam.c

$(O)\r3_iwmfwld.obj: tools\iwmfwld.c include\iwm_version.h makefile.wat .AUTODEPEND
    $(CC) $(CF_R3) -fo=$@ tools\iwmfwld.c
$(O)\r3_crc32.obj: core\iwm_crc32.c .AUTODEPEND
    $(CC) $(CF_R3) -fo=$@ core\iwm_crc32.c
$(O)\r3_ssidconnect.obj: tools\ssidconnect.c include\iwm_iwpa_oid.h include\iwm_version.h makefile.wat .AUTODEPEND
    $(CC) $(CF_SC) -fo=$@ tools\ssidconnect.c
$(O)\r3_crypto.obj: core\iwm_crypto.c include\iwm_crypto.h .AUTODEPEND
    $(CC) $(CF_SC) -fo=$@ core\iwm_crypto.c
$(O)\r3_ssidcgui.obj: tools\ssidcgui.c tools\ssidprof.h makefile.wat .AUTODEPEND
    $(CC) $(CF_GUI) -fo=$@ tools\ssidcgui.c
$(O)\r3_ssidprof.obj: tools\ssidprof.c tools\ssidprof.h .AUTODEPEND
    $(CC) $(CF_GUI) -fo=$@ tools\ssidprof.c
$(O)\r3_ssidauto.obj: tools\ssidauto.c tools\ssidprof.h makefile.wat .AUTODEPEND
    $(CC) $(CF_GUI) -fo=$@ tools\ssidauto.c
$(O)\r3w_ssidwgt.obj: tools\ssidwgt.c tools\xcwidget.h tools\ssidprof.h makefile.wat .AUTODEPEND
    $(CC) $(CF_WGT) -fo=$@ tools\ssidwgt.c
$(O)\r3w_ssidprof.obj: tools\ssidprof.c tools\ssidprof.h .AUTODEPEND
    $(CC) $(CF_WGT) -fo=$@ tools\ssidprof.c

# The two programs are linked from response files so that tools\bldlevel.cmd
# can add the BLDLEVEL description, as for IWM32.OS2.
$(LOADER): $(R3_OBJS) $(LOADER_LNK)
    $(LINK) @$(LOADER_LNK)

$(SSIDCON): $(SC_OBJS) $(SSIDCON_LNK)
    $(LINK) @$(SSIDCON_LNK)

$(SSIDCGUI): $(GUI_OBJS) $(SSIDCGUI_LNK)
    $(LINK) @$(SSIDCGUI_LNK)
$(SSIDAUTO): $(AUTO_OBJS) $(SSIDAUTO_LNK)
    $(LINK) @$(SSIDAUTO_LNK)

$(SSIDWGT): $(WGT_OBJS) $(SSIDWGT_LNK)
    $(LINK) @$(SSIDWGT_LNK)

$(LOADER_LNK): makefile.wat $(BLDLEVEL_CMD) $(R3_OBJS)
    @%create $@
    @%append $@ name $(LOADER)
    @%append $@ system os2v2
    @%append $@ option quiet
    $(BLDLEVEL_CMD) $@,$(IWM_BLD_VENDOR),$(IWM_VERSION),$(IWMFWLD_BLD_DESC)
    @for %f in ($(R3_OBJS)) do @%append $@ file %f
    @%append $@ libpath $(OS2TK_LIB)

$(SSIDCON_LNK): makefile.wat $(BLDLEVEL_CMD) $(SC_OBJS)
    @%create $@
    @%append $@ name $(SSIDCON)
    @%append $@ system os2v2
    @%append $@ option quiet
    $(BLDLEVEL_CMD) $@,$(IWM_BLD_VENDOR),$(SSIDCON_VERSION),$(SSIDCON_BLD_DESC)
    @for %f in ($(SC_OBJS)) do @%append $@ file %f
    @%append $@ libpath $(OS2TK_LIB)

$(SSIDCGUI_LNK): makefile.wat $(BLDLEVEL_CMD) $(GUI_OBJS)
    @%create $@
    @%append $@ name $(SSIDCGUI)
    @%append $@ system os2v2_pm
    @%append $@ option quiet
    $(BLDLEVEL_CMD) $@,$(IWM_BLD_VENDOR),$(SSIDCGUI_VERSION),$(SSIDCGUI_BLD_DESC)
    @for %f in ($(GUI_OBJS)) do @%append $@ file %f
    @%append $@ libpath $(OS2TK_LIB)

$(SSIDAUTO_LNK): makefile.wat $(BLDLEVEL_CMD) $(AUTO_OBJS)
    @%create $@
    @%append $@ name $(SSIDAUTO)
    @%append $@ system os2v2
    @%append $@ option quiet
    $(BLDLEVEL_CMD) $@,$(IWM_BLD_VENDOR),$(SSIDAUTO_VERSION),$(SSIDAUTO_BLD_DESC)
    @for %f in ($(AUTO_OBJS)) do @%append $@ file %f
    @%append $@ libpath $(OS2TK_LIB)

# SSIDWGT.DLL: per-process data, XCenter plug-in exports by ordinal.
$(SSIDWGT_LNK): makefile.wat $(BLDLEVEL_CMD) $(WGT_OBJS)
    @%create $@
    @%append $@ name $(SSIDWGT)
    @%append $@ system os2v2_dll initinstance terminstance
    @%append $@ option quiet,manyautodata
    $(BLDLEVEL_CMD) $@,$(IWM_BLD_VENDOR),$(SSIDWGT_VERSION),$(SSIDWGT_BLD_DESC)
    @%append $@ export WgtInitModule.1
    @%append $@ export WgtUnInitModule.2
    @%append $@ export WgtQueryVersion.3
    @for %f in ($(WGT_OBJS)) do @%append $@ file %f
    @%append $@ libpath $(OS2TK_LIB)

$(DRIVER): $(R0_OBJS) $(LNKFILE)
    $(LINK) @$(LNKFILE)

$(MSGFILE): $(MSGSRC)
    $(MKMSGF) $(MSGSRC) $@

$(LNKFILE): makefile.wat $(BLDLEVEL_CMD) $(R0_OBJS)
    @%create $@
    @%append $@ name $(DRIVER)
    @%append $@ format os2 lx physdevice
    @%append $@ option mixed1632,nostub,align=4
    @%append $@ option verbose,caseexact,eliminate,nodefaultlibs
    @%append $@ option quiet,map=$(B)\IWM32.map,internalrelocs
    $(BLDLEVEL_CMD) $@,$(IWM_BLD_VENDOR),$(IWM_VERSION),$(IWM_BLD_DESC)
    @%append $@ segment _TEXT PRELOAD CONFORMING IOPL DYNAMIC
    @%append $@ segment TYPE DATA SHARED
    @%append $@ file $(DRV32LIB)(header)
    @for %f in ($(R0_OBJS)) do @%append $@ file %f
    @%append $@ library $(DRV32LIB)
    @%append $@ library $(KEELIB)
    @%append $@ libpath $(OS2TK_LIB)

paths: .SYMBOLIC
    @echo VERSION = $(IWM_VERSION)
    @echo SSIDCON = $(SSIDCON_VERSION)
    @echo SSIDCGUI = $(SSIDCGUI_VERSION)
    @echo SSIDAUTO = $(SSIDAUTO_VERSION)
    @echo SSIDWGT = $(SSIDWGT_VERSION)
    @echo WATCOM  = $(WATCOM)
    @echo OS2TK   = $(OS2TK)
    @echo MINIDDK = $(MINIDDK)
    @echo DDK     = $(DDK)
    @echo DRV32   = $(DRV32)
    @echo DRV16   = $(DRV16)
    @echo ACPITK  = $(ACPITK)
    @echo MKMSGF  = $(MKMSGF)

clean: .SYMBOLIC
    @if exist $(O)\*.obj del $(O)\*.obj
    @if exist $(LNKFILE) del $(LNKFILE)
    @if exist $(LOADER_LNK) del $(LOADER_LNK)
    @if exist $(SSIDCON_LNK) del $(SSIDCON_LNK)
    @if exist $(SSIDCGUI_LNK) del $(SSIDCGUI_LNK)
    @if exist $(SSIDAUTO_LNK) del $(SSIDAUTO_LNK)
    @if exist $(SSIDWGT_LNK) del $(SSIDWGT_LNK)
    @if exist $(B)\IWM32.map del $(B)\IWM32.map
    @if exist $(DRIVER) del $(DRIVER)
    @if exist $(LOADER) del $(LOADER)
    @if exist $(SSIDCON) del $(SSIDCON)
    @if exist $(SSIDCGUI) del $(SSIDCGUI)
    @if exist $(SSIDAUTO) del $(SSIDAUTO)
    @if exist $(SSIDWGT) del $(SSIDWGT)
    @if exist $(MSGFILE) del $(MSGFILE)
    @if exist *.err del *.err



