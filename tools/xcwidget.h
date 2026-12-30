/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * xcwidget.h - the part of the XCenter plug-in interface that SSIDWGT.DLL
 * uses.  Layouts and values follow XWorkplace include\shared\center.h
 * (XCenter V0.9.13 and later) and include\helpers\comctl.h; do not
 * reorder fields.  Include after os2.h (with INCL_WIN).
 */
#ifndef XCWIDGET_H
#define XCWIDGET_H

typedef struct _XCENTERGLOBALS {
    HAB    hab;
    HWND   hwndFrame,
           hwndClient;
    PVOID  pCountrySettings;
    ULONG  cyInnerClient;
    ULONG  cxMiniIcon;
    LONG   lcol3DDark,
           lcol3DLight;
    ULONG  flDisplayStyle;
    ULONG  ulPosition;
    ULONG  ul3DBorderWidth;
    ULONG  ulBorderSpacing;
    ULONG  ulWidgetSpacing;
    PVOID  pvXTimerSet;                 /* V0.9.9  */
    ULONG  cyWidgetMax;                 /* V0.9.9  */
    LONG   lcolClientBackground;        /* V0.9.13 */
    PVOID  pvSomSelf;                   /* V0.9.13 */
    HWND   hwndTooltip;                 /* V0.9.13 */
} XCENTERGLOBALS, *PXCENTERGLOBALS;
typedef const struct _XCENTERGLOBALS *PCXCENTERGLOBALS;

#define XCS_FLATBUTTONS     0x0001
#define XCS_SUNKBORDERS     0x0002

typedef struct _XCENTERWIDGET *PXCENTERWIDGET;

typedef BOOL APIENTRY CTRSETSETUPSTRING(LHANDLE hSetting, PCSZ pcszNew);
typedef CTRSETSETUPSTRING *PCTRSETSETUPSTRING;

typedef struct _WIDGETSETTINGSDLGDATA {
    HWND                hwndOwner;
    const char         *pcszSetupString;
    const LHANDLE       hSettings;
    PCXCENTERGLOBALS    pGlobals;
    PXCENTERWIDGET      pView;
    PVOID               pUser;
    PCTRSETSETUPSTRING  pctrSetSetupString;
} WIDGETSETTINGSDLGDATA, *PWIDGETSETTINGSDLGDATA;
typedef VOID EXPENTRY WGTSHOWSETTINGSDLG(PWIDGETSETTINGSDLGDATA);
typedef WGTSHOWSETTINGSDLG *PWGTSHOWSETTINGSDLG;

typedef struct _XCENTERWIDGETCLASS {
    const char         *pcszPMClass;
    ULONG               ulExtra;
    const char         *pcszWidgetClass;
    const char         *pcszClassTitle;
    ULONG               ulClassFlags;
    PWGTSHOWSETTINGSDLG pShowSettingsDlg;
} XCENTERWIDGETCLASS, *PXCENTERWIDGETCLASS;
typedef const struct _XCENTERWIDGETCLASS *PCXCENTERWIDGETCLASS;

#define WGTF_SIZEABLE           0x0001
#define WGTF_UNIQUEPERXCENTER   0x0004
#define WGTF_UNIQUEGLOBAL       (0x0008 + 0x0004)
#define WGTF_TOOLTIP            0x0010
#define WGTF_TRAYABLE           0x0200

typedef struct _XCENTERWIDGET {
    HWND                 hwndWidget;
    HAB                  habWidget;
    PFNWP                pfnwpDefWidgetProc;
    PCXCENTERGLOBALS     pGlobals;
    PCXCENTERWIDGETCLASS pWidgetClass;
    PCSZ                 pcszWidgetClass;
    ULONG                ulClassFlags;
    PCSZ                 pcszSetupString;
    BOOL                 fSizeable;
    HWND                 hwndContextMenu;
    PCSZ                 pcszHelpLibrary;
    ULONG                ulHelpPanelID;
    PVOID                pUser;
    PVOID                pvWidgetSetting;
} XCENTERWIDGET;

/* WM_CONTROL from the XCenter client (SHORT1FROMMP(mp1)) */
#define ID_XCENTER_CLIENT       7000
#define ID_XCENTER_TOOLTIP      7001
#define XN_QUERYSIZE            1
#define XN_SETUPCHANGED         2
#define XN_DISPLAYSTYLECHANGED  12

/* messages to the widget's parent (XCenter client or tray widget) */
#define XCM_SETWIDGETSIZE       WM_USER
#define XCM_REFORMAT            (WM_USER + 1)
#define XCM_SAVESETUP           (WM_USER + 2)
#define XFMF_GETWIDGETSIZES     0x0001
#define XFMF_RECALCHEIGHT       0x0004
#define XFMF_REPOSITIONWIDGETS  0x0008

/* XCenter tooltip control (comctl.h) */
#define TTM_FIRST               (WM_USER + 1000)
#define TTM_UPDATETIPTEXT       (TTM_FIRST + 9)
#define TTN_NEEDTEXT            1000
#define TTN_SHOW                1001
#define TTN_POP                 1002
#define TTFMT_PSZ               0x01

typedef struct _TOOLTIPTEXT {
    HWND    hwndTooltip;
    HWND    hwndTool;
    ULONG   ulFormat;
    PSZ     pszText;
    HMODULE hmod;
    ULONG   idResource;
} TOOLTIPTEXT, *PTOOLTIPTEXT;

/* plug-in exports: @1, @2, @3 */
ULONG EXPENTRY WgtInitModule(HAB hab, HMODULE hmodPlugin, HMODULE hmodXFLDR,
                             PCXCENTERWIDGETCLASS *ppaClasses,
                             PSZ pszErrorMsg);
VOID  EXPENTRY WgtUnInitModule(VOID);
VOID  EXPENTRY WgtQueryVersion(PULONG pulMajor, PULONG pulMinor,
                               PULONG pulRevision);

#endif
