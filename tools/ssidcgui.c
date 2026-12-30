/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ssidcgui.c - Presentation Manager front end for SSIDCONNECT.EXE.
 *
 * The GUI does not talk to the driver.  Every action runs SSIDCONNECT.EXE
 * (/SCAN, /STATUS, connect, /DISC, /RADIO) with stdout and stderr
 * redirected to a private named pipe, shows the output in the Log page,
 * and parses the /SCAN table and the /STATUS "Key: value" lines.
 *
 * Build (Open Watcom, multithreaded PM program):
 *   wmake -f makefile.wat ssidcgui      (or: ring3, all)
 * or, without BLDLEVEL:
 *   wcl386 -q -bt=os2 -bm -l=os2v2_pm -fe=build\ssidcgui.exe tools\ssidcgui.c
 *
 * SSIDCONNECT.EXE is looked up in this order: the "Program" setting if it
 * contains a path, the directory of SSIDCGUI.EXE, the current directory,
 * then PATH.
 */

#define INCL_WIN
#define INCL_GPI
#define INCL_DOS
#define INCL_DOSERRORS
#include <os2.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <process.h>
#include "ssidprof.h"                  /* 1.1: shared with SSIDAUTO */

#define APP_NAME     "SSIDConnectGUI"
#define APP_TITLE    "SSIDConnect GUI"
#define APP_VERSION  "1.1"
#define CLIENT_CLASS "SSIDCGuiClient"

/* ---- colours (RGB, used with an LCOLF_RGB colour table) ---- */
#define C_BG        0x00101C38UL
#define C_PANEL     0x00182C58UL
#define C_PANEL2    0x00203A70UL
#define C_SIDEBAR   0x000C1630UL
#define C_TEXT      0x00E4ECF6UL
#define C_DIM       0x0090A4C0UL
#define C_ACCENT    0x0040B8FFUL
#define C_GOOD      0x0040E070UL
#define C_BAD       0x00FF6060UL
#define C_WARN      0x00FFC040UL
#define C_SEL       0x002064C8UL
#define C_ENTRY_BG  0x000A1428UL
#define C_BUTTON    0x00284C80UL
#define C_BAR_OFF   0x00304060UL

/* ---- pages ---- */
#define PG_ALL     (-1)
#define PG_NET     0
#define PG_STATUS  1
#define PG_LOG     2
#define PG_SET     3
#define PG_COUNT   4

/* ---- control ids ---- */
#define ID_NAV0          200          /* 200..203 */
#define ID_BTN_STOP      190
#define ID_LIST          100
#define ID_BTN_SCAN      101
#define ID_BTN_CACHE     102
#define ID_BTN_CONNECT   103
#define ID_BTN_DISC      104
#define ID_BTN_RADIOON   105
#define ID_BTN_RADIOOFF  106
#define ID_ST_SSID       110
#define ID_E_SSID        111
#define ID_ST_SEC        112
#define ID_CB_SEC        113
#define ID_ST_PASS       114
#define ID_E_PASS        115
#define ID_CK_LOCK       116
#define ID_CK_SD         117
#define ID_ST_CDHCP      118
#define ID_CB_CDHCP      119
#define ID_BTN_REFRESH   120
#define ID_ST_IP         122
#define ID_E_IP          123
#define ID_ST_MASK       124
#define ID_E_MASK        125
#define ID_ST_GW         126
#define ID_E_GW          127
#define ID_ST_DNS        128
#define ID_E_DNS         129
#define ID_MLE           130
#define ID_BTN_CLEAR     131
#define ID_ST_PROG       140
#define ID_E_PROG        141
#define ID_ST_IFACE      142
#define ID_E_IFACE       143
#define ID_ST_DEV        144
#define ID_E_DEV         145
#define ID_ST_TIMEOUT    146
#define ID_E_TIMEOUT     147
#define ID_ST_DHCP       148
#define ID_CB_DHCP       149
#define ID_ST_AUTO       150
#define ID_E_AUTO        151
#define ID_BTN_SAVE      152
#define ID_BTN_VER       153
#define ID_BTN_FONT      154
#define ID_LOGMENU       160
#define ID_LOG_COPY      161
#define ID_LOG_SELALL    162
#define ID_LOG_CLEAR     163
#define ID_CK_SHOWPW     170          /* 0.7 */
#define ID_ST_SAVED      171
#define ID_CB_SAVED      172
#define ID_BTN_PSAVE     173
#define ID_BTN_PDEL      174
#define ID_BTN_PCONN     175
#define ID_E_PASSV       176          /* 0.8: spare password field */
#define ID_CK_PAUTO      177          /* 1.1: auto-connect, per network */
#define ID_ST_PRIO       178
#define ID_E_PRIO        179
#define ID_CK_AUTOCONN   180          /* 1.1: Settings, master switch */
#define ID_ST_AINT       181
#define ID_E_AINT        182

#define TIMER_STATUS     1

#define WM_JOBTEXT  (WM_USER + 1)   /* mp1 = malloc'd text            */
#define WM_FONTDROP (WM_USER + 11)  /* mp1 = malloc'd "pt.Face" string */
#define WM_JOBDONE  (WM_USER + 2)   /* mp1 = JOB *                    */

/* ---- security choices in the connect form ---- */
#define SEC_OPEN      0
#define SEC_IWPA2     1
#define SEC_IWPA3     2
#define SEC_SUPP_AUTO 3
static const char *sec_names[] = {
    "Open (no encryption)",
    "WPA2-Personal (driver, /IWPA)",
    "WPA3-Personal SAE (driver, /IWPA)",
    "WPA/WPA2/WPA3 (WPA_SUPPLICANT)"
};
static const char *dhcp_names[] = { "auto", "dhclient", "dhcpstrt", "none" };
/* 0.4: per-connection DHCP choice on the Networks page.  Entry 0 uses the
 * Settings page launcher; its text is rewritten to show which one.
 * 0.5: "none" is replaced by "Static", which enables the IP address and
 * netmask fields and sends /IP and /NETMASK (SSIDCONNECT 0.20 or later).
 * 0.6: also Gateway and DNS (/GATEWAY, /NAMESERVER; SSIDCONNECT 0.21). */
#define CDHCP_STATIC 3
static const char *cdhcp_names[] = { "Default", "dhcpstrt", "dhclient",
                                     "Static" };

/* ---- jobs ---- */
enum job_kind {
    JOB_SCAN, JOB_CACHE, JOB_STATUS, JOB_CONNECT, JOB_DISC,
    JOB_RADIO_ON, JOB_RADIO_OFF, JOB_VERSION
};

typedef struct JOB {
    int           kind;
    char          args[1024];      /* real command line (may hold a key) */
    char          shown[1024];     /* command line for the log (masked)  */
    char          exe[CCHMAXPATH];
    char         *out;             /* captured stdout + stderr            */
    unsigned long out_len;
    unsigned long out_cap;
    long          rc;              /* SSIDCONNECT exit code, -1 = failed */
    APIRET        sys_rc;          /* OS/2 error if it could not run     */
    volatile PID  pid;
    HWND          notify;
} JOB;

#define QUEUE_MAX 8
static JOB  *g_queue[QUEUE_MAX];
static int   g_queued;
static JOB  *g_running;

/* ---- scan results ---- */
typedef struct NET {
    char          ssid[40];
    char          bssid[18];
    unsigned long channel;
    long          rssi;
    unsigned long freq;
    int           secured;
} NET;
#define NET_MAX 128
static NET g_nets[NET_MAX];
static int g_nnets;

/* ---- status results ---- */
typedef struct KV { char k[32]; char v[200]; } KV;
#define KV_MAX 40
static KV  g_kv[KV_MAX];
static int g_nkv;
static int g_have_status;

/* ---- settings ---- */
static char          g_prog[CCHMAXPATH] = "ssidconnect.exe";
static char          g_iface[16]        = "lan1";
static char          g_dev[64]          = "\\DEV\\WRND32$";
static unsigned long g_timeout          = 30;
static int           g_dhcp             = 0;
static unsigned long g_auto             = 0;   /* seconds, 0 = off */
static int           g_last_sec         = SEC_IWPA2;
static int           g_sd               = 0;

/* ---- window state ---- */
static HAB   g_hab;
static HWND  g_frame, g_client;
static int   g_page = PG_NET;
static char  g_msg[256] = "Ready.";
static ULONG g_msg_clr  = C_TEXT;
static char  g_sel_bssid[18];
static LONG  g_W, g_H;

typedef struct CTL { USHORT id; int page; HWND hwnd; } CTL;
#define CTL_MAX 64
static CTL g_ctl[CTL_MAX];
static int g_nctl;

/* ---- fonts ----
 * 0.2: every size is derived from the measured font instead of fixed pixel
 * values.  The UI font is the desktop's PM_SystemFonts -> DefaultFont
 * (the same font PM uses for dialogs and presentation spaces), or
 * 9.WarpSans when that is not set.  An unset DefaultFont otherwise leaves
 * WinBeginPaint presentation spaces on System Proportional, whose size
 * depends on the screen resolution; 0.1 drew with that font while the
 * controls used 9.WarpSans, so painted text and controls did not match.
 * Bitmap (image) fonts exist only for particular point sizes at the
 * device's font resolution (96 or 120 dpi), so the image font is chosen
 * by matching the nominal point size and the device resolution; an
 * outline font sized for that resolution is the fallback. */
#define FONT_UI     1L
#define FONT_TITLE  2L
typedef struct UIFONT {
    FATTRS fat;
    SIZEF  box;          /* used when the font is an outline font */
    int    outline;
    LONG   height;       /* lMaxBaselineExt + lExternalLeading     */
    LONG   desc;         /* lMaxDescender                          */
} UIFONT;
static UIFONT g_fui, g_ftitle;
static char   g_font_pp[80] = "9.WarpSans";

/* 0.3: a font dropped from the Font Palette on any control (or on the
 * window background) becomes the font of the whole window: it is applied
 * to every control, the layout is measured again, and it is saved in
 * OS2.INI as SSIDConnectGUI -> Font.  0.2 measured the layout once, so a
 * dropped font changed only that control's text and the control kept its
 * old size.  Controls are subclassed to see WM_PRESPARAMCHANGED; the Log
 * page MLE is not, so it can keep its own (monospaced) font. */
typedef struct SUBC { HWND hwnd; PFNWP old; } SUBC;
#define SUBC_MAX 96
static SUBC g_subc[SUBC_MAX];
static int  g_nsubc;
static int  g_applying_font;            /* our own WinSetPresParam calls */
/* 0.4: Log page font.  Default: a monospaced face at the UI point size;
 * a Font Palette drop on the log changes only the log and is saved as
 * SSIDConnectGUI -> LogFont. */
static char g_logfont_pp[80];
static HWND g_logmenu;
static void ini_get(const char *key, char *buf, ULONG cap);
static void ini_put(const char *key, const char *val);

/* layout values shared by WM_SIZE and WM_PAINT; all derived from fonts */
static LONG M_line;      /* one text line                          */
static LONG M_ctl;       /* control height (entry, button)          */
static LONG M_gap;       /* spacing                                 */
static LONG M_sidebar;   /* sidebar width                           */
static LONG M_status;    /* status bar height                       */
static LONG M_header;    /* page header height                      */
static LONG M_panel;     /* networks page bottom panel height       */
static LONG M_form_lbl;  /* connect form label width                */
static LONG M_set_lbl;   /* settings label width                    */
static LONG M_sum_key;   /* status summary key width                */
static LONG L_x0, L_x1, L_yb, L_yt, L_list_top, L_mid, L_panel_top;

/* ======================================================================
 * small helpers
 * ====================================================================== */

static void set_msg(const char *text, ULONG clr)
{
    strncpy(g_msg, text, sizeof(g_msg) - 1);
    g_msg[sizeof(g_msg) - 1] = 0;
    g_msg_clr = clr;
    if (g_client)
        WinInvalidateRect(g_client, NULL, FALSE);
}

static HWND ctl(USHORT id)
{
    return WinWindowFromID(g_client, id);
}

static void get_text(USHORT id, char *buf, LONG cap)
{
    buf[0] = 0;
    WinQueryWindowText(ctl(id), cap, buf);
}

static void trim(char *s)
{
    char *p = s;
    size_t n;
    while (*p == ' ' || *p == '\t')
        ++p;
    if (p != s)
        memmove(s, p, strlen(p) + 1);
    n = strlen(s);
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\t' ||
                 s[n - 1] == '\r' || s[n - 1] == '\n'))
        s[--n] = 0;
}

static void pres_colors(HWND h, ULONG fg, ULONG bg)
{
    WinSetPresParam(h, PP_FONTNAMESIZE, strlen(g_font_pp) + 1,
                    (PVOID)g_font_pp);
    WinSetPresParam(h, PP_FOREGROUNDCOLOR, sizeof(ULONG), &fg);
    WinSetPresParam(h, PP_BACKGROUNDCOLOR, sizeof(ULONG), &bg);
}

static PFNWP subc_old(HWND hwnd)
{
    int i;
    for (i = 0; i < g_nsubc; ++i)
        if (g_subc[i].hwnd == hwnd)
            return g_subc[i].old;
    return NULL;
}

/* Font Palette drop on a control: hand the font string to the client. */
static MRESULT EXPENTRY subc_proc(HWND hwnd, ULONG msg, MPARAM mp1,
                                  MPARAM mp2)
{
    PFNWP old = subc_old(hwnd);
    int   is_log = WinQueryWindowUShort(hwnd, QWS_ID) == ID_MLE &&
                   WinQueryWindow(hwnd, QW_PARENT) == g_client;

    if (is_log && msg == WM_CONTEXTMENU) {
        /* 0.4: right-click menu on the log: Copy, Select all, Clear */
        POINTL pt;
        RECTL  rc;
        IPT    a, b;
        /* 0.8: position the menu in desktop coordinates at the pointer.
         * The mp1 position was not usable for the MLE (the menu appeared
         * away from the mouse).  If the pointer is outside the log (menu
         * opened from the keyboard), use the log's top-left corner. */
        WinQueryPointerPos(HWND_DESKTOP, &pt);
        WinQueryWindowRect(hwnd, &rc);
        WinMapWindowPoints(hwnd, HWND_DESKTOP, (PPOINTL)&rc, 2);
        if (pt.x < rc.xLeft || pt.x >= rc.xRight ||
            pt.y < rc.yBottom || pt.y >= rc.yTop) {
            pt.x = rc.xLeft + M_gap * 2;
            pt.y = rc.yTop - M_gap * 2;
        }
        a = LONGFROMMR(WinSendMsg(hwnd, MLM_QUERYSEL,
                                  MPFROMSHORT(MLFQS_MINSEL), 0));
        b = LONGFROMMR(WinSendMsg(hwnd, MLM_QUERYSEL,
                                  MPFROMSHORT(MLFQS_MAXSEL), 0));
        WinSendMsg(g_logmenu, MM_SETITEMATTR,
                   MPFROM2SHORT(ID_LOG_COPY, TRUE),
                   MPFROM2SHORT(MIA_DISABLED, a == b ? MIA_DISABLED : 0));
        WinPopupMenu(HWND_DESKTOP, g_client, g_logmenu, pt.x, pt.y,
                     ID_LOG_COPY,
                     PU_HCONSTRAIN | PU_VCONSTRAIN | PU_KEYBOARD |
                     PU_MOUSEBUTTON1 | PU_MOUSEBUTTON2);
        return (MRESULT)TRUE;
    }

    if (is_log && msg == WM_PRESPARAMCHANGED && !g_applying_font &&
        LONGFROMMP(mp1) == PP_FONTNAMESIZE) {
        char  buf[80];
        ULONG found = 0;
        if (WinQueryPresParam(hwnd, PP_FONTNAMESIZE, 0, &found,
                              sizeof(buf), buf, QPF_NOINHERIT) > 0) {
            buf[sizeof(buf) - 1] = 0;
            strcpy(g_logfont_pp, buf);
            ini_put("LogFont", g_logfont_pp);
        }
    } else if (msg == WM_PRESPARAMCHANGED && !g_applying_font &&
        LONGFROMMP(mp1) == PP_FONTNAMESIZE) {
        char  buf[80];
        ULONG found = 0;
        if (WinQueryPresParam(hwnd, PP_FONTNAMESIZE, 0, &found,
                              sizeof(buf), buf, QPF_NOINHERIT) > 0) {
            char *copy;
            buf[sizeof(buf) - 1] = 0;
            copy = strdup(buf);
            if (copy && !WinPostMsg(g_client, WM_FONTDROP, MPFROMP(copy), 0))
                free(copy);
        }
    }
    return old ? old(hwnd, msg, mp1, mp2) :
                 WinDefWindowProc(hwnd, msg, mp1, mp2);
}

static void subclass(HWND h)
{
    PFNWP old;
    if (!h || g_nsubc >= SUBC_MAX)
        return;
    /* record first: messages can arrive as soon as the subclass is set */
    g_subc[g_nsubc].hwnd = h;
    g_subc[g_nsubc].old = NULL;
    ++g_nsubc;
    old = WinSubclassWindow(h, subc_proc);
    if (old)
        g_subc[g_nsubc - 1].old = old;
    else
        --g_nsubc;
}

static HWND mk(PCSZ cls, PCSZ text, ULONG style, USHORT id, int page,
               ULONG fg, ULONG bg)
{
    /* 0.8: the 4.5 toolkit declares these PSZ, not PCSZ (E1179) */
    HWND h = WinCreateWindow(g_client, (PSZ)cls, (PSZ)text,
                             style | WS_VISIBLE,
                             0, 0, 10, 10,
                             g_client, HWND_TOP, id, NULL, NULL);
    if (h && g_nctl < CTL_MAX) {
        g_ctl[g_nctl].id = id;
        g_ctl[g_nctl].page = page;
        g_ctl[g_nctl].hwnd = h;
        ++g_nctl;
    }
    if (h)
        pres_colors(h, fg, bg);
    if (h)
        subclass(h);
    return h;
}

static HWND mk_button(PCSZ text, USHORT id, int page)
{
    return mk(WC_BUTTON, text, BS_PUSHBUTTON | BS_NOPOINTERFOCUS, id, page,
              C_TEXT, C_BUTTON);
}

static HWND mk_label(PCSZ text, USHORT id, int page)
{
    return mk(WC_STATIC, text, SS_TEXT | DT_LEFT | DT_VCENTER, id, page,
              C_DIM, C_PANEL);
}

static HWND mk_entry(USHORT id, int page, SHORT limit, ULONG extra)
{
    HWND h = mk(WC_ENTRYFIELD, "", ES_MARGIN | ES_AUTOSCROLL | extra, id,
                page, C_TEXT, C_ENTRY_BG);
    if (h)
        WinSendMsg(h, EM_SETTEXTLIMIT, MPFROMSHORT(limit), 0);
    return h;
}

static HWND mk_combo(USHORT id, int page, const char **items, int n)
{
    int i;
    /* 0.4: the combo box window covers the whole drop-down height and
     * paints its own background there; use the panel colour so the closed
     * combo does not leave a dark box below the entry (0.3). */
    HWND h = mk(WC_COMBOBOX, "", CBS_DROPDOWNLIST, id, page, C_TEXT,
                C_PANEL);
    for (i = 0; h && i < n; ++i)
        WinSendMsg(h, LM_INSERTITEM, MPFROMSHORT(LIT_END),
                   MPFROMP(items[i]));
    /* 0.2: the drop-down list and entry are separate child windows; give
     * them the same font and colours (0.1 showed a black list). */
    if (h) {
        HWND part = WinWindowFromID(h, CBID_LIST);
        if (part) { pres_colors(part, C_TEXT, C_ENTRY_BG); subclass(part); }
        part = WinWindowFromID(h, CBID_EDIT);
        if (part) { pres_colors(part, C_TEXT, C_ENTRY_BG); subclass(part); }
    }
    return h;
}

static void place(USHORT id, LONG x, LONG y, LONG cx, LONG cy)
{
    if (cx < 4) cx = 4;
    if (cy < 4) cy = 4;
    WinSetWindowPos(ctl(id), HWND_TOP, x, y, cx, cy, SWP_MOVE | SWP_SIZE);
}

static void show_page(int page)
{
    int i;
    g_page = page;
    for (i = 0; i < g_nctl; ++i)
        if (g_ctl[i].page != PG_ALL)
            WinShowWindow(g_ctl[i].hwnd, g_ctl[i].page == page);
    /* 0.8: only one of the two password fields is ever visible */
    WinShowWindow(ctl(ID_E_PASSV), FALSE);
    WinInvalidateRect(g_client, NULL, TRUE);
}

static int combo_sel(USHORT id)
{
    SHORT s = SHORT1FROMMR(WinSendMsg(ctl(id), LM_QUERYSELECTION,
                                      MPFROMSHORT(LIT_FIRST), 0));
    return s < 0 ? 0 : s;
}

static void combo_set(USHORT id, int index)
{
    WinSendMsg(ctl(id), LM_SELECTITEM, MPFROMSHORT(index),
               MPFROMSHORT(TRUE));
}

static int check_get(USHORT id)
{
    return SHORT1FROMMR(WinSendMsg(ctl(id), BM_QUERYCHECK, 0, 0)) == 1;
}

static void check_set(USHORT id, int on)
{
    WinSendMsg(ctl(id), BM_SETCHECK, MPFROMSHORT(on ? 1 : 0), 0);
}

static const char *kv_get(const char *key)
{
    int i;
    for (i = 0; i < g_nkv; ++i)
        if (stricmp(g_kv[i].k, key) == 0)
            return g_kv[i].v;
    return "";
}

static int status_connected(void)
{
    return g_have_status && stricmp(kv_get("Link"), "connected") == 0;
}

static const char *band_of(unsigned long mhz)
{
    if (mhz == 0) return "?";
    if (mhz < 3000) return "2.4 GHz";
    if (mhz < 5925) return "5 GHz";
    return "6 GHz";
}

static int bars_of(long rssi)
{
    if (rssi >= -55) return 5;
    if (rssi >= -62) return 4;
    if (rssi >= -70) return 3;
    if (rssi >= -78) return 2;
    if (rssi >= -86) return 1;
    return 0;
}

/* ======================================================================
 * settings (OS2.INI, application SSIDConnectGUI)
 * ====================================================================== */

static void ini_get(const char *key, char *buf, ULONG cap)
{
    char tmp[CCHMAXPATH];
    if (PrfQueryProfileString(HINI_USERPROFILE, APP_NAME, (PSZ)key, NULL,
                              tmp, sizeof(tmp)) > 0 && tmp[0]) {
        strncpy(buf, tmp, cap - 1);
        buf[cap - 1] = 0;
    }
}

static void ini_put(const char *key, const char *val)
{
    PrfWriteProfileString(HINI_USERPROFILE, APP_NAME, (PSZ)key, (PSZ)val);
}

/* 0.5: IP address and netmask are available only with "Static" */
static void cdhcp_sync(void)
{
    int st = combo_sel(ID_CB_CDHCP) == CDHCP_STATIC;
    WinEnableWindow(ctl(ID_E_IP), st);
    WinEnableWindow(ctl(ID_E_MASK), st);
    WinEnableWindow(ctl(ID_ST_IP), st);
    WinEnableWindow(ctl(ID_ST_MASK), st);
    WinEnableWindow(ctl(ID_E_GW), st);            /* 0.6 */
    WinEnableWindow(ctl(ID_E_DNS), st);
    WinEnableWindow(ctl(ID_ST_GW), st);
    WinEnableWindow(ctl(ID_ST_DNS), st);
}

/* 0.4: first entry of the Networks page DHCP list names the Settings
 * page launcher, e.g. "Default (auto)"; selection resets to it. */
static void cdhcp_label(void)
{
    char t[40];
    sprintf(t, "Default (%s)", dhcp_names[g_dhcp]);
    WinSendMsg(ctl(ID_CB_CDHCP), LM_SETITEMTEXT, MPFROMSHORT(0),
               MPFROMP(t));
    combo_set(ID_CB_CDHCP, 0);
    cdhcp_sync();
}

static void settings_load(void)
{
    char n[32];
    ini_get("Program", g_prog, sizeof(g_prog));
    ini_get("Interface", g_iface, sizeof(g_iface));
    ini_get("Device", g_dev, sizeof(g_dev));
    n[0] = 0; ini_get("Timeout", n, sizeof(n));
    if (n[0]) g_timeout = strtoul(n, NULL, 10);
    if (g_timeout < 1 || g_timeout > 600) g_timeout = 30;
    n[0] = 0; ini_get("DHCP", n, sizeof(n));
    if (n[0]) g_dhcp = atoi(n);
    if (g_dhcp < 0 || g_dhcp > 3) g_dhcp = 0;
    n[0] = 0; ini_get("AutoRefresh", n, sizeof(n));
    if (n[0]) g_auto = strtoul(n, NULL, 10);
    if (g_auto > 3600) g_auto = 0;
    n[0] = 0; ini_get("Security", n, sizeof(n));
    if (n[0]) g_last_sec = atoi(n);
    if (g_last_sec < 0 || g_last_sec > 3) g_last_sec = SEC_IWPA2;
    n[0] = 0; ini_get("StopDHCP", n, sizeof(n));
    if (n[0]) g_sd = atoi(n) != 0;
}

static void settings_to_controls(void)
{
    char n[32];
    n[0] = 0; ini_get("StaticIP", n, sizeof(n));
    WinSetWindowText(ctl(ID_E_IP), n);
    n[0] = 0; ini_get("StaticMask", n, sizeof(n));
    WinSetWindowText(ctl(ID_E_MASK), n[0] ? n : "255.255.255.0");
    n[0] = 0; ini_get("StaticGW", n, sizeof(n));
    WinSetWindowText(ctl(ID_E_GW), n);
    {
        char d[64];
        d[0] = 0; ini_get("StaticDNS", d, sizeof(d));
        WinSetWindowText(ctl(ID_E_DNS), d);
    }
    WinSetWindowText(ctl(ID_E_PROG), g_prog);
    WinSetWindowText(ctl(ID_E_IFACE), g_iface);
    WinSetWindowText(ctl(ID_E_DEV), g_dev);
    sprintf(n, "%lu", g_timeout);
    WinSetWindowText(ctl(ID_E_TIMEOUT), n);
    combo_set(ID_CB_DHCP, g_dhcp);
    cdhcp_label();
    sprintf(n, "%lu", g_auto);
    WinSetWindowText(ctl(ID_E_AUTO), n);
    /* 1.1: SSIDAUTO settings */
    strcpy(n, "1"); ini_get("AutoConnect", n, sizeof(n));
    check_set(ID_CK_AUTOCONN, n[0] != '0');
    strcpy(n, "20"); ini_get("AutoInterval", n, sizeof(n));
    WinSetWindowText(ctl(ID_E_AINT), n);
    check_set(ID_CK_PAUTO, 1);                  /* new networks: on */
    WinSetWindowText(ctl(ID_E_PRIO), "0");
    combo_set(ID_CB_SEC, g_last_sec);
    check_set(ID_CK_SD, g_sd);
}

static void apply_timer(void)
{
    WinStopTimer(g_hab, g_client, TIMER_STATUS);
    if (g_auto)
        WinStartTimer(g_hab, g_client, TIMER_STATUS, g_auto * 1000UL);
}

static int settings_from_controls(void)
{
    char prog[CCHMAXPATH], iface[16], dev[64], t[16], a[16], n[16], ai[16];
    unsigned long tv, av, aiv;
    char *end;

    get_text(ID_E_PROG, prog, sizeof(prog)); trim(prog);
    get_text(ID_E_IFACE, iface, sizeof(iface)); trim(iface);
    get_text(ID_E_DEV, dev, sizeof(dev)); trim(dev);
    get_text(ID_E_TIMEOUT, t, sizeof(t)); trim(t);
    get_text(ID_E_AUTO, a, sizeof(a)); trim(a);
    get_text(ID_E_AINT, ai, sizeof(ai)); trim(ai);

    if (!prog[0]) strcpy(prog, "ssidconnect.exe");
    if (strnicmp(iface, "lan", 3) != 0 || !isdigit((unsigned char)iface[3]) ||
        strtoul(iface + 3, &end, 10) > 99 || *end) {
        set_msg("Settings: interface must be lan0 through lan99.", C_BAD);
        return 0;
    }
    tv = strtoul(t, &end, 10);
    if (!t[0] || *end || tv < 1 || tv > 600) {
        set_msg("Settings: timeout must be 1 through 600 seconds.", C_BAD);
        return 0;
    }
    av = strtoul(a, &end, 10);
    if (a[0] && (*end || av > 3600)) {
        set_msg("Settings: auto-refresh must be 0 (off) through 3600 seconds.",
                C_BAD);
        return 0;
    }
    aiv = strtoul(ai, &end, 10);                 /* 1.1 */
    if (!ai[0] || *end || aiv < 5 || aiv > 3600) {
        set_msg("Settings: auto-connect check must be 5 through 3600 seconds.",
                C_BAD);
        return 0;
    }
    if (strchr(dev, '"') || strchr(prog, '"')) {
        set_msg("Settings: quotes are not allowed in the program or device.",
                C_BAD);
        return 0;
    }

    strcpy(g_prog, prog);
    strcpy(g_iface, iface);
    strcpy(g_dev, dev[0] ? dev : "\\DEV\\WRND32$");
    g_timeout = tv;
    g_dhcp = combo_sel(ID_CB_DHCP);
    cdhcp_label();
    g_auto = av;

    ini_put("Program", g_prog);
    ini_put("Interface", g_iface);
    ini_put("Device", g_dev);
    sprintf(n, "%lu", g_timeout); ini_put("Timeout", n);
    sprintf(n, "%d", g_dhcp);     ini_put("DHCP", n);
    sprintf(n, "%lu", g_auto);    ini_put("AutoRefresh", n);
    ini_put("AutoConnect", check_get(ID_CK_AUTOCONN) ? "1" : "0");
    sprintf(n, "%lu", aiv);       ini_put("AutoInterval", n);
    apply_timer();
    return 1;
}

/* ======================================================================
 * locating SSIDCONNECT.EXE
 * ====================================================================== */

static int file_exists(const char *path)
{
    FILESTATUS3 fs;
    return DosQueryPathInfo((PSZ)path, FIL_STANDARD, &fs, sizeof(fs)) == 0 &&
           !(fs.attrFile & FILE_DIRECTORY);
}

static int resolve_program(char *out, ULONG cap)
{
    PTIB ptib;
    PPIB ppib;
    char self[CCHMAXPATH];
    char *slash;

    if (strchr(g_prog, '\\') || strchr(g_prog, '/') || strchr(g_prog, ':')) {
        if (!file_exists(g_prog))
            return 0;
        strncpy(out, g_prog, cap - 1);
        out[cap - 1] = 0;
        return 1;
    }
    if (DosGetInfoBlocks(&ptib, &ppib) == 0 &&
        DosQueryModuleName(ppib->pib_hmte, sizeof(self), self) == 0) {
        slash = strrchr(self, '\\');
        if (slash && (ULONG)(slash - self) + 1 + strlen(g_prog) < sizeof(self)) {
            strcpy(slash + 1, g_prog);
            if (file_exists(self)) {
                strncpy(out, self, cap - 1);
                out[cap - 1] = 0;
                return 1;
            }
        }
    }
    if (DosSearchPath(SEARCH_IGNORENETERRS | SEARCH_ENVIRONMENT |
                      SEARCH_CUR_DIRECTORY, "PATH", g_prog, out, cap) == 0)
        return 1;
    return 0;
}

/* ======================================================================
 * running SSIDCONNECT.EXE (worker thread)
 *
 * stdout/stderr go to the client end of a private named pipe.  The server
 * end is non-blocking and polled while DosWaitChild(DCWW_NOWAIT) reports
 * the child still running.  EOF is not used to detect the end: the DHCP
 * client or WPA_SUPPLICANT.EXE started by SSIDCONNECT may inherit the pipe
 * and keep it open long after SSIDCONNECT has exited.
 * ====================================================================== */

static HMTX g_redir_mtx;

static void job_append(JOB *job, const char *buf, ULONG n)
{
    char *chunk;
    if (job->out_len + n + 1 > job->out_cap) {
        unsigned long cap = (job->out_len + n + 1) * 2;
        char *p = (char *)realloc(job->out, cap);
        if (!p)
            return;
        job->out = p;
        job->out_cap = cap;
    }
    memcpy(job->out + job->out_len, buf, n);
    job->out_len += n;
    job->out[job->out_len] = 0;

    chunk = (char *)malloc(n + 1);
    if (chunk) {
        memcpy(chunk, buf, n);
        chunk[n] = 0;
        if (!WinPostMsg(job->notify, WM_JOBTEXT, MPFROMP(chunk), 0))
            free(chunk);
    }
}

static ULONG drain_pipe(JOB *job, HPIPE hp)
{
    char  buf[1024];
    ULONG got, total = 0;
    for (;;) {
        got = 0;
        if (DosRead(hp, buf, sizeof(buf), &got) != 0 || got == 0)
            break;
        job_append(job, buf, got);
        total += got;
    }
    return total;
}

static void set_noinherit(HFILE h)
{
    ULONG state = 0;
    if (DosQueryFHState(h, &state) == 0)
        DosSetFHState(h, (state & (OPEN_FLAGS_WRITE_THROUGH |
                                   OPEN_FLAGS_FAIL_ON_ERROR)) |
                         OPEN_FLAGS_NOINHERIT);
}
static void run_job(JOB *job)
{
    static ULONG seq;
    char         pipename[80];
    char         argbuf[CCHMAXPATH + 1100];
    char         objbuf[CCHMAXPATH];
    HPIPE        hp = NULLHANDLE;
    HFILE        hc = NULLHANDLE, save1 = (HFILE)-1, save2 = (HFILE)-1;
    HFILE        h1 = 1, h2 = 2;
    int          have1, have2;
    ULONG        action, n;
    RESULTCODES  res;
    PID          endpid;
    APIRET       rc;
    PTIB         ptib;
    PPIB         ppib;

    job->rc = -1;
    DosGetInfoBlocks(&ptib, &ppib);
    sprintf(pipename, "\\PIPE\\SSIDCGUI\\%lu\\%lu", ppib->pib_ulpid, ++seq);

    rc = DosCreateNPipe(pipename, &hp, NP_ACCESS_INBOUND | NP_NOINHERIT,
                        NP_NOWAIT | NP_TYPE_BYTE | NP_READMODE_BYTE | 1,
                        16384, 16384, 0);
    if (rc) { job->sys_rc = rc; return; }
    DosConnectNPipe(hp);      /* non-blocking: returns before the open */

    rc = DosOpen(pipename, &hc, &action, 0, FILE_NORMAL,
                 OPEN_ACTION_OPEN_IF_EXISTS | OPEN_ACTION_FAIL_IF_NEW,
                 OPEN_ACCESS_WRITEONLY | OPEN_SHARE_DENYNONE, NULL);
    if (rc) { job->sys_rc = rc; DosClose(hp); return; }

    /* "prog\0args\0\0" */
    n = strlen(job->exe);
    memcpy(argbuf, job->exe, n + 1);
    strcpy(argbuf + n + 1, job->args);
    argbuf[n + 1 + strlen(job->args) + 1] = 0;

    DosRequestMutexSem(g_redir_mtx, SEM_INDEFINITE_WAIT);
    have1 = DosDupHandle(1, &save1) == 0;
    have2 = DosDupHandle(2, &save2) == 0;
    if (have1) set_noinherit(save1);
    if (have2) set_noinherit(save2);
    DosDupHandle(hc, &h1);
    DosDupHandle(hc, &h2);

    objbuf[0] = 0;
    rc = DosExecPgm(objbuf, sizeof(objbuf), EXEC_ASYNCRESULT, argbuf, NULL,
                    &res, job->exe);

    h1 = 1; h2 = 2;
    if (have1) { DosDupHandle(save1, &h1); DosClose(save1); } else DosClose(1);
    if (have2) { DosDupHandle(save2, &h2); DosClose(save2); } else DosClose(2);
    DosReleaseMutexSem(g_redir_mtx);
    DosClose(hc);

    /* the argument block may hold a key: wipe it */
    memset(argbuf, 0, sizeof(argbuf));

    if (rc) {
        job->sys_rc = rc;
        DosClose(hp);
        return;
    }
    job->pid = (PID)res.codeTerminate;   /* EXEC_ASYNCRESULT: PID here */

    for (;;) {
        RESULTCODES done;
        if (drain_pipe(job, hp))
            continue;
        rc = DosWaitChild(DCWA_PROCESS, DCWW_NOWAIT, &done, &endpid,
                          job->pid);
        if (rc == 0) {
            DosSleep(50);
            drain_pipe(job, hp);
            job->rc = done.codeTerminate == TC_EXIT ?
                      (long)done.codeResult : -1;
            if (done.codeTerminate != TC_EXIT)
                job->sys_rc = 0xFFFF0000UL | done.codeTerminate;
            break;
        }
        if (rc != ERROR_CHILD_NOT_COMPLETE) {
            job->sys_rc = rc;
            break;
        }
        DosSleep(60);
    }
    job->pid = 0;
    DosDisConnectNPipe(hp);
    DosClose(hp);
}

static void worker(void *arg)
{
    JOB *job = (JOB *)arg;
    run_job(job);
    if (!WinPostMsg(job->notify, WM_JOBDONE, MPFROMP(job), 0)) {
        /* window is gone; nothing to report to */
        memset(job->args, 0, sizeof(job->args));
        free(job->out);
        free(job);
    }
}

/* ======================================================================
 * building jobs
 * ====================================================================== */

/* Append one argument.  Quotes are rejected by the caller, so wrapping in
 * double quotes is unambiguous.  A trailing backslash inside quotes is
 * also rejected by the caller. */
static int add_arg(char *buf, size_t cap, const char *a, int quote)
{
    size_t need = strlen(buf) + strlen(a) + 4;
    if (need > cap)
        return 0;
    if (buf[0])
        strcat(buf, " ");
    if (quote) strcat(buf, "\"");
    strcat(buf, a);
    if (quote) strcat(buf, "\"");
    return 1;
}

static void add_both(JOB *j, const char *a, int quote)
{
    add_arg(j->args, sizeof(j->args), a, quote);
    add_arg(j->shown, sizeof(j->shown), a, quote);
}

static void add_secret(JOB *j, const char *a)
{
    add_arg(j->args, sizeof(j->args), a, 1);
    add_arg(j->shown, sizeof(j->shown), "********", 1);
}

static JOB *job_new(int kind)
{
    JOB *j = (JOB *)calloc(1, sizeof(JOB));
    if (!j)
        return NULL;
    j->kind = kind;
    j->notify = g_client;
    if (stricmp(g_dev, "\\DEV\\WRND32$") != 0) {
        add_both(j, "/DEV", 0);
        add_both(j, g_dev, 1);
    }
    return j;
}

static void start_next(void);

static void job_submit(JOB *j)
{
    int i;
    if (!j)
        return;
    /* drop a duplicate STATUS/SCAN request that is already waiting */
    if (j->kind == JOB_STATUS || j->kind == JOB_CACHE || j->kind == JOB_SCAN)
        for (i = 0; i < g_queued; ++i)
            if (g_queue[i]->kind == j->kind) {
                free(j);
                return;
            }
    if (g_queued >= QUEUE_MAX) {
        set_msg("Too many queued requests; wait for the current one.", C_WARN);
        memset(j->args, 0, sizeof(j->args));
        free(j);
        return;
    }
    g_queue[g_queued++] = j;
    if (!g_running)
        start_next();
}

static void set_busy(int busy)
{
    static const USHORT ids[] = {
        ID_BTN_SCAN, ID_BTN_CACHE, ID_BTN_CONNECT, ID_BTN_DISC,
        ID_BTN_RADIOON, ID_BTN_RADIOOFF, ID_BTN_REFRESH, ID_BTN_VER
    };
    int i;
    for (i = 0; i < (int)(sizeof(ids) / sizeof(ids[0])); ++i)
        WinEnableWindow(ctl(ids[i]), !busy);
    WinEnableWindow(ctl(ID_BTN_STOP), busy);
}

static void log_text(const char *text)
{
    HWND  mle = ctl(ID_MLE);
    IPT   len = LONGFROMMR(WinSendMsg(mle, MLM_QUERYTEXTLENGTH, 0, 0));
    IPT   a = LONGFROMMR(WinSendMsg(mle, MLM_QUERYSEL,
                                    MPFROMSHORT(MLFQS_MINSEL), 0));
    IPT   b = LONGFROMMR(WinSendMsg(mle, MLM_QUERYSEL,
                                    MPFROMSHORT(MLFQS_MAXSEL), 0));
    if (len > 200000L) {
        WinSendMsg(mle, MLM_DELETE, MPFROMLONG(0), MPFROMLONG(len));
        len = 0;
        a = b = 0;
    }
    WinSendMsg(mle, MLM_SETSEL, MPFROMLONG(len), MPFROMLONG(len));
    WinSendMsg(mle, MLM_INSERT, MPFROMP(text), 0);
    /* 0.4: new output must not destroy text the user has selected */
    if (a != b)
        WinSendMsg(mle, MLM_SETSEL, MPFROMLONG(a), MPFROMLONG(b));
}

static void start_next(void)
{
    JOB  *j;
    char  line[1200];
    int   i;

    while (g_queued > 0) {
        j = g_queue[0];
        for (i = 1; i < g_queued; ++i)
            g_queue[i - 1] = g_queue[i];
        --g_queued;

        if (!resolve_program(j->exe, sizeof(j->exe))) {
            sprintf(line, "Cannot find %s (Settings > Program, or PATH).",
                    g_prog);
            set_msg(line, C_BAD);
            log_text(line);
            log_text("\n");
            memset(j->args, 0, sizeof(j->args));
            free(j);
            continue;
        }
        sprintf(line, "\n> %s %s\n", j->exe, j->shown);
        log_text(line);
        g_running = j;
        set_busy(1);
        set_msg(j->kind == JOB_CONNECT ? "Connecting..." :
                j->kind == JOB_SCAN    ? "Scanning..." :
                j->kind == JOB_STATUS  ? "Reading status..." :
                j->kind == JOB_DISC    ? "Disconnecting..." :
                "Working...", C_ACCENT);
        if (_beginthread(worker, NULL, 65536, j) == -1) {
            g_running = NULL;
            set_busy(0);
            set_msg("Could not start the worker thread.", C_BAD);
            memset(j->args, 0, sizeof(j->args));
            free(j);
            continue;
        }
        return;
    }
}

static void req_simple(int kind)
{
    JOB *j = job_new(kind);
    if (!j) return;
    switch (kind) {
    case JOB_SCAN:     add_both(j, "/SCAN", 0); break;
    case JOB_CACHE:    add_both(j, "/SCAN /NOSCAN", 0); break;
    case JOB_STATUS:   add_both(j, "/STATUS /INT", 0);
                       add_both(j, g_iface, 0); break;
    case JOB_RADIO_ON: add_both(j, "/RADIO on", 0); break;
    case JOB_RADIO_OFF:
        add_both(j, "/RADIO off", 0);
        if (check_get(ID_CK_SD)) {
            add_both(j, "/INT", 0);
            add_both(j, g_iface, 0);
            add_both(j, "/SD", 0);
        }
        break;
    case JOB_VERSION:  add_both(j, "/V", 0); break;
    }
    job_submit(j);
}

static int bad_text(const char *s)
{
    size_t n = strlen(s);
    return strchr(s, '"') != NULL || (n && s[n - 1] == '\\');
}

/* 0.5: a.b.c.d with octets 0..255; SSIDCONNECT checks the rest */
static int ipv4_ok(const char *s)
{
    unsigned a, b, c, d;
    char     extra;
    return sscanf(s, "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) == 4 &&
           a < 256U && b < 256U && c < 256U && d < 256U;
}

/* 0.6: split the name server field ("a.b.c.d, e.f.g.h ...", commas or
 * spaces) into at most 3 addresses; returns -1 on a bad entry. */
static int dns_split(const char *text, char out[3][20])
{
    char buf[64], *p, *tok;
    int  n = 0;
    strncpy(buf, text, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = 0;
    for (p = buf; *p; ++p)
        if (*p == ',' || *p == ';' || *p == '\t')
            *p = ' ';
    for (tok = strtok(buf, " "); tok; tok = strtok(NULL, " ")) {
        if (n >= 3 || strlen(tok) > 15 || !ipv4_ok(tok))
            return -1;
        strcpy(out[n++], tok);
    }
    return n;
}

/* ======================================================================
 * 0.7: saved connections
 *
 * One record per SSID in OS2.INI, application "SSIDConnectGUI.Profiles",
 * key = SSID.  The record holds every Networks page connect setting,
 * including the password, which is stored in clear text.
 * 1.1: the record (SSIDPROF, version SCP2) is in ssidprof.c, shared with
 * SSIDAUTO.EXE, and adds auto-connect and priority; SCP1 records from
 * 0.7 - 1.0 are still read (auto-connect on, priority 0).
 * ====================================================================== */

#define PROF_APP   SP_APP

static int g_prof_loading;                   /* ignore our own selections */
static void pass_show(int show);             /* 0.8: used by prof_load */

static void prof_refresh(const char *select)
{
    HWND  cb = ctl(ID_CB_SAVED);
    char *keys, *k;
    SHORT idx;

    g_prof_loading = 1;
    WinSendMsg(cb, LM_DELETEALL, 0, 0);
    WinSetWindowText(cb, "");
    if ((keys = sp_list()) != NULL) {
        for (k = keys; *k; k += strlen(k) + 1)
            WinSendMsg(cb, LM_INSERTITEM, MPFROMSHORT(LIT_SORTASCENDING),
                       MPFROMP(k));
        free(keys);
    }
    if (select && *select) {
        idx = SHORT1FROMMR(WinSendMsg(cb, LM_SEARCHSTRING,
                                      MPFROM2SHORT(LSS_CASESENSITIVE,
                                                   LIT_FIRST),
                                      MPFROMP(select)));
        if (idx >= 0)
            WinSendMsg(cb, LM_SELECTITEM, MPFROMSHORT(idx),
                       MPFROMSHORT(TRUE));
    }
    g_prof_loading = 0;
}

/* the SSID selected in the Saved list, or "" */
static void prof_selected(char *ssid, int cap)
{
    SHORT idx = SHORT1FROMMR(WinSendMsg(ctl(ID_CB_SAVED), LM_QUERYSELECTION,
                                        MPFROMSHORT(LIT_FIRST), 0));
    ssid[0] = 0;
    if (idx >= 0)
        WinSendMsg(ctl(ID_CB_SAVED), LM_QUERYITEMTEXT,
                   MPFROM2SHORT(idx, cap), MPFROMP(ssid));
}

static void prof_save(void)
{
    SSIDPROF p;
    char     msg[80], t[8], *end;
    long     prio;

    sp_wipe(&p);
    p.magic = SP_MAGIC2;
    get_text(ID_E_SSID, p.ssid, sizeof(p.ssid));
    if (!p.ssid[0]) {
        set_msg("Enter an SSID before saving the connection.", C_BAD);
        return;
    }
    get_text(ID_E_PASS, p.pass, sizeof(p.pass));
    p.sec = combo_sel(ID_CB_SEC);
    p.lock = check_get(ID_CK_LOCK) && g_sel_bssid[0];
    if (p.lock)
        strcpy(p.bssid, g_sel_bssid);
    p.sd = check_get(ID_CK_SD);
    p.dhcp = combo_sel(ID_CB_CDHCP);
    get_text(ID_E_IP, p.ip, sizeof(p.ip));
    get_text(ID_E_MASK, p.mask, sizeof(p.mask));
    get_text(ID_E_GW, p.gw, sizeof(p.gw));
    get_text(ID_E_DNS, p.dns, sizeof(p.dns));
    trim(p.ip); trim(p.mask); trim(p.gw); trim(p.dns);
    p.autoconn = check_get(ID_CK_PAUTO);          /* 1.1 */
    get_text(ID_E_PRIO, t, sizeof(t));
    trim(t);
    prio = t[0] ? strtol(t, &end, 10) : 0;
    if (t[0] && (*end || prio < SP_PRIO_MIN || prio > SP_PRIO_MAX)) {
        set_msg("Priority must be 0 through 99 (higher is preferred).",
                C_BAD);
        sp_wipe(&p);
        return;
    }
    p.priority = prio;
    if (!sp_write(&p)) {
        set_msg("The connection could not be saved in OS2.INI.", C_BAD);
        sp_wipe(&p);
        return;
    }
    prof_refresh(p.ssid);
    sprintf(msg, "Saved connection \"%.32s\".", p.ssid);
    sp_wipe(&p);
    set_msg(msg, C_GOOD);
}

/* fill the connect form from the saved record of ssid */
static int prof_load(const char *ssid)
{
    SSIDPROF p;
    char     t[8];

    if (!sp_read(ssid, &p)) {
        set_msg("The saved connection could not be read.", C_BAD);
        return 0;
    }
    WinSetWindowText(ctl(ID_E_SSID), p.ssid);
    check_set(ID_CK_SHOWPW, 0);              /* 0.8: hidden by default */
    pass_show(0);
    combo_set(ID_CB_SEC, p.sec >= 0 && p.sec <= 3 ? (int)p.sec : SEC_IWPA2);
    WinSetWindowText(ctl(ID_E_PASS), p.pass);
    WinEnableWindow(ctl(ID_E_PASS), combo_sel(ID_CB_SEC) != SEC_OPEN);
    strcpy(g_sel_bssid, p.lock ? p.bssid : "");
    check_set(ID_CK_LOCK, p.lock && p.bssid[0]);
    check_set(ID_CK_SD, (int)p.sd);
    combo_set(ID_CB_CDHCP, p.dhcp >= 0 && p.dhcp <= 3 ? (int)p.dhcp : 0);
    WinSetWindowText(ctl(ID_E_IP), p.ip);
    WinSetWindowText(ctl(ID_E_MASK), p.mask);
    WinSetWindowText(ctl(ID_E_GW), p.gw);
    WinSetWindowText(ctl(ID_E_DNS), p.dns);
    cdhcp_sync();
    check_set(ID_CK_PAUTO, (int)p.autoconn);      /* 1.1 */
    sprintf(t, "%ld", (long)p.priority);
    WinSetWindowText(ctl(ID_E_PRIO), t);
    sp_wipe(&p);
    return 1;
}

static void prof_delete(void)
{
    char ssid[40], q[120];
    prof_selected(ssid, sizeof(ssid));
    if (!ssid[0]) {
        set_msg("Select a saved connection to delete.", C_BAD);
        return;
    }
    sprintf(q, "Delete the saved connection \"%s\"?", ssid);
    if (WinMessageBox(HWND_DESKTOP, g_client, q, APP_TITLE, 0,
                      MB_YESNO | MB_QUERY | MB_MOVEABLE) != MBID_YES)
        return;
    sp_delete(ssid);
    prof_refresh(NULL);
    sprintf(q, "Deleted saved connection \"%s\".", ssid);
    set_msg(q, C_GOOD);
}

/* 0.8: show or hide the password.
 *
 * The entry field does not honour a run-time change of ES_UNREADABLE
 * (0.7 used WinSetWindowBits; the text stayed masked).  Two fields are
 * created instead, one masked and one plain, at the same position.  The
 * visible one always carries ID_E_PASS, so every other piece of code keeps
 * using ID_E_PASS; the hidden one carries ID_E_PASSV and is kept empty. */
static void pass_show(int show)
{
    HWND  cur = ctl(ID_E_PASS), alt = ctl(ID_E_PASSV);
    int   masked;
    int   focus;
    SWP   swp;
    char  buf[80];

    if (!cur || !alt)
        return;
    masked = (WinQueryWindowULong(cur, QWL_STYLE) & ES_UNREADABLE) != 0;
    if (masked == !show)
        return;                               /* already in that state */
    focus = WinQueryFocus(HWND_DESKTOP) == cur;
    buf[0] = 0;
    WinQueryWindowText(cur, sizeof(buf), buf);
    WinQueryWindowPos(cur, &swp);
    WinSetWindowText(alt, buf);
    WinEnableWindow(alt, WinIsWindowEnabled(cur));
    WinSetWindowUShort(cur, QWS_ID, ID_E_PASSV);
    WinSetWindowUShort(alt, QWS_ID, ID_E_PASS);
    WinSetWindowPos(alt, HWND_TOP, swp.x, swp.y, swp.cx, swp.cy,
                    SWP_MOVE | SWP_SIZE | SWP_ZORDER |
                    (g_page == PG_NET ? SWP_SHOW : 0));
    WinShowWindow(cur, FALSE);
    WinSetWindowText(cur, "");
    memset(buf, 0, sizeof(buf));
    if (focus)
        WinSetFocus(HWND_DESKTOP, alt);
}

/* 1.1: tell a running SSIDAUTO.EXE (PAUSE, RESUME); no error if absent */
static void auto_notify(const char *cmd)
{
    char  out[64];
    ULONG got = 0;
    DosCallNPipe(SP_PIPE, (PVOID)cmd, strlen(cmd), out, sizeof(out), &got,
                 500);
}

static void req_connect(void)
{
    char  ssid[40], pass[80], t[16];
    int   sec = combo_sel(ID_CB_SEC);
    JOB  *j;

    get_text(ID_E_SSID, ssid, sizeof(ssid));
    get_text(ID_E_PASS, pass, sizeof(pass));
    if (!ssid[0] || strlen(ssid) > 32) {
        set_msg("Enter an SSID of 1 through 32 characters.", C_BAD);
        return;
    }
    if (bad_text(ssid) || bad_text(pass)) {
        set_msg("SSID and password may not contain '\"' or end with '\\'.",
                C_BAD);
        memset(pass, 0, sizeof(pass));
        return;
    }
    if (sec != SEC_OPEN && !pass[0]) {
        set_msg("This security type needs a password.", C_BAD);
        return;
    }
    if ((sec == SEC_IWPA2 || sec == SEC_SUPP_AUTO) &&
        (strlen(pass) < 8 || strlen(pass) > 64)) {
        set_msg("A WPA/WPA2 passphrase is 8 through 63 characters "
                "(or 64 hex digits).", C_BAD);
        memset(pass, 0, sizeof(pass));
        return;
    }
    if (sec == SEC_IWPA3 && strlen(pass) > 64) {
        set_msg("SSIDCONNECT accepts SAE passwords up to 64 characters.",
                C_BAD);
        memset(pass, 0, sizeof(pass));
        return;
    }

    if (combo_sel(ID_CB_CDHCP) == CDHCP_STATIC) {
        char ip[20], mask[20];
        get_text(ID_E_IP, ip, sizeof(ip));
        get_text(ID_E_MASK, mask, sizeof(mask));
        trim(ip);
        trim(mask);
        if (!ipv4_ok(ip) || !ipv4_ok(mask)) {
            set_msg("Static: enter the IP address and netmask as a.b.c.d.",
                    C_BAD);
            memset(pass, 0, sizeof(pass));
            return;
        }
        {   /* 0.6: gateway and name servers are optional */
            char gw[20], dnsf[64], dns[3][20];
            get_text(ID_E_GW, gw, sizeof(gw));
            get_text(ID_E_DNS, dnsf, sizeof(dnsf));
            trim(gw);
            if ((gw[0] && !ipv4_ok(gw)) || dns_split(dnsf, dns) < 0) {
                set_msg("Static: gateway and name servers (up to 3) must be a.b.c.d.",
                        C_BAD);
                memset(pass, 0, sizeof(pass));
                return;
            }
        }
    }

    j = job_new(JOB_CONNECT);
    if (!j) { memset(pass, 0, sizeof(pass)); return; }
    add_both(j, "/SSID", 0);
    add_both(j, ssid, 1);
    add_both(j, "/INT", 0);
    add_both(j, g_iface, 0);
    switch (sec) {
    case SEC_IWPA2:
        add_both(j, "/IWPA /PSK", 0); add_secret(j, pass); break;
    case SEC_IWPA3:
        add_both(j, "/IWPA /SAE", 0); add_secret(j, pass); break;
    case SEC_SUPP_AUTO:
        add_both(j, "/WPA auto /PSK", 0); add_secret(j, pass); break;
    default:
        break;
    }
    memset(pass, 0, sizeof(pass));
    if (check_get(ID_CK_LOCK) && g_sel_bssid[0]) {
        add_both(j, "/BSSID", 0);
        add_both(j, g_sel_bssid, 0);
    }
    if (check_get(ID_CK_SD))
        add_both(j, "/SD", 0);
    sprintf(t, "%lu", g_timeout);
    add_both(j, "/TIMEOUT", 0);
    add_both(j, t, 0);
    {
        int d = combo_sel(ID_CB_CDHCP);
        if (d == CDHCP_STATIC) {
            /* 0.5: static address; SSIDCONNECT runs the /SD cleanup */
            char ip[20], mask[20];
            get_text(ID_E_IP, ip, sizeof(ip));
            get_text(ID_E_MASK, mask, sizeof(mask));
            trim(ip);
            trim(mask);
            add_both(j, "/IP", 0);
            add_both(j, ip, 0);
            add_both(j, "/NETMASK", 0);
            add_both(j, mask, 0);
            ini_put("StaticIP", ip);
            ini_put("StaticMask", mask);
            {   /* 0.6: SSIDCONNECT 0.21 /GATEWAY and /NAMESERVER */
                char gw[20], dnsf[64], dns[3][20];
                int  k, nd;
                get_text(ID_E_GW, gw, sizeof(gw));
                get_text(ID_E_DNS, dnsf, sizeof(dnsf));
                trim(gw);
                trim(dnsf);
                if (gw[0]) {
                    add_both(j, "/GATEWAY", 0);
                    add_both(j, gw, 0);
                }
                nd = dns_split(dnsf, dns);
                for (k = 0; k < nd; ++k) {
                    add_both(j, "/NAMESERVER", 0);
                    add_both(j, dns[k], 0);
                }
                ini_put("StaticGW", gw);
                ini_put("StaticDNS", dnsf);
            }
        } else {
            add_both(j, "/DHCP", 0);
            add_both(j, d <= 0 ? dhcp_names[g_dhcp] : cdhcp_names[d], 0);
        }
        /* 0.4: the choice is for this connection only */
        combo_set(ID_CB_CDHCP, 0);
        cdhcp_sync();
    }

    g_last_sec = sec;
    sprintf(t, "%d", sec);
    ini_put("Security", t);
    /* 1.1: keep SSIDAUTO out of the way until this connect has finished;
     * job_finished() sends RESUME */
    auto_notify("PAUSE");
    job_submit(j);
}

static void req_disconnect(void)
{
    char ssid[40];
    JOB *j;
    const char *cur = kv_get("SSID");

    if (status_connected() && cur[0] && stricmp(cur, "unknown") != 0)
        strncpy(ssid, cur, sizeof(ssid) - 1), ssid[sizeof(ssid) - 1] = 0;
    else
        get_text(ID_E_SSID, ssid, sizeof(ssid));
    if (!ssid[0]) {
        set_msg("No connected SSID is known; enter one in the SSID field.",
                C_BAD);
        return;
    }
    if (bad_text(ssid)) {
        set_msg("The SSID may not contain '\"' or end with '\\'.", C_BAD);
        return;
    }
    j = job_new(JOB_DISC);
    if (!j) return;
    add_both(j, "/SSID", 0);
    add_both(j, ssid, 1);
    add_both(j, "/DISC", 0);
    if (check_get(ID_CK_SD)) {
        add_both(j, "/INT", 0);
        add_both(j, g_iface, 0);
        add_both(j, "/SD", 0);
    }
    /* 1.1: a manual disconnect must not be undone by SSIDAUTO; it stays
     * paused until the next manual Connect (or ssidauto /RESUME) */
    auto_notify("PAUSE");
    job_submit(j);
}

/* ======================================================================
 * parsing
 * ====================================================================== */

static char *next_line(char **cursor)
{
    char *s = *cursor, *e;
    if (!s || !*s)
        return NULL;
    e = strchr(s, '\n');
    if (e) { *e = 0; *cursor = e + 1; }
    else   *cursor = s + strlen(s);
    {
        size_t n = strlen(s);
        while (n && (s[n - 1] == '\r'))
            s[--n] = 0;
    }
    return s;
}

/* "SSID... BSSID CH RSSI FREQ SECURITY", parsed from the right so that
 * SSIDs containing spaces survive. */
static int parse_net(const char *line, NET *n)
{
    char  buf[256];
    char *tok[5];
    char *p;
    int   i;

    strncpy(buf, line, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = 0;
    for (i = 0; i < 5; ++i) {
        size_t len = strlen(buf);
        while (len && buf[len - 1] == ' ')
            buf[--len] = 0;
        p = strrchr(buf, ' ');
        if (!p)
            return 0;
        tok[i] = p + 1;
        *p = 0;
    }
    /* tok: 0 security, 1 freq, 2 rssi, 3 channel, 4 bssid */
    if (strlen(tok[4]) != 17 || tok[4][2] != ':')
        return 0;
    trim(buf);
    memset(n, 0, sizeof(*n));
    strncpy(n->ssid, buf, sizeof(n->ssid) - 1);
    strcpy(n->bssid, tok[4]);
    n->channel = strtoul(tok[3], NULL, 10);
    n->rssi = strtol(tok[2], NULL, 10);
    n->freq = strtoul(tok[1], NULL, 10);
    n->secured = stricmp(tok[0], "open") != 0;
    return 1;
}

static int cmp_net(const void *a, const void *b)
{
    const NET *x = (const NET *)a, *y = (const NET *)b;
    return (int)(y->rssi - x->rssi);
}

static void parse_scan(JOB *j)
{
    char *copy, *cur, *line;
    int   in_table = 0, i;
    char  msg[80];
    HWND  lb = ctl(ID_LIST);

    if (!j->out)
        return;
    copy = strdup(j->out);
    if (!copy)
        return;
    g_nnets = 0;
    cur = copy;
    while ((line = next_line(&cur)) != NULL) {
        if (!in_table) {
            if (strncmp(line, "SSID ", 5) == 0 && strstr(line, "BSSID"))
                in_table = 1;
            continue;
        }
        if (strncmp(line, "SSIDCONNECT:", 12) == 0 || !line[0])
            continue;
        if (g_nnets < NET_MAX && parse_net(line, &g_nets[g_nnets]))
            ++g_nnets;
    }
    free(copy);
    qsort(g_nets, g_nnets, sizeof(NET), cmp_net);

    WinEnableWindowUpdate(lb, FALSE);
    WinSendMsg(lb, LM_DELETEALL, 0, 0);
    for (i = 0; i < g_nnets; ++i) {
        SHORT idx = SHORT1FROMMR(WinSendMsg(lb, LM_INSERTITEM,
                                 MPFROMSHORT(LIT_END),
                                 MPFROMP(g_nets[i].ssid)));
        WinSendMsg(lb, LM_SETITEMHANDLE, MPFROMSHORT(idx), MPFROMLONG(i));
    }
    WinEnableWindowUpdate(lb, TRUE);
    sprintf(msg, "%d network%s found.", g_nnets, g_nnets == 1 ? "" : "s");
    set_msg(msg, C_GOOD);
}

static void parse_status(JOB *j)
{
    char *copy, *cur, *line, *colon;

    if (!j->out)
        return;
    copy = strdup(j->out);
    if (!copy)
        return;
    g_nkv = 0;
    cur = copy;
    while ((line = next_line(&cur)) != NULL) {
        if (strncmp(line, "SSIDCONNECT:", 12) == 0)
            continue;
        colon = strchr(line, ':');
        if (!colon || colon - line > 14 || colon == line)
            continue;
        if (g_nkv >= KV_MAX)
            break;
        *colon = 0;
        strncpy(g_kv[g_nkv].k, line, sizeof(g_kv[0].k) - 1);
        g_kv[g_nkv].k[sizeof(g_kv[0].k) - 1] = 0;
        trim(g_kv[g_nkv].k);
        strncpy(g_kv[g_nkv].v, colon + 1, sizeof(g_kv[0].v) - 1);
        g_kv[g_nkv].v[sizeof(g_kv[0].v) - 1] = 0;
        trim(g_kv[g_nkv].v);
        ++g_nkv;
    }
    free(copy);
    g_have_status = g_nkv > 0;
}

static const char *exit_text(long rc)
{
    switch (rc) {
    case 0: return "completed";
    case 1: return "usage error";
    case 2: return "driver error";
    case 3: return "connection failed";
    case 4: return "timed out waiting for the link";
    case 5: return "DHCP could not be started";
    }
    return "failed";
}

static void job_finished(JOB *j)
{
    char msg[200];

    if (j->sys_rc && j->rc < 0) {
        if (j->sys_rc >= 0xFFFF0000UL)
            sprintf(msg, "SSIDCONNECT ended abnormally (termination code %lu).",
                    j->sys_rc & 0xFFFFUL);
        else
            sprintf(msg, "Could not run %s (OS/2 error %lu).", j->exe,
                    (unsigned long)j->sys_rc);
        set_msg(msg, C_BAD);
        sprintf(msg, "[%s]\n", g_msg);
        log_text(msg);
    } else {
        sprintf(msg, "[exit code %ld: %s]\n", j->rc, exit_text(j->rc));
        log_text(msg);
        switch (j->kind) {
        case JOB_SCAN:
        case JOB_CACHE:
            if (j->rc == 0) parse_scan(j);
            else { sprintf(msg, "Scan: %s.", exit_text(j->rc)); set_msg(msg, C_BAD); }
            break;
        case JOB_STATUS:
            if (j->rc == 0) {
                parse_status(j);
                if (status_connected()) {
                    sprintf(msg, "Connected to %s.", kv_get("SSID"));
                    set_msg(msg, C_GOOD);
                } else
                    set_msg("Not connected.", C_WARN);
            } else {
                sprintf(msg, "Status: %s.", exit_text(j->rc));
                set_msg(msg, C_BAD);
            }
            break;
        case JOB_VERSION:
            set_msg("Version shown in the Log page.", C_TEXT);
            break;
        default:
            sprintf(msg, "%s: %s.",
                    j->kind == JOB_CONNECT  ? "Connect" :
                    j->kind == JOB_DISC     ? "Disconnect" :
                    j->kind == JOB_RADIO_ON ? "Radio on" : "Radio off",
                    exit_text(j->rc));
            set_msg(msg, j->rc == 0 ? C_GOOD : C_BAD);
            break;
        }
    }
    if (j->kind == JOB_CONNECT || j->kind == JOB_RADIO_ON)
        auto_notify("RESUME");                   /* 1.1 */
    if (j->kind == JOB_CONNECT || j->kind == JOB_DISC ||
        j->kind == JOB_RADIO_ON || j->kind == JOB_RADIO_OFF) {
        char keep[256];
        int  ok = j->rc == 0;
        strcpy(keep, g_msg);
        req_simple(JOB_STATUS);
        /* keep the action result visible over "Reading status..." */
        set_msg(keep, ok ? C_GOOD : C_BAD);
    }
    WinInvalidateRect(g_client, NULL, FALSE);
}
/* ======================================================================
 * painting
 * ====================================================================== */

static void fill(HPS hps, LONG x1, LONG y1, LONG x2, LONG y2, ULONG clr)
{
    RECTL r;
    if (x2 <= x1 || y2 <= y1) return;
    r.xLeft = x1; r.yBottom = y1; r.xRight = x2; r.yTop = y2;
    WinFillRect(hps, &r, (LONG)clr);
}

/* ---- font setup ---- */

static void font_select(HPS hps, LONG id, UIFONT *f)
{
    if (GpiCreateLogFont(hps, NULL, id, &f->fat) == GPI_ERROR)
        return;
    GpiSetCharSet(hps, id);
    if (f->outline)
        GpiSetCharBox(hps, &f->box);
}

static void font_release(HPS hps, LONG id)
{
    GpiSetCharSet(hps, LCID_DEFAULT);
    GpiDeleteSetId(hps, id);
}

/* Fill *f for "face" at "points" on the device behind hps.  bold asks for
 * the bold simulation when no bold face exists. */
static void font_resolve(HPS hps, const char *face, LONG points, int bold,
                         LONG id, UIFONT *f)
{
    LONG         res[2] = { 96, 96 };
    LONG         n = 0, i, best = -1;
    PFONTMETRICS fm = NULL;
    FONTMETRICS  m;
    HDC          hdc = GpiQueryDevice(hps);

    if (hdc)
        DevQueryCaps(hdc, CAPS_HORIZONTAL_FONT_RES, 2L, res);
    memset(f, 0, sizeof(*f));
    f->fat.usRecordLength = sizeof(FATTRS);
    strncpy(f->fat.szFacename, face, FACESIZE - 1);

    n = GpiQueryFonts(hps, QF_PUBLIC, (PSZ)face, &n, sizeof(FONTMETRICS),
                      NULL);
    if (n > 0)
        fm = (PFONTMETRICS)malloc(n * sizeof(FONTMETRICS));
    if (fm && GpiQueryFonts(hps, QF_PUBLIC, (PSZ)face, &n,
                            sizeof(FONTMETRICS), fm) != GPI_ALTERROR) {
        for (i = 0; i < n; ++i) {
            if (fm[i].fsDefn & FM_DEFN_OUTLINE)
                continue;
            if (fm[i].sNominalPointSize == points * 10 &&
                fm[i].sXDeviceRes == res[0] && fm[i].sYDeviceRes == res[1]) {
                best = i;
                break;
            }
        }
        if (best >= 0) {
            f->fat.lMatch = fm[best].lMatch;
            f->fat.lMaxBaselineExt = fm[best].lMaxBaselineExt;
            f->fat.lAveCharWidth = fm[best].lAveCharWidth;
        } else {
            for (i = 0; i < n; ++i)
                if (fm[i].fsDefn & FM_DEFN_OUTLINE)
                    break;
            if (i == n)            /* bitmap-only face, no exact size */
                strcpy(f->fat.szFacename, "Helvetica");
        }
    }
    free(fm);

    if (best < 0) {
        f->outline = 1;
        f->fat.fsFontUse = FATTR_FONTUSE_OUTLINE;
        f->box.cx = f->box.cy = MAKEFIXED(points * res[1] / 72L, 0);
    }
    if (bold)
        f->fat.fsSelection = FATTR_SEL_BOLD;

    font_select(hps, id, f);
    if (GpiQueryFontMetrics(hps, sizeof(m), &m)) {
        f->height = m.lMaxBaselineExt + m.lExternalLeading;
        f->desc = m.lMaxDescender;
    }
    if (f->height <= 0) { f->height = 16; f->desc = 4; }
    font_release(hps, id);
}

static LONG text_w_hps(HPS hps, const char *s)
{
    POINTL box[TXTBOX_COUNT];
    if (!s || !*s) return 0;
    if (!GpiQueryTextBox(hps, (LONG)strlen(s), (PCH)s, TXTBOX_COUNT, box))
        return (LONG)strlen(s) * M_line / 2;
    return box[TXTBOX_CONCAT].x;
}

/* widest of a NULL-terminated list, in the UI font */
static LONG widest(HWND hwnd, const char **list)
{
    HPS  hps = WinGetPS(hwnd);
    LONG w = 0, t;
    font_select(hps, FONT_UI, &g_fui);
    for (; *list; ++list)
        if ((t = text_w_hps(hps, *list)) > w)
            w = t;
    font_release(hps, FONT_UI);
    WinReleasePS(hps);
    return w;
}

/* 0.4: width in the title font (the sidebar "SSIDConnect" was measured
 * in the UI font in 0.3 and was cut off). */
static LONG title_w(HWND hwnd, const char *s)
{
    HPS  hps = WinGetPS(hwnd);
    LONG w;
    font_select(hps, FONT_TITLE, &g_ftitle);
    w = text_w_hps(hps, s);
    font_release(hps, FONT_TITLE);
    WinReleasePS(hps);
    return w;
}

/* 0.4: is there a bitmap "face" at "points" for this display? */
static int bitmap_size_exists(HWND hwnd, const char *face, LONG points)
{
    HPS          hps = WinGetPS(hwnd);
    HDC          hdc = GpiQueryDevice(hps);
    LONG         res[2] = { 96, 96 }, n = 0, i;
    PFONTMETRICS fm;
    int          found = 0;

    if (hdc)
        DevQueryCaps(hdc, CAPS_HORIZONTAL_FONT_RES, 2L, res);
    n = GpiQueryFonts(hps, QF_PUBLIC, (PSZ)face, &n, sizeof(FONTMETRICS),
                      NULL);
    fm = n > 0 ? (PFONTMETRICS)malloc(n * sizeof(FONTMETRICS)) : NULL;
    if (fm && GpiQueryFonts(hps, QF_PUBLIC, (PSZ)face, &n,
                            sizeof(FONTMETRICS), fm) != GPI_ALTERROR)
        for (i = 0; i < n && !found; ++i)
            found = !(fm[i].fsDefn & FM_DEFN_OUTLINE) &&
                    fm[i].sNominalPointSize == points * 10 &&
                    fm[i].sXDeviceRes == res[0] &&
                    fm[i].sYDeviceRes == res[1];
    free(fm);
    WinReleasePS(hps);
    return found;
}

/* 0.4: log font: saved LogFont, else System VIO at the UI point size when
 * that bitmap exists, else Courier at the UI point size. */
static void log_font_choose(HWND hwnd)
{
    LONG pts = strtol(g_font_pp, NULL, 10);
    g_logfont_pp[0] = 0;
    ini_get("LogFont", g_logfont_pp, sizeof(g_logfont_pp));
    if (g_logfont_pp[0])
        return;
    if (pts < 4 || pts > 72)
        pts = 9;
    if (bitmap_size_exists(hwnd, "System VIO", pts))
        sprintf(g_logfont_pp, "%ld.System VIO", pts);
    else
        sprintf(g_logfont_pp, "%ld.Courier", pts);
}

/* 0.3: start-up font: the one saved from a Font Palette drop, else the
 * desktop's PM_SystemFonts -> DefaultFont, else 9.WarpSans. */
static void font_initial(void)
{
    char buf[80];
    buf[0] = 0;
    ini_get("Font", buf, sizeof(buf));
    if (!buf[0])
        PrfQueryProfileString(HINI_USERPROFILE, "PM_SystemFonts",
                              "DefaultFont", "9.WarpSans", buf, sizeof(buf));
    if (buf[0]) {
        strncpy(g_font_pp, buf, sizeof(g_font_pp) - 1);
        g_font_pp[sizeof(g_font_pp) - 1] = 0;
    }
}

static void fonts_init(HWND hwnd)
{
    char  face[80];
    char *dot;
    LONG  pts = 9;
    HPS   hps;
    static const char *side[] = { "SSIDConnect", "for SSIDCONNECT.EXE",
        "Networks", "Status", "Log", "Settings", NULL };
    static const char *form[] = { "Saved", "SSID", "Security", "Password",
                                  "DHCP",
                                  "IP address", "Gateway", NULL };
    static const char *set[] = { "Program (SSIDCONNECT.EXE)",
        "TCP/IP interface (lanN)", "GenMAC device", "Link timeout (seconds)",
        "DHCP launcher", "Auto-refresh status (s, 0=off)",
        "Auto-connect check (seconds)", NULL };
    static const char *sum[] = { "Link", "SSID", "BSSID", "Channel",
        "Signal", "Security", "IP address", NULL };

    /* 0.3: g_font_pp holds the font to use (see font_initial and
     * apply_font); it is checked and normalised here. */
    strncpy(face, g_font_pp, sizeof(face) - 1);
    face[sizeof(face) - 1] = 0;
    pts = strtol(face, &dot, 10);
    if (pts < 4 || pts > 72 || *dot != '.' || !dot[1]) {
        strcpy(face, "9.WarpSans");
        pts = 9;
        dot = face + 1;
    }
    strncpy(g_font_pp, face, sizeof(g_font_pp) - 1);
    memmove(face, dot + 1, strlen(dot + 1) + 1);
    /* "WarpSans.Bold" style attributes are not part of the face name */
    if ((dot = strchr(face, '.')) != NULL)
        *dot = 0;

    hps = WinGetPS(hwnd);
    font_resolve(hps, face, pts, 0, FONT_UI, &g_fui);
    font_resolve(hps, "Helvetica", pts * 3 / 2, 1, FONT_TITLE, &g_ftitle);
    WinReleasePS(hps);

    M_line    = g_fui.height;
    M_gap     = M_line / 3 > 4 ? M_line / 3 : 4;
    M_ctl     = M_line + M_gap + 2;
    M_status  = M_line + M_gap;
    M_header  = g_ftitle.height + M_line + M_gap * 2;
    M_panel   = M_line + M_gap * 2 + 9 * (M_ctl + M_gap);   /* 1.1: 9 rows */
    M_sidebar = widest(hwnd, side);
    {
        LONG tw = title_w(hwnd, "SSIDConnect");
        if (tw > M_sidebar)
            M_sidebar = tw;
    }
    M_sidebar += 3 * M_gap + 8;
    M_form_lbl = widest(hwnd, form) + M_gap * 2;
    M_set_lbl  = widest(hwnd, set) + M_gap * 2;
    M_sum_key  = widest(hwnd, sum) + M_gap * 2;
}

/* Draw s with its line box starting at y (bottom of the line), clipped at
 * xmax.  The UI font must be selected. */
static void text(HPS hps, LONG x, LONG y, LONG xmax, const char *s,
                 ULONG clr)
{
    POINTL pt;
    RECTL  clip;
    if (!s || !*s || xmax <= x) return;
    pt.x = x; pt.y = y + g_fui.desc;
    clip.xLeft = x; clip.xRight = xmax;
    clip.yBottom = y; clip.yTop = y + M_line;
    GpiSetColor(hps, (LONG)clr);
    GpiCharStringPosAt(hps, &pt, &clip, CHS_CLIP, (LONG)strlen(s), (PCH)s,
                       NULL);
}

/* Title font; line box starts at y. */
static void big_text(HPS hps, LONG x, LONG y, LONG xmax, const char *s,
                     ULONG clr)
{
    POINTL pt;
    RECTL  clip;
    if (!s || !*s || xmax <= x) return;
    font_select(hps, FONT_TITLE, &g_ftitle);
    pt.x = x; pt.y = y + g_ftitle.desc;
    clip.xLeft = x; clip.xRight = xmax;
    clip.yBottom = y; clip.yTop = y + g_ftitle.height;
    GpiSetColor(hps, (LONG)clr);
    GpiCharStringPosAt(hps, &pt, &clip, CHS_CLIP, (LONG)strlen(s), (PCH)s,
                       NULL);
    font_release(hps, FONT_TITLE);
    font_select(hps, FONT_UI, &g_fui);
}

/* 5 bars, fitted to one text line starting at y; returns the width */
static LONG signal_bars(HPS hps, LONG x, LONG y, int bars)
{
    LONG step = M_line / 4 > 4 ? M_line / 4 : 4;
    LONG top = M_line - 2;
    int  i;
    for (i = 0; i < 5; ++i)
        fill(hps, x + i * step, y + 2, x + i * step + step - 2,
             y + 2 + top * (i + 1) / 5, i < bars ? C_GOOD : C_BAR_OFF);
    return 5 * step;
}

/* 16-segment meter in one text line; returns the width */
static LONG level_meter(HPS hps, LONG x, LONG y, long dbm)
{
    LONG seg = M_line / 2 > 5 ? M_line / 2 : 5;
    int  i, on = (int)((dbm + 90) * 16 / 60);
    if (on < 0) on = 0;
    if (on > 16) on = 16;
    for (i = 0; i < 16; ++i)
        fill(hps, x + i * seg, y + M_line / 4, x + i * seg + seg - 2,
             y + M_line - M_line / 4, i < on ? C_GOOD : C_BAR_OFF);
    return 16 * seg;
}

/* column x positions for the network list, as fractions of its width */
static LONG col_x(int c, LONG x0, LONG w)
{
    static const int pct[7] = { 0, 33, 53, 65, 73, 85, 100 };
    return x0 + w * pct[c] / 100;
}

static void paint_summary(HPS hps, LONG x, LONG top, LONG xmax)
{
    static const char *keys[] = { "Link", "SSID", "BSSID", "Channel",
                                  "Signal", "Security", "IP address" };
    LONG y = top - M_gap - M_line;
    LONG vx = x + M_sum_key;
    int  i;

    text(hps, x, y, xmax, "CURRENT STATUS", C_ACCENT);
    y -= M_line + M_gap / 2;
    if (!g_have_status) {
        text(hps, x, y, xmax, "No status yet (Refresh on the Status page).",
             C_DIM);
        return;
    }
    for (i = 0; i < 7 && y >= L_yb + M_gap / 2; ++i, y -= M_line) {
        const char *v = kv_get(keys[i]);
        ULONG clr = C_TEXT;
        text(hps, x, y, vx - M_gap, keys[i], C_DIM);
        if (i == 0)
            clr = status_connected() ? C_GOOD : C_WARN;
        if (i == 4 && strstr(v, "dBm")) {
            LONG w = level_meter(hps, vx, y, strtol(v, NULL, 10));
            text(hps, vx + w + M_gap, y, xmax, v, C_TEXT);
            continue;
        }
        text(hps, vx, y, xmax, v[0] ? v : "-", clr);
    }
}

static void paint(HWND hwnd)
{
    static const char *titles[PG_COUNT] = {
        "Wireless networks", "Connection status", "Log", "Settings" };
    RECTL rc;
    HPS   hps = WinBeginPaint(hwnd, NULLHANDLE, &rc);
    char  sub[300];
    LONG  i, x0 = L_x0, x1 = L_x1, y, x;

    GpiCreateLogColorTable(hps, 0, LCOLF_RGB, 0, 0, NULL);
    font_select(hps, FONT_UI, &g_fui);
    fill(hps, 0, 0, g_W, g_H, C_BG);

    /* sidebar: title block, then the nav buttons placed by layout() */
    fill(hps, 4, M_status + 4, M_sidebar, g_H - 4, C_SIDEBAR);
    y = g_H - M_gap - g_ftitle.height;
    big_text(hps, M_gap + 4, y, M_sidebar - 2, "SSIDConnect", C_TEXT);
    y -= M_line;
    text(hps, M_gap + 4, y, M_sidebar - 2, "GUI " APP_VERSION, C_DIM);
    y -= M_line;
    text(hps, M_gap + 4, y, M_sidebar - 2, "for SSIDCONNECT.EXE", C_DIM);
    {
        LONG by = g_H - M_gap - g_ftitle.height - 2 * M_line - 2 * M_gap -
                  (g_page + 1) * (M_ctl + M_gap / 2);
        fill(hps, 6, by, 10, by + M_ctl, C_ACCENT);
    }

    /* header */
    fill(hps, x0, L_yt - M_header, x1, L_yt, C_PANEL);
    big_text(hps, x0 + M_gap * 2, L_yt - M_gap - g_ftitle.height,
             x1 - M_gap, titles[g_page], C_TEXT);
    if (g_running)
        sprintf(sub, "Running: ssidconnect %s", g_running->shown);
    else if (status_connected())
        sprintf(sub, "Connected to %s.", kv_get("SSID"));
    else if (g_have_status)
        strcpy(sub, "Not connected.");
    else
        strcpy(sub, "");
    text(hps, x0 + M_gap * 2, L_yt - M_header + M_gap, x1 - 8 * M_line,
         sub, g_running ? C_ACCENT : status_connected() ? C_GOOD : C_WARN);

    switch (g_page) {
    case PG_NET: {
        static const char *cols[6] = { "SSID", "BSSID", "Band", "Channel",
                                       "Signal", "Security" };
        LONG w = x1 - x0;
        fill(hps, x0, L_list_top, x1, L_list_top + M_line + M_gap, C_PANEL2);
        for (i = 0; i < 6; ++i)
            text(hps, col_x((int)i, x0, w) + M_gap, L_list_top + M_gap / 2,
                 col_x((int)i + 1, x0, w), cols[i], C_TEXT);
        fill(hps, x0, L_yb, x1, L_panel_top, C_PANEL);
        text(hps, x0 + M_gap, L_panel_top - M_gap - M_line, L_mid,
             "CONNECT", C_ACCENT);
        fill(hps, L_mid, L_yb + M_gap, L_mid + 1, L_panel_top - M_gap,
             C_PANEL2);
        paint_summary(hps, L_mid + M_gap * 2, L_panel_top, x1 - M_gap);
        break;
    }
    case PG_STATUS: {
        LONG kw = 0, t, vx;
        y = L_yt - M_header - M_gap * 2 - M_line;
        fill(hps, x0, L_yb + M_ctl + M_gap, x1, L_yt - M_header - M_gap,
             C_PANEL);
        for (i = 0; i < g_nkv; ++i)
            if ((t = text_w_hps(hps, g_kv[i].k)) > kw)
                kw = t;
        vx = x0 + M_gap * 3 + kw + M_gap * 2;
        if (!g_have_status)
            text(hps, x0 + M_gap * 3, y, x1, "No status read yet.", C_DIM);
        for (i = 0; i < g_nkv && y > L_yb + M_ctl + M_gap; ++i, y -= M_line) {
            ULONG clr = C_TEXT;
            text(hps, x0 + M_gap * 3, y, vx - M_gap, g_kv[i].k, C_DIM);
            if (stricmp(g_kv[i].k, "Link") == 0)
                clr = status_connected() ? C_GOOD : C_WARN;
            if (stricmp(g_kv[i].k, "Signal") == 0 && strstr(g_kv[i].v, "dBm")) {
                LONG w = level_meter(hps, vx, y, strtol(g_kv[i].v, NULL, 10));
                text(hps, vx + w + M_gap, y, x1 - M_gap, g_kv[i].v, C_TEXT);
                continue;
            }
            text(hps, vx, y, x1 - M_gap, g_kv[i].v, clr);
        }
        break;
    }
    case PG_SET:
        fill(hps, x0, L_yb + M_ctl + M_gap, x1, L_yt - M_header - M_gap,
             C_PANEL);
        text(hps, x0 + M_gap * 3, L_yb + M_ctl + M_gap * 2, x1 - M_gap,
             "Settings are stored in OS2.INI under " APP_NAME
             "; saved connections (with passwords, in clear text) under "
             PROF_APP ".", C_DIM);
        break;
    default:
        break;
    }

    /* status bar: measured segments, separated by M_gap * 3 */
    fill(hps, 4, 2, g_W - 4, M_status, C_SIDEBAR);
    y = 2 + (M_status - 2 - M_line) / 2;
    x = M_gap * 2;
    sprintf(sub, "%s %s", g_dev, g_iface);
    text(hps, x, y, g_W, sub, C_DIM);
    x += text_w_hps(hps, sub) + M_gap * 3;
    sprintf(sub, "%d network%s", g_nnets, g_nnets == 1 ? "" : "s");
    text(hps, x, y, g_W, sub, C_DIM);
    x += text_w_hps(hps, sub) + M_gap * 3;
    {
        LONG rx = g_W - M_gap * 2;
        if (g_have_status) {
            const char *r = kv_get("Radio");
            sprintf(sub, "Radio: %.3s", r[0] ? r : "?");
            rx -= text_w_hps(hps, sub);
            text(hps, rx, y, g_W - 4, sub,
                 strnicmp(r, "on", 2) == 0 ? C_GOOD : C_WARN);
            rx -= M_gap * 3;
        }
        text(hps, x, y, rx, g_msg, g_msg_clr);
    }
    font_release(hps, FONT_UI);
    WinEndPaint(hps);
}

/* owner-drawn network list row */
static void draw_net_item(POWNERITEM oi)
{
    HPS   hps = oi->hps;
    RECTL r = oi->rclItem;
    LONG  w = r.xRight - r.xLeft;
    LONG  y = r.yBottom + (r.yTop - r.yBottom - M_line) / 2;
    long  i = (long)oi->hItem;
    int   sel = oi->fsState;
    char  t[24];
    NET  *n;
    const char *cur = kv_get("BSSID");

    GpiCreateLogColorTable(hps, 0, LCOLF_RGB, 0, 0, NULL);
    font_select(hps, FONT_UI, &g_fui);
    fill(hps, r.xLeft, r.yBottom, r.xRight, r.yTop, sel ? C_SEL : C_PANEL);
    if (i >= 0 && i < g_nnets) {
        LONG bw;
        n = &g_nets[i];
        text(hps, col_x(0, r.xLeft, w) + M_gap, y, col_x(1, r.xLeft, w) - M_gap,
             n->ssid, status_connected() && stricmp(cur, n->bssid) == 0 ?
             C_GOOD : C_TEXT);
        text(hps, col_x(1, r.xLeft, w) + M_gap, y, col_x(2, r.xLeft, w) - M_gap,
             n->bssid, C_TEXT);
        text(hps, col_x(2, r.xLeft, w) + M_gap, y, col_x(3, r.xLeft, w) - M_gap,
             band_of(n->freq), C_TEXT);
        sprintf(t, "%lu", n->channel);
        text(hps, col_x(3, r.xLeft, w) + M_gap, y, col_x(4, r.xLeft, w) - M_gap,
             t, C_TEXT);
        bw = signal_bars(hps, col_x(4, r.xLeft, w) + M_gap, y,
                         bars_of(n->rssi));
        sprintf(t, "%ld dBm", n->rssi);
        text(hps, col_x(4, r.xLeft, w) + M_gap * 2 + bw, y,
             col_x(5, r.xLeft, w) - M_gap, t, C_DIM);
        text(hps, col_x(5, r.xLeft, w) + M_gap, y, r.xRight,
             n->secured ? "Secured" : "Open",
             n->secured ? C_WARN : C_TEXT);
    }
    font_release(hps, FONT_UI);
    GpiCreateLogColorTable(hps, LCOL_RESET, LCOLF_INDRGB, 0, 0, NULL);
    oi->fsState = oi->fsStateOld = FALSE;   /* we drew the selection */
}

/* ======================================================================
 * layout
 * ====================================================================== */

static void layout(LONG W, LONG H)
{
    LONG x0, x1, yb, yt, bw, i, row, lx, ew, ex, step, drop;
    static const USHORT nb[6] = { ID_BTN_SCAN, ID_BTN_CACHE, ID_BTN_CONNECT,
                                  ID_BTN_DISC, ID_BTN_RADIOON,
                                  ID_BTN_RADIOOFF };
    static const char *stop[] = { "Stop", NULL };
    static const char *btns[] = { "Refresh", "Clear log", "Save settings",
                                  NULL };
    static const char *ver[] = { "SSIDCONNECT version", NULL };
    static const char *fnt[] = { "Use desktop font", NULL };
    static const char *mask_lbl[] = { "Netmask", "DNS", NULL };
    static const char *show_lbl[] = { "Show", NULL };
    static const char *psave_lbl[] = { "Save", NULL };
    static const char *pdel_lbl[] = { "Delete", NULL };
    static const char *pconn_lbl[] = { "Connect saved", NULL };
    static const char *prio_lbl[] = { "Priority", NULL };

    g_W = W; g_H = H;
    x0 = L_x0 = M_sidebar + M_gap * 2;
    x1 = L_x1 = W - M_gap * 2;
    yb = L_yb = M_status + M_gap;
    yt = L_yt = H - M_gap;
    step = M_ctl + M_gap;
    drop = M_ctl + 5 * M_line + M_gap;   /* combo: entry + 5 list rows */

    row = H - M_gap - g_ftitle.height - 2 * M_line - 2 * M_gap;
    for (i = 0; i < PG_COUNT; ++i)
        place((USHORT)(ID_NAV0 + i), 14, row - (i + 1) * (M_ctl + M_gap / 2),
              M_sidebar - 18, M_ctl);
    bw = widest(g_client, stop) + M_gap * 4;
    place(ID_BTN_STOP, x1 - M_gap - bw, yt - M_header + M_gap, bw, M_ctl);

    /* networks page */
    L_panel_top = yb + M_panel;
    L_mid = x0 + (x1 - x0) / 2;
    bw = (x1 - x0 - 5 * M_gap) / 6;
    for (i = 0; i < 6; ++i)
        place(nb[i], x0 + i * (bw + M_gap), L_panel_top + M_gap, bw, M_ctl);
    L_list_top = yt - M_header - M_gap - (M_line + M_gap);
    place(ID_LIST, x0, L_panel_top + M_gap * 2 + M_ctl, x1 - x0,
          L_list_top - (L_panel_top + M_gap * 2 + M_ctl));

    lx = x0 + M_gap;
    ex = lx + M_form_lbl;
    ew = L_mid - M_gap * 2 - ex;
    row = L_panel_top - M_gap - M_line - M_gap - M_ctl;
    {   /* 0.7: Saved [list........] [Save] [Delete] [Connect saved] */
        LONG bs = widest(g_client, psave_lbl) + M_gap * 3;
        LONG bd = widest(g_client, pdel_lbl) + M_gap * 3;
        LONG bc = widest(g_client, pconn_lbl) + M_gap * 3;
        LONG cw = ew - bs - bd - bc - 3 * M_gap;
        place(ID_ST_SAVED, lx, row, M_form_lbl - M_gap, M_ctl);
        place(ID_CB_SAVED, ex, row + M_ctl - drop, cw, drop);
        place(ID_BTN_PSAVE, ex + cw + M_gap, row, bs, M_ctl);
        place(ID_BTN_PDEL, ex + cw + bs + 2 * M_gap, row, bd, M_ctl);
        place(ID_BTN_PCONN, ex + cw + bs + bd + 3 * M_gap, row, bc, M_ctl);
    }
    row -= step;
    place(ID_ST_SSID, lx, row, M_form_lbl - M_gap, M_ctl);
    place(ID_E_SSID, ex, row, ew, M_ctl);
    row -= step;
    place(ID_ST_SEC, lx, row, M_form_lbl - M_gap, M_ctl);
    place(ID_CB_SEC, ex, row + M_ctl - drop, ew, drop);
    row -= step;
    place(ID_ST_PASS, lx, row, M_form_lbl - M_gap, M_ctl);
    {   /* 0.7: [password......] [ ] Show */
        LONG sw = widest(g_client, show_lbl) + M_line + M_gap * 2;
        place(ID_E_PASS, ex, row, ew - sw - M_gap, M_ctl);
        place(ID_E_PASSV, ex, row, ew - sw - M_gap, M_ctl);   /* 0.8 */
        place(ID_CK_SHOWPW, ex + ew - sw, row, sw, M_ctl);
    }
    row -= step;
    place(ID_ST_CDHCP, lx, row, M_form_lbl - M_gap, M_ctl);
    place(ID_CB_CDHCP, ex, row + M_ctl - drop, ew, drop);
    row -= step;
    {   /* 0.5: IP address [....]  Netmask [....] */
        LONG mw = widest(g_client, mask_lbl) + M_gap;
        LONG fw = (ew - mw - M_gap) / 2;
        place(ID_ST_IP, lx, row, M_form_lbl - M_gap, M_ctl);
        place(ID_E_IP, ex, row, fw, M_ctl);
        place(ID_ST_MASK, ex + fw + M_gap, row, mw, M_ctl);
        place(ID_E_MASK, ex + fw + M_gap + mw, row, ew - fw - M_gap - mw,
              M_ctl);
        row -= step;
        /* 0.6: Gateway [....]  DNS [....] (up to 3, comma separated) */
        place(ID_ST_GW, lx, row, M_form_lbl - M_gap, M_ctl);
        place(ID_E_GW, ex, row, fw, M_ctl);
        place(ID_ST_DNS, ex + fw + M_gap, row, mw, M_ctl);
        place(ID_E_DNS, ex + fw + M_gap + mw, row, ew - fw - M_gap - mw,
              M_ctl);
    }
    row -= step;
    i = (L_mid - M_gap * 2 - lx) / 2;
    place(ID_CK_LOCK, lx, row, i - M_gap, M_ctl);
    place(ID_CK_SD, lx + i, row, L_mid - M_gap * 2 - (lx + i), M_ctl);
    row -= step;
    {   /* 1.1: [x] Auto-connect (SSIDAUTO)   Priority [..] */
        LONG pw = widest(g_client, prio_lbl) + M_gap;
        LONG fw = 3 * M_line;
        place(ID_CK_PAUTO, lx, row, L_mid - M_gap * 2 - lx - pw - fw - M_gap,
              M_ctl);
        place(ID_ST_PRIO, L_mid - M_gap * 2 - fw - pw, row, pw, M_ctl);
        place(ID_E_PRIO, L_mid - M_gap * 2 - fw, row, fw, M_ctl);
    }

    /* bottom button rows on the other pages: sized to their text */
    bw = widest(g_client, btns) + M_gap * 4;
    place(ID_BTN_REFRESH, x0, yb, bw, M_ctl);
    place(ID_BTN_CLEAR, x0, yb, bw, M_ctl);
    place(ID_BTN_SAVE, x0, yb, bw, M_ctl);
    i = widest(g_client, ver) +
        M_gap * 4;
    place(ID_BTN_VER, x0 + bw + M_gap, yb, i, M_ctl);
    place(ID_BTN_FONT, x0 + bw + i + M_gap * 2, yb,
          widest(g_client, fnt) + M_gap * 4, M_ctl);

    /* log page */
    place(ID_MLE, x0, yb + M_ctl + M_gap, x1 - x0,
          yt - M_header - M_gap - (yb + M_ctl + M_gap));

    /* settings page */
    lx = x0 + M_gap * 3;
    ex = lx + M_set_lbl;
    ew = x1 - M_gap * 3 - ex;
    if (ew > 40 * M_line / 2) ew = 40 * M_line / 2;
    bw = 7 * M_line / 2;                  /* short numeric fields */
    row = yt - M_header - M_gap * 2 - M_ctl;
    place(ID_ST_PROG, lx, row, M_set_lbl - M_gap, M_ctl);
    place(ID_E_PROG, ex, row, ew, M_ctl);
    row -= step;
    place(ID_ST_IFACE, lx, row, M_set_lbl - M_gap, M_ctl);
    place(ID_E_IFACE, ex, row, bw, M_ctl);
    row -= step;
    place(ID_ST_DEV, lx, row, M_set_lbl - M_gap, M_ctl);
    place(ID_E_DEV, ex, row, ew, M_ctl);
    row -= step;
    place(ID_ST_TIMEOUT, lx, row, M_set_lbl - M_gap, M_ctl);
    place(ID_E_TIMEOUT, ex, row, bw, M_ctl);
    row -= step;
    place(ID_ST_DHCP, lx, row, M_set_lbl - M_gap, M_ctl);
    place(ID_CB_DHCP, ex, row + M_ctl - drop, bw * 2, drop);
    row -= step;
    place(ID_ST_AUTO, lx, row, M_set_lbl - M_gap, M_ctl);
    place(ID_E_AUTO, ex, row, bw, M_ctl);
    row -= step;                          /* 1.1: SSIDAUTO */
    place(ID_CK_AUTOCONN, lx, row, ew + M_set_lbl, M_ctl);
    row -= step;
    place(ID_ST_AINT, lx, row, M_set_lbl - M_gap, M_ctl);
    place(ID_E_AINT, ex, row, bw, M_ctl);
}

/* ======================================================================
 * window procedure
 * ====================================================================== */

static void create_controls(void)
{
    static const char *nav[PG_COUNT] = { "Networks", "Status", "Log",
                                         "Settings" };
    int i;
    HWND h;

    for (i = 0; i < PG_COUNT; ++i)
        mk_button(nav[i], (USHORT)(ID_NAV0 + i), PG_ALL);
    mk_button("Stop", ID_BTN_STOP, PG_ALL);

    h = mk(WC_LISTBOX, "", LS_OWNERDRAW | LS_NOADJUSTPOS, ID_LIST, PG_NET,
           C_TEXT, C_PANEL);
    mk_button("Scan", ID_BTN_SCAN, PG_NET);
    mk_button("Cached list", ID_BTN_CACHE, PG_NET);
    mk_button("Connect", ID_BTN_CONNECT, PG_NET);
    mk_button("Disconnect", ID_BTN_DISC, PG_NET);
    mk_button("Radio on", ID_BTN_RADIOON, PG_NET);
    mk_button("Radio off", ID_BTN_RADIOOFF, PG_NET);
    mk_label("Saved", ID_ST_SAVED, PG_NET);            /* 0.7 */
    mk_combo(ID_CB_SAVED, PG_NET, NULL, 0);
    mk_button("Save", ID_BTN_PSAVE, PG_NET);
    mk_button("Delete", ID_BTN_PDEL, PG_NET);
    mk_button("Connect saved", ID_BTN_PCONN, PG_NET);
    mk_label("SSID", ID_ST_SSID, PG_NET);
    mk_entry(ID_E_SSID, PG_NET, 32, 0);
    mk_label("Security", ID_ST_SEC, PG_NET);
    mk_combo(ID_CB_SEC, PG_NET, sec_names, 4);
    mk_label("Password", ID_ST_PASS, PG_NET);
    mk_entry(ID_E_PASS, PG_NET, 64, ES_UNREADABLE);
    mk_entry(ID_E_PASSV, PG_NET, 64, 0);      /* 0.8: plain, for Show */
    mk(WC_BUTTON, "Show", BS_AUTOCHECKBOX, ID_CK_SHOWPW, PG_NET,
       C_TEXT, C_PANEL);                                  /* 0.7: hidden */
    mk_label("DHCP", ID_ST_CDHCP, PG_NET);
    mk_combo(ID_CB_CDHCP, PG_NET, cdhcp_names, 4);
    mk_label("IP address", ID_ST_IP, PG_NET);
    mk_entry(ID_E_IP, PG_NET, 15, 0);
    mk_label("Netmask", ID_ST_MASK, PG_NET);
    mk_entry(ID_E_MASK, PG_NET, 15, 0);
    mk_label("Gateway", ID_ST_GW, PG_NET);
    mk_entry(ID_E_GW, PG_NET, 15, 0);
    mk_label("DNS", ID_ST_DNS, PG_NET);
    mk_entry(ID_E_DNS, PG_NET, 50, 0);
    mk(WC_BUTTON, "Only the selected BSSID", BS_AUTOCHECKBOX, ID_CK_LOCK,
       PG_NET, C_TEXT, C_PANEL);
    mk(WC_BUTTON, "Restart DHCP (/SD)", BS_AUTOCHECKBOX, ID_CK_SD, PG_NET,
       C_TEXT, C_PANEL);
    mk(WC_BUTTON, "Auto-connect to this network (SSIDAUTO)", BS_AUTOCHECKBOX,
       ID_CK_PAUTO, PG_NET, C_TEXT, C_PANEL);              /* 1.1 */
    mk_label("Priority", ID_ST_PRIO, PG_NET);
    mk_entry(ID_E_PRIO, PG_NET, 2, 0);

    mk_button("Refresh", ID_BTN_REFRESH, PG_STATUS);

    h = mk(WC_MLE, "", MLS_READONLY | MLS_VSCROLL | MLS_HSCROLL | MLS_BORDER,
           ID_MLE, PG_LOG, C_TEXT, C_ENTRY_BG);
    if (h) {
        MENUITEM mi;
        static const struct { USHORT id; const char *text; } items[] = {
            { ID_LOG_COPY,   "~Copy" },
            { ID_LOG_SELALL, "Select ~all" },
            { ID_LOG_CLEAR,  "C~lear log" }
        };
        log_font_choose(g_client);
        g_applying_font = 1;
        WinSetPresParam(h, PP_FONTNAMESIZE, strlen(g_logfont_pp) + 1,
                        (PVOID)g_logfont_pp);
        g_applying_font = 0;
        /* 0.4: pop-up menu for the log (owner: client, for WM_COMMAND) */
        g_logmenu = WinCreateWindow(HWND_OBJECT, WC_MENU, "", 0, 0, 0, 0, 0,
                                    g_client, HWND_TOP, ID_LOGMENU, NULL,
                                    NULL);
        for (i = 0; g_logmenu && i < 3; ++i) {
            memset(&mi, 0, sizeof(mi));
            mi.iPosition = MIT_END;
            mi.afStyle = MIS_TEXT;
            mi.id = items[i].id;
            WinSendMsg(g_logmenu, MM_INSERTITEM, MPFROMP(&mi),
                       MPFROMP(items[i].text));
        }
        WinSendMsg(h, MLM_FORMAT, MPFROMSHORT(MLFIE_NOTRANS), 0);
        WinSendMsg(h, MLM_SETTEXTLIMIT, MPFROMLONG(256L * 1024L), 0);
    }
    mk_button("Clear log", ID_BTN_CLEAR, PG_LOG);

    mk_label("Program (SSIDCONNECT.EXE)", ID_ST_PROG, PG_SET);
    mk_entry(ID_E_PROG, PG_SET, CCHMAXPATH - 1, 0);
    mk_label("TCP/IP interface (lanN)", ID_ST_IFACE, PG_SET);
    mk_entry(ID_E_IFACE, PG_SET, 15, 0);
    mk_label("GenMAC device", ID_ST_DEV, PG_SET);
    mk_entry(ID_E_DEV, PG_SET, 63, 0);
    mk_label("Link timeout (seconds)", ID_ST_TIMEOUT, PG_SET);
    mk_entry(ID_E_TIMEOUT, PG_SET, 3, 0);
    mk_label("DHCP launcher", ID_ST_DHCP, PG_SET);
    mk_combo(ID_CB_DHCP, PG_SET, dhcp_names, 4);
    mk_label("Auto-refresh status (s, 0=off)", ID_ST_AUTO, PG_SET);
    mk_entry(ID_E_AUTO, PG_SET, 4, 0);
    mk(WC_BUTTON, "Auto-connect saved networks (SSIDAUTO.EXE must be running)",
       BS_AUTOCHECKBOX, ID_CK_AUTOCONN, PG_SET, C_TEXT, C_PANEL);   /* 1.1 */
    mk_label("Auto-connect check (seconds)", ID_ST_AINT, PG_SET);
    mk_entry(ID_E_AINT, PG_SET, 4, 0);
    mk_button("Save settings", ID_BTN_SAVE, PG_SET);
    mk_button("SSIDCONNECT version", ID_BTN_VER, PG_SET);
    mk_button("Use desktop font", ID_BTN_FONT, PG_SET);
}

static void list_selected(void)
{
    SHORT idx = SHORT1FROMMR(WinSendMsg(ctl(ID_LIST), LM_QUERYSELECTION,
                                        MPFROMSHORT(LIT_FIRST), 0));
    long  i;
    if (idx < 0) return;
    i = LONGFROMMR(WinSendMsg(ctl(ID_LIST), LM_QUERYITEMHANDLE,
                              MPFROMSHORT(idx), 0));
    if (i < 0 || i >= g_nnets) return;
    if (strcmp(g_nets[i].ssid, "<hidden>") != 0)
        WinSetWindowText(ctl(ID_E_SSID), g_nets[i].ssid);
    strcpy(g_sel_bssid, g_nets[i].bssid);
    if (!g_nets[i].secured)
        combo_set(ID_CB_SEC, SEC_OPEN);
    else if (combo_sel(ID_CB_SEC) == SEC_OPEN)
        combo_set(ID_CB_SEC, g_last_sec != SEC_OPEN ? g_last_sec : SEC_IWPA2);
}

/* 0.3: make pp the window font: measure it, put it on every subclassed
 * control (including the combo boxes' list and entry parts), resize the
 * owner-drawn list rows, lay out again and repaint.  save != 0 stores it
 * in OS2.INI. */
static void apply_font(const char *pp, int save)
{
    RECTL r;
    int   i;

    if (!pp || !*pp)
        return;
    strncpy(g_font_pp, pp, sizeof(g_font_pp) - 1);
    g_font_pp[sizeof(g_font_pp) - 1] = 0;
    fonts_init(g_client);            /* validates; may fall back */

    g_applying_font = 1;
    for (i = 0; i < g_nsubc; ++i)
        if (g_subc[i].hwnd != ctl(ID_MLE))    /* 0.4: log keeps its font */
            WinSetPresParam(g_subc[i].hwnd, PP_FONTNAMESIZE,
                            strlen(g_font_pp) + 1, (PVOID)g_font_pp);
    g_applying_font = 0;

    WinSendMsg(ctl(ID_LIST), LM_SETITEMHEIGHT,
               MPFROMLONG(M_line + M_gap / 2), 0);
    WinQueryWindowRect(g_client, &r);
    layout(r.xRight - r.xLeft, r.yTop - r.yBottom);
    WinInvalidateRect(g_client, NULL, TRUE);
    if (save)
        ini_put("Font", g_font_pp);
}

static MRESULT EXPENTRY client_proc(HWND hwnd, ULONG msg, MPARAM mp1,
                                    MPARAM mp2)
{
    switch (msg) {
    case WM_CREATE:
        g_client = hwnd;
        font_initial();
        fonts_init(hwnd);
        create_controls();
        settings_to_controls();
        prof_refresh(NULL);                   /* 0.7 */
        show_page(PG_NET);
        set_busy(0);
        WinPostMsg(hwnd, WM_USER + 10, 0, 0);
        return 0;

    case WM_USER + 10:            /* first actions after the window exists */
        apply_timer();
        req_simple(JOB_STATUS);
        req_simple(JOB_CACHE);
        return 0;

    case WM_SIZE:
        layout(SHORT1FROMMP(mp2), SHORT2FROMMP(mp2));
        return 0;

    case WM_PAINT:
        paint(hwnd);
        return 0;

    case WM_ERASEBACKGROUND:
        return (MRESULT)FALSE;

    case WM_MEASUREITEM:
        if (SHORT1FROMMP(mp1) == ID_LIST)
            return MRFROM2SHORT(M_line + M_gap / 2, 0);
        break;

    case WM_DRAWITEM:
        if (SHORT1FROMMP(mp1) == ID_LIST) {
            draw_net_item((POWNERITEM)PVOIDFROMMP(mp2));
            return (MRESULT)TRUE;
        }
        break;

    case WM_CONTROL:
        switch (SHORT1FROMMP(mp1)) {
        case ID_LIST:
            if (SHORT2FROMMP(mp1) == LN_SELECT)
                list_selected();
            else if (SHORT2FROMMP(mp1) == LN_ENTER) {
                list_selected();
                WinSetFocus(HWND_DESKTOP, combo_sel(ID_CB_SEC) == SEC_OPEN ?
                            ctl(ID_BTN_CONNECT) : ctl(ID_E_PASS));
            }
            return 0;
        case ID_CK_SHOWPW:                   /* 0.7 */
            if (SHORT2FROMMP(mp1) == BN_CLICKED)
                pass_show(check_get(ID_CK_SHOWPW));
            return 0;
        case ID_CB_SAVED:                    /* 0.7: pick a saved one */
            if (SHORT2FROMMP(mp1) == CBN_EFCHANGE && !g_prof_loading) {
                char ssid[40];
                prof_selected(ssid, sizeof(ssid));
                if (ssid[0] && prof_load(ssid))
                    set_msg("Saved connection loaded.", C_GOOD);
            }
            return 0;
        case ID_CB_CDHCP:                    /* 0.5 */
            if (SHORT2FROMMP(mp1) == CBN_EFCHANGE)
                cdhcp_sync();
            return 0;
        case ID_CB_SEC:
            /* CBN_EFCHANGE: the drop-down list's entry text changed,
             * which is how a CBS_DROPDOWNLIST reports a new selection. */
            if (SHORT2FROMMP(mp1) == CBN_EFCHANGE)
                WinEnableWindow(ctl(ID_E_PASS),
                                combo_sel(ID_CB_SEC) != SEC_OPEN);
            return 0;
        case ID_CK_SD:
            if (SHORT2FROMMP(mp1) == BN_CLICKED) {
                g_sd = check_get(ID_CK_SD);
                ini_put("StopDHCP", g_sd ? "1" : "0");
            }
            return 0;
        }
        break;

    case WM_COMMAND: {
        USHORT id = SHORT1FROMMP(mp1);
        if (id >= ID_NAV0 && id < ID_NAV0 + PG_COUNT) {
            show_page(id - ID_NAV0);
            return 0;
        }
        switch (id) {
        case ID_BTN_STOP:
            if (g_running && g_running->pid) {
                DosKillProcess(DKP_PROCESS, g_running->pid);
                set_msg("Stop requested.", C_WARN);
            }
            break;
        case ID_BTN_SCAN:     req_simple(JOB_SCAN); break;
        case ID_BTN_CACHE:    req_simple(JOB_CACHE); break;
        case ID_BTN_CONNECT:  req_connect(); break;
        case ID_BTN_PSAVE:    prof_save(); break;         /* 0.7 */
        case ID_BTN_PDEL:     prof_delete(); break;
        case ID_BTN_PCONN: {
            char ssid[40];
            prof_selected(ssid, sizeof(ssid));
            if (!ssid[0])
                set_msg("Select a saved connection first.", C_BAD);
            else if (prof_load(ssid))
                req_connect();
            break;
        }
        case ID_BTN_DISC:     req_disconnect(); break;
        case ID_BTN_RADIOON:  req_simple(JOB_RADIO_ON); break;
        case ID_BTN_RADIOOFF:
            auto_notify("PAUSE");                /* 1.1 */
            req_simple(JOB_RADIO_OFF);
            break;
        case ID_BTN_REFRESH:  req_simple(JOB_STATUS); break;
        case ID_BTN_VER:      req_simple(JOB_VERSION); break;
        case ID_BTN_CLEAR:
        case ID_LOG_CLEAR:
            WinSetWindowText(ctl(ID_MLE), "");
            break;
        case ID_LOG_COPY:                    /* 0.4: log pop-up menu */
            WinSendMsg(ctl(ID_MLE), MLM_COPY, 0, 0);
            break;
        case ID_LOG_SELALL:
            WinSendMsg(ctl(ID_MLE), MLM_SETSEL, MPFROMLONG(0),
                       MPFROMLONG(LONGFROMMR(WinSendMsg(ctl(ID_MLE),
                                  MLM_QUERYTEXTLENGTH, 0, 0))));
            break;
        case ID_BTN_FONT: {
            char buf[80];
            ini_put("Font", NULL);           /* forget the dropped font */
            buf[0] = 0;
            PrfQueryProfileString(HINI_USERPROFILE, "PM_SystemFonts",
                                  "DefaultFont", "9.WarpSans", buf,
                                  sizeof(buf));
            apply_font(buf, 0);
            set_msg("Using the desktop font.", C_GOOD);
            break;
        }
        case ID_BTN_SAVE:
            if (settings_from_controls()) {
                set_msg("Settings saved.", C_GOOD);
                req_simple(JOB_STATUS);
            }
            break;
        }
        return 0;
    }

    case WM_TIMER:
        if (SHORT1FROMMP(mp1) == TIMER_STATUS) {
            if (!g_running && g_queued == 0)
                req_simple(JOB_STATUS);
            return 0;
        }
        break;

    case WM_FONTDROP: {                  /* font dropped on a control */
        char *f = (char *)PVOIDFROMMP(mp1);
        if (f) {
            apply_font(f, 1);
            free(f);
        }
        return 0;
    }

    case WM_PRESPARAMCHANGED:            /* font dropped on the background */
        if (LONGFROMMP(mp1) == PP_FONTNAMESIZE && !g_applying_font) {
            char  buf[80];
            ULONG found = 0;
            if (WinQueryPresParam(hwnd, PP_FONTNAMESIZE, 0, &found,
                                  sizeof(buf), buf, QPF_NOINHERIT) > 0) {
                buf[sizeof(buf) - 1] = 0;
                apply_font(buf, 1);
            }
        }
        break;

    case WM_JOBTEXT: {
        char *t = (char *)PVOIDFROMMP(mp1);
        if (t) {
            log_text(t);
            free(t);
        }
        return 0;
    }

    case WM_JOBDONE: {
        JOB *j = (JOB *)PVOIDFROMMP(mp1);
        if (j == g_running)
            g_running = NULL;
        set_busy(0);
        job_finished(j);
        memset(j->args, 0, sizeof(j->args));
        free(j->out);
        free(j);
        if (!g_running)
            start_next();
        return 0;
    }

    case WM_SAVEAPPLICATION:
        WinStoreWindowPos(APP_NAME, "WindowPos", g_frame);
        break;

    case WM_CLOSE:
        if (g_running && g_running->pid)
            DosKillProcess(DKP_PROCESS, g_running->pid);
        break;
    }
    return WinDefWindowProc(hwnd, msg, mp1, mp2);
}

int main(void)
{
    HMQ   hmq;
    QMSG  qmsg;
    ULONG fl = FCF_TITLEBAR | FCF_SYSMENU | FCF_SIZEBORDER | FCF_MINMAX |
               FCF_TASKLIST | FCF_SHELLPOSITION;

    g_hab = WinInitialize(0);
    hmq = WinCreateMsgQueue(g_hab, 0);
    if (!hmq)
        return 1;
    DosCreateMutexSem(NULL, &g_redir_mtx, 0, FALSE);
    settings_load();

    WinRegisterClass(g_hab, CLIENT_CLASS, client_proc,
                     CS_SIZEREDRAW | CS_CLIPCHILDREN, 0);
    g_frame = WinCreateStdWindow(HWND_DESKTOP, 0, &fl, CLIENT_CLASS,
                                 APP_TITLE " " APP_VERSION, 0, NULLHANDLE, 0,
                                 &g_client);
    if (!g_frame) {
        WinDestroyMsgQueue(hmq);
        WinTerminate(g_hab);
        return 1;
    }
    if (!WinRestoreWindowPos(APP_NAME, "WindowPos", g_frame))
        WinSetWindowPos(g_frame, HWND_TOP, 40, 40, 900, 640,
                        SWP_SIZE | SWP_MOVE | SWP_SHOW | SWP_ACTIVATE);
    else
        WinSetWindowPos(g_frame, HWND_TOP, 0, 0, 0, 0,
                        SWP_SHOW | SWP_ACTIVATE);

    while (WinGetMsg(g_hab, &qmsg, NULLHANDLE, 0, 0))
        WinDispatchMsg(g_hab, &qmsg);

    WinStoreWindowPos(APP_NAME, "WindowPos", g_frame);
    WinDestroyWindow(g_frame);
    WinDestroyMsgQueue(hmq);
    WinTerminate(g_hab);
    return 0;
}
