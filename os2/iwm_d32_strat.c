/* os2/iwm_d32_strat.c -- Drv32 entry point for PCI probe and firmware IOCTLs.
 * Pattern: Drv32 Driver.c sample and the GPL NDIS strat.c (Azarewicz). */
#include "Dev32lib.h"
#include "iwm_d32.h"
#include "iwm_version.h"

/* XWLAN and IWMFWLD.EXE open \DEV\WRND32$. Only one driver may own it. */
char cDevName[] = "WRND32$";

static int g_opened;   /* open count: XWLAN and IWMFWLD.EXE both open this device */
static int g_status_pending;   /* READ returns one status line per open */

/* d129: DEVICE= switches for the init-time firmware load.
 *   /FW:name     image to load (bare name: looked up in /FWDIR:)
 *   /FWDIR:dir   directory for the per-device names (default \IBMCOM\MACS
 *                on the boot drive)
 *   /NOFW        no init-time load; IWMFWLD.EXE supplies the image
 * Paths may not contain spaces.
 * d131: the ring-0 load is OFF unless /FWAUTO is given.  d129 hung and d130
 * trapped at DEVICE= init with it on.  D32File* are marked experimental and
 * init-only in Dev32lib.h and may need BASEDEV init context; the supported
 * boot-time path is RUN=...\IWMFWLD.EXE /AUTO in CONFIG.SYS. */
static char g_fw_file[128];
static char g_fw_dir[96] = "\\IBMCOM\\MACS";
static int g_fw_auto = 0;

static const char *arg_copy(const char *p, char *out, unsigned max)
{
    unsigned n = 0;

    while (*p && *p != ' ' && *p != '\t') {
        if (n + 1U < max)
            out[n++] = *p;
        ++p;
    }
    out[n] = 0;
    return p;
}

static void parse_args(const char *p)
{
    if (!p)
        return;
    while (*p) {
        if (*p++ != '/')
            continue;
        if (ArgCmp(p, "FWDIR:")) {
            p = arg_copy(p + 6, g_fw_dir, sizeof(g_fw_dir));
            continue;
        }
        if (ArgCmp(p, "FW:")) {
            p = arg_copy(p + 3, g_fw_file, sizeof(g_fw_file));
            continue;
        }
        if (ArgCmp(p, "FWAUTO")) {
            g_fw_auto = 1;
            p += 6;
            continue;
        }
        if (ArgCmp(p, "NOFW")) {
            g_fw_auto = 0;
            p += 4;
            continue;
        }
        dprintf(0, "iwm: unrecognized switch /%s\n", p);
    }
}

static void StratInit(REQPACKET *prp)
{
    int rc;

    UtSetDriverName(cDevName);
    D32g_DbgLevel = 2;
    D32g_DbgFlags |= D32DBGF_TIMESTAMP;
    dprintf(0, "iwm: M1 probe build %s (%s %s), args '%s'\n",
            IWM_VERSION, __DATE__, __TIME__,
            Far16ToFlat(prp->init_in.szArgs));
    parse_args((const char *)Far16ToFlat(prp->init_in.szArgs));
    IWM_BT1("init, autoload %s", g_fw_auto ? "on (/FWAUTO)" : "off");
    if (g_fw_auto)
        iwm_d32_fw_autoload_request(g_fw_file[0] ? g_fw_file : 0, g_fw_dir);

    rc = iwm_d32_rm_create_driver();
    if (rc != IWM_OK) {
        dprintf(0, "iwm: RM driver registration failed %d\n", rc);
        prp->usStatus = RPDONE;
        return;
    }
    IWM_BT("PCI probe");
    rc = iwm_d32_m1();
    iwm_m1_rc = (unsigned long)rc;
    dprintf(0, "iwm: M1 result %d\n", rc);
    IWM_BT1("PCI probe rc %d", rc);

    if (rc == 0) {
        /* d130: the autoload requested above runs inside the attach,
         * before NdisInit(); see iwm_d32_fw_autoload_request(). */
        IWM_BT("attach");
        rc = iwm_d32_fw_attach();
        dprintf(0, "iwm: fw attach %d\n", rc);
        IWM_BT1("attach rc %d", rc);
    } else {
        iwm_d32_rm_destroy(1);
    }

    /* Stay loaded whatever the result, so the log can be read through
     * \DEV\WRND32$ and a hooked MSI is never left without its handler. */
    IWM_BT("init done");
    prp->usStatus = RPDONE;
}

static void StratRead(REQPACKET *prp)
{
    void *lin;

    if (Dev32Help_PhysToLin(prp->io.ulAddress, prp->io.usCount, &lin)) {
        prp->io.usCount = 0;
        prp->usStatus |= RPERR_GENERAL;
        return;
    }
    /* The status line is written once per open. Writing it on every read
     * refills the buffer that dCopyToUser() drains, so a reader such as
     * "type wrnd32$" never sees the end of the data. */
    if (g_status_pending) {
        g_status_pending = 0;
        dprintf(0, "iwm: rc=%lu hwrev=%08lx irq=%lu ints=%lu\n",
                iwm_m1_rc, iwm_m1_hwrev, iwm_m1_irq, iwm_m1_irq_count);
    }
    prp->io.usCount = (USHORT)dCopyToUser(lin, prp->io.usCount);
}

void StrategyHandler(REQPACKET *prp)
{
    prp->usStatus = RPDONE;

    switch (prp->bCommand) {
    case STRATEGY_INIT:
        StratInit(prp);
        break;
    case STRATEGY_OPEN:
        ++g_opened;
        g_status_pending = 1;
        dprintf(0, "iwm: open, count %d\n", g_opened);
        break;
    case STRATEGY_CLOSE:
        if (g_opened > 0)
            --g_opened;
        dprintf(0, "iwm: close, count %d\n", g_opened);
        break;
    case STRATEGY_READ:
        StratRead(prp);
        break;
    case STRATEGY_GENIOCTL:
        /* Firmware loader (0x91) and XWLAN GenMAC wrapper (0x99). */
        iwm_d32_ioctl(prp);
        break;
    case STRATEGY_DEINSTALL:
    case STRATEGY_INITCOMPLETE:
    case STRATEGY_SAVERESTORE:
        break;
    default:
        prp->usStatus = RPDONE | RPERR | RPERR_BADCOMMAND;
        break;
    }
}


