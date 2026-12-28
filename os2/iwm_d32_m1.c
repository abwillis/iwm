/* os2/iwm_d32_m1.c -- Drv32 PCI/MSI probe and persistent CSR/ISR anchor.
 * Firmware DMA is implemented by iwm_d32_fw.c after this probe succeeds.
 * Declarations: Dev32lib.h, Dev32Help.h, bsekee.h (OS2Stuff/Drv32). */
#include "Dev32lib.h"
#include "iwm_bar.h"
#include "iwm_d32.h"                                  /* M1 read-out */

#define IWM_VENDOR       0x8086
/* x001: the four Intel 9000-family CNVi (9560-class) PCI IDs, all of which
 * have an entry in core/iwm_devices.c.  The first one found is used. */
static const USHORT g_ids[] = { 0xA370, 0x9DF0, 0x30DC, 0x31DC };
#define IWM_NIDS         (sizeof(g_ids) / sizeof(g_ids[0]))
#define CSR_HW_IF_CONFIG 0x000
#define CSR_INT          0x008
#define CSR_INT_MASK     0x00C
#define CSR_HW_REV       0x028
#define CSR_HW_RF_ID     0x09C                       /* d132 */
#define PCI_CAP_ID_EXP   0x10                         /* d132: PCI Express */
#define PCI_EXP_DEVCTL2  0x28                         /* d132: offset in the cap */
#define CSR_FH_INT_STATUS 0x010
#define IWM_INT_FH_TX    0x08000000UL
#define IWM_FH_INT_TX_MASK 0x00000003UL
/* Linux iwl-csr.h: CSR_INT_BIT_FH_RX and CSR_INT_BIT_SW_RX are summaries of
 * CSR_FH_INT_STATUS RX_CHNL0 (16), RX_CHNL1 (17) and HI_PRIOR (30)
 * (CSR_FH_INT_RX_MASK); iwl_pcie_irq_handler() clears them on every RX. */
#define IWM_INT_FH_RX    0x80000000UL
#define IWM_INT_SW_RX    0x00000008UL
#define IWM_FH_INT_RX_MASK 0x40030000UL
/* d117a: Linux iwl-csr.h CSR_INT_PERIODIC_REG (8-bit register) and
 * CSR_INT_BIT_RX_PERIODIC.  ENA = 255 x 32 us, about 8 ms, one-shot as
 * Linux uses it: the handler disables it again when it fires.  The bit is
 * in IWM_CSR_INI_SET_MASK, which the firmware loader programs. */
#define CSR_INT_PERIODIC_REG 0x005
#define CSR_INT_PERIODIC_DIS 0x00
#define CSR_INT_PERIODIC_ENA 0xFF
#define IWM_INT_RX_PERIODIC  0x10000000UL
#define PCI_CMD          0x04
#define PCI_CMD_INTX_DIS 0x0400
#define PCI_STATUS       0x06
#define PCI_STATUS_CAPS  0x0010
#define PCI_CAP_PTR      0x34
#define PCI_CAP_ID_MSI   0x05
#define PCI_MSI_64BIT    0x0080
/* x001: the MSI capability is found by walking the capability list instead
 * of assuming 0xD0 (the 8086:a370 value, lspci "Capabilities: [d0] MSI").
 * Layout: control +2, address low +4; 64-bit: address high +8, data +0x0C;
 * 32-bit: data +8 and no high dword.  g_msi_data_off follows the layout. */
static USHORT g_msi_cap;
static USHORT g_msi_data_off;
#define PCI_MSI_CAP      g_msi_cap
/* Value iwm_msi_isr() returns for an interrupt it handled.  A/B test on the
 * 9560 (d7 logs): with 0 the kernel cleared MSI Enable after exactly 11
 * handler entries (msictl 0081 -> 0080, INT/FH latched, no more MSIs); with 1
 * it never did through INIT, the runtime load and every scan in the log
 * (146 entries).
 * The PDD Reference and driver-lifecycle.md describe the contract as: claimed
 * = carry clear, unclaimed = carry set, and the kernel masks an IRQ after
 * more than 10 unclaimed in a row.  So 1 means handled; an entry that found
 * no cause always returns the opposite value (unclaimed).  Build with
 * IWM_DEFS=-dIWM_ISR_HANDLED=0 to reproduce the old behaviour. */
#ifndef IWM_ISR_HANDLED
#define IWM_ISR_HANDLED  1
#endif

/* Exported for the strategy READ handler.             M1 read-out */
volatile unsigned long iwm_m1_rc = 0xFFFFFFFFUL;
volatile unsigned long iwm_m1_hwrev;
volatile unsigned long iwm_m1_rfid;                   /* d132 */
volatile unsigned short iwm_m1_devctl2 = 0xFFFF;      /* d132 */
volatile unsigned long iwm_m1_irq;
volatile unsigned long iwm_m1_irq_count;
volatile unsigned short iwm_m1_vendor;
volatile unsigned short iwm_m1_device;
volatile unsigned short iwm_m1_subvendor;
volatile unsigned short iwm_m1_subdevice;

static volatile ULONG *g_csr;
static ULONG g_irq;
static USHORT g_bdf;
static volatile ULONG g_mask_shadow;
static volatile ULONG g_isr_entries;
static volatile ULONG g_isr_zero;
static volatile ULONG g_isr_gone;
static ULONG g_msi_rearms;
static volatile ULONG g_last_cause;
static SpinLock_t g_lock;

/* d105: time spent in the interrupt handler, in cycle-counter ticks (rdtsc,
 * 0f 31).  Only the low 32 bits are used: a run longer than about 1.4 s at
 * 3 GHz wraps.  g_tsc_ms is measured against udelay() at probe time. */
ULONG iwm_tsc(void);
#pragma aux iwm_tsc = 0x0f 0x31 value [eax] modify [edx];
static ULONG g_rx_periodic_fired;   /* d117a */
static ULONG g_tsc_ms;
static ULONG g_isr_max;
static ULONG g_isr_n1, g_isr_n10, g_isr_n100;
/* d106: interrupt-storm and lock-wait evidence.  gap = cycles from the end
 * of one handler run to the start of the next; under 10 us counts as
 * back-to-back, and a long run of those is what an interrupt that is not
 * being cleared looks like.  causes = every CSR_INT bit ever seen.  wait =
 * the longest spin for g_lock.  Cross-CPU differences assume synchronised
 * cycle counters; a nonsense gap means they are not. */
static ULONG g_isr_prev_exit, g_isr_gap_min = 0xFFFFFFFFUL;
static ULONG g_isr_b2b, g_isr_run, g_isr_run_max;
static ULONG g_isr_cause_or, g_isr_wait_max;

ULONG iwm_d32_tsc(void)
{
    return iwm_tsc();
}

ULONG iwm_d32_tsc_ms(void)
{
    return g_tsc_ms;
}

/* d148: high half of the cycle counter (rdtsc edx). */
ULONG iwm_tsc_hi(void);
#pragma aux iwm_tsc_hi = 0x0f 0x31 value [edx] modify [eax];
static ULONG g_ms_hi, g_ms_lo, g_ms_acc, g_ms_rem;
static int g_ms_init;

/* d148: milliseconds since the first call (starts at 1), from the full
 * 64-bit cycle counter without 64-bit arithmetic: the low 32 bits alone wrap
 * after about one second, and the roam timers and the PMKSA lifetime need
 * seconds to hours.  2^32 cycles count as 0xffffffff / g_tsc_ms whole ms
 * (at most 1 ms short per 2^32 cycles, about 0.1 % at 4 GHz; enough for the
 * roam timers and the PMKSA lifetime).  A counter behind the last reading (a
 * processor whose counter lags) leaves the clock where it is.  Not locked:
 * called only from the serialized IOCTL thread (iwm_d32_ioctl()). */
ULONG iwm_d32_ms(void)
{
    ULONG hi, lo, h2, dhi, dlo, ms;
    if (!g_tsc_ms)
        return 0;
    do {
        hi = iwm_tsc_hi();
        lo = iwm_tsc();
        h2 = iwm_tsc_hi();
    } while (hi != h2);
    if (!g_ms_init) {
        g_ms_init = 1;
        g_ms_hi = hi;
        g_ms_lo = lo;
        g_ms_acc = 1;
        g_ms_rem = 0;
        return g_ms_acc;
    }
    dlo = lo - g_ms_lo;
    dhi = hi - g_ms_hi - (lo < g_ms_lo ? 1UL : 0UL);
    if (dhi & 0x80000000UL)
        return g_ms_acc;                  /* behind: no step */
    ms = dhi * (0xffffffffUL / g_tsc_ms) + dlo / g_tsc_ms;
    g_ms_rem += dlo % g_tsc_ms;
    if (g_ms_rem >= g_tsc_ms) {
        ms += g_ms_rem / g_tsc_ms;
        g_ms_rem %= g_tsc_ms;
    }
    g_ms_acc += ms;
    g_ms_hi = hi;
    g_ms_lo = lo;
    return g_ms_acc;
}

void iwm_d32_rx_periodic_arm(void)
{
    KernAcquireSpinLock(&g_lock);
    if (g_csr)
        ((volatile UCHAR *)g_csr)[CSR_INT_PERIODIC_REG] = CSR_INT_PERIODIC_ENA;
    KernReleaseSpinLock(&g_lock);
}

volatile unsigned long *iwm_d32_csr(void)
{
    return g_csr;
}

void iwm_d32_lock(void)
{
    KernAcquireSpinLock(&g_lock);
}

void iwm_d32_unlock(void)
{
    KernReleaseSpinLock(&g_lock);
}

#pragma aux iwm_msi_isr parm [eax]
static int iwm_msi_isr(ULONG data)
{
    ULONG cause, t, tw;
    int handled;

    (void)data;
    t = iwm_tsc();
    if (g_isr_prev_exit) {                            /* d106 */
        tw = t - g_isr_prev_exit;
        if (tw < g_isr_gap_min)
            g_isr_gap_min = tw;
        if (g_tsc_ms && tw < g_tsc_ms / 100UL) {
            ++g_isr_b2b;
            if (++g_isr_run > g_isr_run_max)
                g_isr_run_max = g_isr_run;
        } else {
            g_isr_run = 0;
        }
    }
    KernAcquireSpinLock(&g_lock);
    tw = iwm_tsc() - t;
    if (tw > g_isr_wait_max)
        g_isr_wait_max = tw;
    ++g_isr_entries;
    cause = 0;
    if (g_csr) {
        /* Linux iwl_pcie_isr pattern: mask, read and acknowledge, then
         * restore the mask. Restoring it makes the device send a fresh MSI
         * for any cause that latched while the handler ran; without this a
         * cause such as ALIVE or SW_ERR can stay pending with no interrupt. */
        g_csr[CSR_INT_MASK / 4] = 0;
        cause = g_csr[CSR_INT / 4];
        if (cause != 0 && cause != 0xFFFFFFFFUL) {
            g_csr[CSR_INT / 4] = cause;      /* write-1-to-clear */
            if (cause & IWM_INT_FH_TX)       /* source of the FH_TX summary */
                g_csr[CSR_FH_INT_STATUS / 4] = IWM_FH_INT_TX_MASK;
            /* Same two-level latch for RX: without this the FH_RX summary
             * stays set after the first RX packet (log: fh 40010000,
             * int 80000001) and no further MSI is generated. */
            if (cause & (IWM_INT_FH_RX | IWM_INT_SW_RX))
                g_csr[CSR_FH_INT_STATUS / 4] = IWM_FH_INT_RX_MASK;
            /* d117a: the periodic RX interrupt is a one-shot (see
             * iwm_d32_rx_periodic_arm()); left enabled it repeats every
             * 8 ms.  A drain that leaves work behind arms it again. */
            if (cause & IWM_INT_RX_PERIODIC) {
                ((volatile UCHAR *)g_csr)[CSR_INT_PERIODIC_REG] =
                    CSR_INT_PERIODIC_DIS;
                ++g_rx_periodic_fired;
            }
        }
        if (cause == 0)
            ++g_isr_zero;
        if (cause == 0xFFFFFFFFUL)
            ++g_isr_gone;
        else
            g_csr[CSR_INT_MASK / 4] = g_mask_shadow;
    }
    g_last_cause = cause;
    if (cause != 0 && cause != 0xFFFFFFFFUL) {
        ++iwm_m1_irq_count;                           /* M1 read-out */
        g_isr_cause_or |= cause;
    }
    KernReleaseSpinLock(&g_lock);
    if (cause != 0 && cause != 0xFFFFFFFFUL)
        iwm_d32_irq_notify(cause);
    Dev32Help_EOI(g_irq);
    /* See IWM_ISR_HANDLED. */
    handled = (cause != 0 && cause != 0xFFFFFFFFUL) ? IWM_ISR_HANDLED
                                                     : !IWM_ISR_HANDLED;
    tw = iwm_tsc();                                   /* d105, d106 */
    g_isr_prev_exit = tw;
    t = tw - t;
    if (t > g_isr_max)
        g_isr_max = t;
    if (g_tsc_ms && t > g_tsc_ms) {
        ++g_isr_n1;
        if (t > g_tsc_ms * 10UL) {
            ++g_isr_n10;
            if (t > g_tsc_ms * 100UL)
                ++g_isr_n100;
        }
    }
    return handled;
}

void iwm_d32_isr_log(const char *why)
{
    ULONG per_us = g_tsc_ms / 1000UL;

    dprintf(0,
        "iwm: isr time %s max %lu cycles = %lu us | over 1 ms %lu 10 ms %lu 100 ms %lu | cycles/ms %lu\n",
        why, g_isr_max, per_us ? g_isr_max / per_us : 0UL, g_isr_n1,
        g_isr_n10, g_isr_n100, g_tsc_ms);
    dprintf(0,
        "iwm: isr storm %s b2b %lu maxrun %lu mingap %lu causes %08lx lockwait %lu periodic %lu mask %08lx\n",
        why, g_isr_b2b, g_isr_run_max, g_isr_gap_min, g_isr_cause_or,
        g_isr_wait_max, g_rx_periodic_fired, g_mask_shadow);
}

void iwm_d32_set_int_mask(unsigned long mask)
{
    KernAcquireSpinLock(&g_lock);
    g_mask_shadow = mask;
    if (g_csr)
        g_csr[CSR_INT_MASK / 4] = mask;
    KernReleaseSpinLock(&g_lock);
}

void iwm_d32_int_dump(const char *tag)
{
    static USHORT ctl, data, cmd;   /* static: see W112 note */
    static ULONG lo, hi;
    ULONG ci = 0, cm = 0, fh = 0;
    if (g_csr) {
        ci = g_csr[CSR_INT / 4];
        cm = g_csr[CSR_INT_MASK / 4];
        fh = g_csr[CSR_FH_INT_STATUS / 4];
    }
    ctl = data = cmd = 0;
    lo = hi = 0;
    PciReadConfig(g_bdf, PCI_CMD, 2, &cmd);
    if (g_msi_cap) {
        PciReadConfig(g_bdf, PCI_MSI_CAP + 2, 2, &ctl);
        PciReadConfig(g_bdf, PCI_MSI_CAP + 4, 4, &lo);
        if (g_msi_data_off == 0x0C)
            PciReadConfig(g_bdf, PCI_MSI_CAP + 8, 4, &hi);
        PciReadConfig(g_bdf, PCI_MSI_CAP + g_msi_data_off, 2, &data);
    }
    dprintf(0,
        "iwm: intdump %s isr %lu zero %lu gone %lu msi %lu int %08lx mask %08lx fh %08lx shadow %08lx cmd %04x msictl %04x addr %08lx:%08lx data %04x\n",
        tag, g_isr_entries, g_isr_zero, g_isr_gone, iwm_m1_irq_count,
        ci, cm, fh, g_mask_shadow, cmd, ctl, hi, lo, data);
}

unsigned iwm_d32_msi_ctl(void)
{
    static USHORT ctl;   /* static: see W112 note */
    ctl = 0;
    if (g_msi_cap)
        PciReadConfig(g_bdf, PCI_MSI_CAP + 2, 2, &ctl);
    return ctl;
}

int iwm_d32_msi_rearm(const char *tag)
{
    static USHORT before, after;   /* static: see W112 note */
    before = after = 0;
    if (!g_msi_cap)
        return 0;   /* never write config space at an assumed offset */
    PciReadConfig(g_bdf, PCI_MSI_CAP + 2, 2, &before);
    if (before & 0x0001U)
        return 0;
    PciWriteConfig(g_bdf, PCI_MSI_CAP + 2, 2, before | 0x0001U);
    PciReadConfig(g_bdf, PCI_MSI_CAP + 2, 2, &after);
    ++g_msi_rearms;
    dprintf(0, "iwm: msi rearm %s ctl %04x>%04x count %lu isr %lu msi %lu\n",
            tag, before, after, g_msi_rearms, g_isr_entries,
            iwm_m1_irq_count);
    return 1;
}

/* x001: walk the PCI capability list for capability ID "want" (MSI 0x05; d132:
 * also PCI Express 0x10).  Returns the capability offset, or 0 when the list
 * is absent, malformed or has no such capability.
 * Config reads are 16-bit at even offsets: ID in the low byte, next pointer
 * in the high byte.  Bounded to 48 entries against a looping list. */
static USHORT find_cap(USHORT bdf, USHORT want)
{
    static USHORT sts, w;   /* static: see W112 note */
    USHORT ptr;
    unsigned n;
    sts = w = 0;
    PciReadConfig(bdf, PCI_STATUS, 2, &sts);
    if (!(sts & PCI_STATUS_CAPS))
        return 0;
    PciReadConfig(bdf, PCI_CAP_PTR, 2, &w);
    ptr = (USHORT)(w & 0xFC);
    for (n = 0; n < 48 && ptr >= 0x40; ++n) {
        w = 0;
        PciReadConfig(bdf, ptr, 2, &w);
        if ((w & 0xFF) == want)
            return ptr;
        if ((w & 0xFF) == 0xFF)
            return 0;   /* function gone / all-ones read */
        ptr = (USHORT)((w >> 8) & 0xFC);
    }
    return 0;
}

static USHORT find_msi_cap(USHORT bdf)
{
    return find_cap(bdf, PCI_CAP_ID_MSI);
}

/* d132: PCIe Device Control 2.  0xFFFF when there is no PCIe capability. */
static USHORT read_devctl2(USHORT bdf)
{
    static USHORT cap, v;   /* static: see W112 note */
    cap = find_cap(bdf, PCI_CAP_ID_EXP);
    v = 0xFFFF;
    /* PciReadConfig() takes the register as a UCHAR: stay inside 0xFF */
    if (cap && cap + PCI_EXP_DEVCTL2 + 2 <= 0x100)
        PciReadConfig(bdf, cap + PCI_EXP_DEVCTL2, 2, &v);
    return v;
}

/* x001: first supported 9560-class function; *dev gets its device ID. */
static USHORT find_9560(USHORT *dev)
{
    USHORT bdf;
    unsigned i;
    for (i = 0; i < IWM_NIDS; ++i) {
        bdf = PciFindDevice(IWM_VENDOR, g_ids[i], 0);
        if (bdf != 0xFFFF) {
            *dev = g_ids[i];
            return bdf;
        }
    }
    return 0xFFFF;
}

int iwm_d32_m1(void)
{
    PCI_DEVICEINFO di;
    USHORT bdf, cmd = 0;
    ULONG lo = 0, hi = 0, phys = 0, size = 0, nmsi = 0;
    UCHAR irq = 0;
    USHORT dev = 0;
    int msi, rc;

    bdf = find_9560(&dev);
    if (bdf == 0xFFFF) {
        dprintf(0, "iwm: no 8086:a370/9df0/30dc/31dc device found\n");
        return 1;
    }
    g_bdf = bdf;
    if (PciGetDeviceInfo(bdf, &di)) return 2;
    iwm_m1_vendor = IWM_VENDOR;
    iwm_m1_device = dev;
    iwm_m1_subvendor = di.subsystem_vendor;
    iwm_m1_subdevice = di.subsystem_device;
    dprintf(0, "iwm: bdf %x id %x:%x sub %x:%x rev %x pin %d line %d\n",
            bdf, IWM_VENDOR, dev, di.subsystem_vendor, di.subsystem_device,
            di.prog_if_rev_id & 0xFF, di.ipin, di.irq);

    /* 1. MSI before anything else. */
    msi = PsdMsiCount(bdf);
    dprintf(0, "iwm: PsdMsiCount %d\n", msi);
    if (msi == 0 || msi == -1) return 3;
    {
        static USHORT mctl;   /* static: see W112 note */
        mctl = 0;
        g_msi_cap = find_msi_cap(bdf);
        if (!g_msi_cap) {
            dprintf(0, "iwm: MSI capability not found\n");
            return 3;
        }
        PciReadConfig(bdf, PCI_MSI_CAP + 2, 2, &mctl);
        g_msi_data_off = (mctl & PCI_MSI_64BIT) ? 0x0C : 0x08;
        dprintf(0, "iwm: MSI cap %x ctl %04x %s\n", g_msi_cap, mctl,
                (mctl & PCI_MSI_64BIT) ? "64-bit" : "32-bit");
    }

    /* 2. BAR0 from both dwords; refuse above 4 GiB. */
    PciReadConfig(bdf, 0x10, 4, &lo);
    PciReadConfig(bdf, 0x14, 4, &hi);
    rc = iwm_bar_decode(lo, hi, &phys);
    dprintf(0, "iwm: BAR0 %08lx:%08lx decode %d\n", hi, lo, rc);
    if (rc != IWM_OK) return 4;

    /* 3. Power, bus master, INTx off (MSI only). */
    if (PciSetPowerStateD0(&di)) return 5;
    if (PciSetBusMaster(&di)) return 6;
    PciReadConfig(bdf, PCI_CMD, 2, &cmd);
    PciWriteConfig(bdf, PCI_CMD, 2, cmd | PCI_CMD_INTX_DIS);

    /* 4. Map CSR window (16 KiB per lspci). */
    size = 0x4000;
    g_csr = (volatile ULONG *)MapPhysToLin(phys, size);
    if (!g_csr) return 7;
    {                                                 /* d105 */
        ULONG t0 = iwm_tsc();
        udelay(2000UL);
        g_tsc_ms = (iwm_tsc() - t0) / 2UL;
    }
    iwm_m1_hwrev = g_csr[CSR_HW_REV / 4];             /* M1 read-out */
    iwm_m1_rfid = g_csr[CSR_HW_RF_ID / 4];            /* d132 */
    iwm_m1_devctl2 = read_devctl2(bdf);               /* d132 */
    dprintf(0, "iwm: HW_REV %08lx HW_IF_CONFIG %08lx RF_ID %08lx DEVCTL2 %04x\n",
            iwm_m1_hwrev, g_csr[CSR_HW_IF_CONFIG / 4], iwm_m1_rfid,
            (unsigned)iwm_m1_devctl2);
    if (iwm_m1_hwrev == 0xFFFFFFFFUL) { rc = 8; goto unmap; }

    /* 5. Keep the device silent, then allocate and hook the MSI. */
    g_csr[CSR_INT_MASK / 4] = 0;
    g_csr[CSR_INT / 4] = 0xFFFFFFFFUL;
    KernAllocSpinLock(&g_lock);
    nmsi = 1;
    if (PsdMsiAlloc(bdf, &nmsi, &irq) || nmsi == 0) { rc = 9; goto unmap; }
    g_irq = irq;
    iwm_m1_irq = g_irq;                               /* M1 read-out */
    rc = iwm_d32_rm_create_adapter(phys, size, (USHORT)g_irq,
                                   (USHORT)di.ipin, bdf);
    if (rc != IWM_OK) {
        rc = 10;
        goto release;
    }
    if (Dev32Help_SetIRQ((void *)iwm_msi_isr, (USHORT)g_irq, 0, 0)) {
        rc = 11;
        goto unregister;
    }
    dprintf(0, "iwm: MSI irq %lu installed; count %lu (expect 0) isr-handled %d\n",
            g_irq, iwm_m1_irq_count, IWM_ISR_HANDLED);  /* M1 read-out */
    {
        static USHORT msi_ctl, msi_data, pcmd;   /* static: see W112 note */
        static ULONG msi_lo, msi_hi;
        msi_hi = 0;
        PciReadConfig(bdf, PCI_MSI_CAP + 2, 2, &msi_ctl);
        PciReadConfig(bdf, PCI_MSI_CAP + 4, 4, &msi_lo);
        if (g_msi_data_off == 0x0C)
            PciReadConfig(bdf, PCI_MSI_CAP + 8, 4, &msi_hi);
        PciReadConfig(bdf, PCI_MSI_CAP + g_msi_data_off, 2, &msi_data);
        PciReadConfig(bdf, PCI_CMD, 2, &pcmd);
        dprintf(0, "iwm: msi ctl %04x addr %08lx:%08lx data %04x cmd %04x\n",
                msi_ctl, msi_hi, msi_lo, msi_data, pcmd);
    }
    return 0;  /* M1 passes; teardown path needs a verified UnSetIRQ */

unregister:
    iwm_d32_rm_destroy(0);
release:
    PsdMsiRelease(bdf);
unmap:
    D32UnMap((void *)g_csr);
    g_csr = 0;
    return rc;
}



