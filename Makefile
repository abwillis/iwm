# Recipes use '>' instead of TAB so the file survives copy/paste.
.RECIPEPREFIX := >
CC ?= cc
CFLAGS ?= -O2 -std=c99 -Wall -Wextra -Werror
CPPFLAGS += -Iinclude -Itests
CORE = core/iwm_devices.c core/iwm_crc32.c core/iwm_fw_stream.c \
       core/iwm_fw_image.c core/iwm_fw_loader.c core/iwm_transport.c core/iwm_bar.c \
       core/iwm_hw.c core/iwm_rings.c core/iwm_rx.c core/iwm_tx.c \
       core/iwm_genmac.c core/iwm_ndis.c core/iwm_init_fw.c core/iwm_rt_fw.c core/iwm_rt_seq.c core/iwm_scan.c core/iwm_assoc.c core/iwm_sta.c core/iwm_sta_seq.c core/iwm_data.c \
       core/iwm_crypto.c core/iwm_pmf.c core/iwm_supp.c core/iwm_ecc.c core/iwm_sae.c \
       core/iwm_caps.c core/iwm_roam.c
OS2HOST = os2/iwm_os2_ioctl.c os2/iwm_os2_adapter.c
TESTS = test_core test_fw_fixes test_fw_image test_transport test_oid \
         test_os2_adapter test_bar test_fw_loader test_rx test_tx test_init_fw test_rt_fw test_scan test_assoc test_sta test_data test_supp test_sae test_assoc_sae \
         test_lq_knobs test_pmf test_caps test_roam

.PHONY: all test clean test-lq-knobs
all: $(TESTS:%=build/%)

build/%: tests/%.c $(CORE) $(OS2HOST)
> @mkdir -p build
> $(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(CORE) $(OS2HOST) $<

test: all
> @for t in $(TESTS); do ./build/$$t || exit 1; done

# d124: the rate-table experiment switches, one build each
LQ_KNOBS = -DIWM_LQ_SISO_ANT=1 -DIWM_LQ_SISO_ANT=2 -DIWM_LQ_MAX_WIDTH=2 \
           -DIWM_LQ_MAX_WIDTH=1 -DIWM_LQ_LDPC=0 -DIWM_LQ_MIMO_MAX=0
test-lq-knobs:
> @mkdir -p build
> @for d in $(LQ_KNOBS); do \
> $(CC) $(CPPFLAGS) $(CFLAGS) $$d -o build/test_lq_knobs_v $(CORE) $(OS2HOST) tests/test_lq_knobs.c && \
> ./build/test_lq_knobs_v || exit 1; done

clean:
> rm -rf build
