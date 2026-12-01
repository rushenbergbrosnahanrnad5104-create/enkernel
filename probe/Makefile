obj-m := $(MODULE_NAME).o
$(MODULE_NAME)-objs := probe.o

ccflags-y += $(PROBE_CFLAGS)

KDIR ?= /lib/modules/$(shell uname -r)/build
MDIR := $(realpath $(dir $(abspath $(lastword $(MAKEFILE_LIST)))))

all:
	$(MAKE) -C $(KDIR) M=$(MDIR) modules

clean:
	$(MAKE) -C $(KDIR) M=$(MDIR) clean

.PHONY: all clean
