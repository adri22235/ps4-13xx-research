TARGET_VERSIONS = 1402 1404 1405

CC = gcc
OBJCOPY = objcopy
CFLAGS = -O3 -std=gnu11 -Wno-int-conversion -masm=intel -nostartfiles -fcf-protection=none -Tscript.ld

# set AIO_PATCH=1 to build with the aio patch (larger shellcode)
AIO_PATCH ?= 0
ifeq ($(AIO_PATCH),1)
CFLAGS += -DAIO_PATCH
endif

.PHONY: all
ALL_SOURCES = $(TARGET_VERSIONS:%=%.c)
ALL_OBJECTS = $(TARGET_VERSIONS:%=%.o)
ALL_BINS = $(TARGET_VERSIONS:%=%.bin)

all: $(ALL_BINS) shellcode.txt

%.bin: %.o
	$(CC) $< -o $*.elf $(CFLAGS)
	$(OBJCOPY) -O binary --only-section=.text $*.elf $@
	-rm -f $*.elf

shellcode.txt: $(ALL_BINS)
	> shellcode.txt
	@for bin in $(ALL_BINS); do \
		printf "$$bin: " >> shellcode.txt; \
		xxd -p $$bin | tr -d '\n' >> shellcode.txt; \
		echo "" >> shellcode.txt; \
	done

.PHONY: test
test:
	python3 -m unittest discover -s tests -v

.PHONY: clean
clean:
	-rm -f $(ALL_OBJECTS) $(ALL_BINS) shellcode.txt
