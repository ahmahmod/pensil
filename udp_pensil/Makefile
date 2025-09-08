# name of the example application
APPLICATION = udp_unreliable

# Default is to build for the "native" target. Allows overriding
BOARD ?= native

# This has to be the absolute path to the RIOT base directory:
RIOTBASE = ../RIOT/

USE_FC ?= 1
UDP_RELIABLE ?= 0
UDP_NO_THREAD ?= 1
# Include packages that pull up and auto-init the link layer.
# NOTE: 6LoWPAN will be included if IEEE802.15.4 devices are present
USEMODULE += netdev_default
USEMODULE += auto_init_gnrc_netif
# Activate ICMPv6 error messages
USEMODULE += gnrc_icmpv6_error

# Specify the mandatory networking module for a IPv6 routing node
USEMODULE += gnrc_ipv6_router_default

ifeq (0,$(UDP_NO_THREAD))
  ifeq (1,$(UDP_RELIABLE))
    # Use the reliable UDP module
    CFLAGS += -DCONFIG_GNRC_UDP_RELIABLE=1
    USEMODULE += gnrc_udp_reliable
  else
    # Use the standard UDP module
    USEMODULE += gnrc_udp
  endif
else
  # Use the no-thread UDP module
  CFLAGS += -DUDP_NO_THREAD=1
endif

# Add a routing protocol
USEMODULE += gnrc_rpl
USEMODULE += auto_init_gnrc_rpl
# Dump
USEMODULE += gnrc_pktdump

# Additional networking modules that can be dropped if not needed
USEMODULE += gnrc_icmpv6_echo

# Add also the shell, some shell commands
USEMODULE += shell
USEMODULE += shell_commands

# SUIT update specific stuff
USEMODULE += suit
USEMODULE += suit suit_transport_coap
USEMODULE += suit_storage_ram

# Optional feature to trigger suit update through gpio callback
FEATURES_OPTIONAL += periph_gpio_irq

# Default COAP manifest resource location when fetched through gpio trigger
CFLAGS += -DSUIT_MANIFEST_RESOURCE=\"$(SUIT_COAP_ROOT)/$(SUIT_NOTIFY_MANIFEST)\"

#1 Storage region in RAM with 1K in size
CFLAGS += -DCONFIG_SUIT_STORAGE_RAM_REGIONS=1 -DCONFIG_SUIT_STORAGE_RAM_SIZE=3072


ifeq (1,$(USE_FC))
  CFLAGS += -DUSE_FC=1
  USEPKG += femto-container
  USEMODULE += fc_hook
  USEMODULE += ztimer

  # Use the compiled increment.bin as binary object in the built
  F12R_DIRS += $(CURDIR)/send
  F12R_DIRS += $(CURDIR)/rec

  F12R_BLOBS += rec/rec.bin
  F12R_BLOBS += send/send.bin
endif

USE_SEQ_NUMBER ?= 1
CFLAGS += -DUSE_SEQ_NUMBER=$(USE_SEQ_NUMBER)

# Instead of simulating an Ethernet connection, we can also simulate
# an IEEE 802.15.4 radio using ZEP

USE_ZEP ?= 0

# set the ZEP port for native
ZEP_PORT_BASE ?= 17754
ifeq (1,$(USE_ZEP))
  TERMFLAGS += -z [::1]:$(ZEP_PORT_BASE)
  USEMODULE += socket_zep
endif

ifeq ($(BOARD),native)
  USE_ETHOS ?= 0
endif

# Change this to 1 to use ethos
USE_ETHOS ?= 0

ifeq (1,$(USE_ETHOS))
  USEMODULE += stdio_ethos
  USEMODULE += gnrc_uhcpc

  # ethos baudrate can be configured from make command
  ETHOS_BAUDRATE ?= 115200
  CFLAGS += -DETHOS_BAUDRATE=$(ETHOS_BAUDRATE)

  # make sure ethos and uhcpd are built
  TERMDEPS += host-tools

  # For local testing, run
  #
  #     $ cd dist/tools/ethos; sudo ./setup_network.sh riot0 2001:db8::0/64
  #
  #... in another shell and keep it running.
  export TAP ?= riot0
  TERMPROG = $(RIOTTOOLS)/ethos/ethos
  TERMFLAGS = $(TAP) $(PORT)
endif

# Ensure both slot bin files are always generated and linked to avoid compiling
# during the test. This ensures that "BUILD_IN_DOCKER=1 make test"
# can rely on them being present without having to trigger re-compilation.
BUILD_FILES += $(SLOT_RIOT_ELFS:%.elf=%.bin)

# The test needs the linked slot binaries without header in order to be able to
# create final binaries with specific APP_VER values. The CI RasPi test workers
# don't compile themselves and re-create signed images, thus add the required
# files here so they will be submitted along with the test jobs.
TEST_EXTRA_FILES += $(SLOT_RIOT_ELFS) $(SUIT_SEC) $(SUIT_PUB)

# Comment this out to disable code in RIOT that does safety checking
# which is not needed in a production environment but helps in the
# development process:
DEVELHELP ?= 0
DEFAULT_CHANNEL=15
# Change this to 0 show compiler invocation lines by default:
QUIET ?= 1

include $(RIOTBASE)/Makefile.include

# allow to use large blocks to utilize large MTUs (802.15.4g, Ethernet, WiFi)
LARGE_BLOCKS ?= 0
ifeq (1, $(LARGE_BLOCKS))
  CFLAGS += -DCONFIG_SUIT_COAP_BLOCKSIZE=COAP_BLOCKSIZE_1024
endif

host-tools:
	$(Q)env -u CC -u CFLAGS $(MAKE) -C $(RIOTTOOLS)


include $(RIOTMAKE)/default-radio-settings.inc.mk
