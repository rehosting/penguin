"""
penguin.defaults
================

Default values and configuration templates for the Penguin emulation environment.

This module provides default scripts, plugin settings, device models, and
library injection mappings used throughout Penguin.
"""

import os
from copy import deepcopy
from os.path import dirname, join

# Stable resources dir, pinned by PENGUIN_RESOURCES in the image (see
# penguin.config_patchers.RESOURCES for why); install-relative fallback for
# editable/dev checkouts.
_resources_dir: str = os.environ.get("PENGUIN_RESOURCES") or f"{dirname(dirname(__file__))}/resources"

vnc_password: str = "IGLOOPassw0rd!"

# The guest-side `penguest` Python binding (draft 16). Staged into the guest at
# /igloo/pylib/penguest and put on the in-guest python3's PYTHONPATH. Anchored on
# _resources_dir so it follows PENGUIN_RESOURCES in the image (/pkg/resources)
# rather than assuming an install-relative layout.
penguest_src_dir: str = join(_resources_dir, "penguest")

default_version: int = 2
static_dir: str = "/igloo_static/"
# XXX in config_patchers we append .0 to this - may need to update
DEFAULT_KERNEL: str = "4.10"

# Where are plugins in the filesystem. These are our standard pyplugins
# that we use for env, pseudofiles, etc.
default_plugin_path: str = "/pyplugins"

default_netdevs: list[str] = (
    [f"eth{x}" for x in range(6)]
    + [f"wlan{x}" for x in range(6)]
    + [f"eno{x}" for x in range(3)]
    + [f"ens{x}" for x in [33, 192]]
    + ["enx0", "enp0s25", "wlp2s0"]
)

# Well-known kernel command-line parameters and penguin-internal env knobs.
# These appear near /proc/cmdline references in firmware scripts but are not
# vendor-specific knobs worth "discovering": surfacing them as candidate env
# vars only pollutes the config and wastes search iterations, and varying some
# of them (console=, root=, ...) actively breaks boot. Shared by the init-time
# EnvFinder and the runtime env tracker so both ignore the same set.
well_known_env_vars: list[str] = [
    # standard kernel command-line parameters
    "root", "rootfstype", "rootwait", "rootdelay", "ro", "rw", "init",
    "console", "clocksource", "elevator", "nohz", "idle", "acpi", "mem",
    "quiet", "debug", "loglevel", "panic", "reboot", "earlyprintk", "ramdisk_size",
    "mtdparts", "single", "initrd", "vt", "fbcon", "ubi", "ubiroot", "noinitrd",
    # penguin-internal init knobs (set by us, not discovered)
    "SHARED_DIR", "ROOT_SHELL", "WWW", "CID", "STRACE", "LD_LIBRARY_PATH",
    "TERM",
]

default_init_script: str = open(f"{_resources_dir}/init.sh").read()

default_preinit_script: str = open(f"{_resources_dir}/preinit.sh").read()

default_plugins: dict[str, dict] = {
    "core": {},
    "netbinds": {
    },
    "crashes": {
    },
    "vpn": {
    },
    "shell": {},
    "pseudofiles": {
    },
    "health": {
    },
    "mount": {},
    "nvram2": {
    },
    "lifeguard": {
    },
    "core_pattern_guard": {},
    "interfaces": {
    },
    "send_hypercall": {
    },
    "readiness": {},
    "snapshot": {},
    "indiv_debug": {},
    "scope": {},
    # What every guest process was doing when the run ended (tasks.yaml).
    "task_report": {},
    # Host bridge for the guest `penguest` binding (guest -> host logging, etc.).
    "penguest": {},
    # Host vsock endpoint for the guest `penguest.vsock` client (no-op without vsock).
    "penguest_vsock": {},
    # Unblock guest randomness: without it, a daemon calling blocking
    # getrandom() or reading /dev/random can wait forever on a 4.10 guest,
    # because nothing under emulation credits the kernel's entropy pool
    # (#918). "unblock" keeps the kernel's own (possibly not yet seeded)
    # CRNG output; "deterministic" is opt-in, since it replaces guest-visible
    # random output with one fixed keystream. Needs a kernel with the igloobase
    # settings op; on older kernels the plugin is never queried.
    "igloo_settings": {
        "settings": {
            "random": {
                "mode": "unblock",
            },
        },
    },
}

# We add ioctl wildcard -> 0 in single-iteration mode
# In multi-iteration mode we dynamically build ioctl models

# Hardcoded device list and acos ioctls are from Firmadyne/FirmAE
# https://github.com/pr0v3rbs/FirmAE_kernel-v4.1/blob/master/drivers/firmadyne/devfs_stubs.c#L37-L52
# "provenance: expert" makes these models count their answers in
# pseudofiles_defaults.yaml: the list is applied to every target, so nobody has
# checked them against this one.
_default_pseudo_model: dict = {
    "read": {
        "model": "zero",
        "provenance": "expert",
    },
    "write": {
        "model": "discard",
        "provenance": "expert",
    }
}

_default_dev_model: dict = deepcopy(_default_pseudo_model)
_default_dev_model["ioctl"] = {
    "*": {
        "model": "return_const",
        "val": 0,
        "provenance": "expert",
    }
}

# Hardcoded ioctl models for some devices from FirmAE
_dev_acos_pseudo_model: dict = deepcopy(_default_dev_model)
_dev_acos_pseudo_model["ioctl"].update({
    0x40046431: {"model": "return_const", "val": 1, "provenance": "expert"},
    0x80046431: {"model": "return_const", "val": 1, "provenance": "expert"},
    0x40046432: {"model": "return_const", "val": 1, "provenance": "expert"},
    0x80046432: {"model": "return_const", "val": 1, "provenance": "expert"},
})

expert_knowledge_pseudofiles: dict[str, dict] = {
    # Reasonable generic /dev entries
    "/dev/gpio": _default_dev_model,
    "/dev/nvram": _default_dev_model,
    "/dev/watchdog": _default_dev_model,

    # Reasonable generic /proc entries
    "/proc/gpio": _default_pseudo_model,
    "/proc/led": _default_pseudo_model,

    # Netgear specific unique device + behavior
    "/dev/acos_nat_cli": _dev_acos_pseudo_model,

    # Hardcoded /dev list from FirmAE
    "/dev/brcmboard": _default_dev_model,
    "/dev/dsl_cpe_api": _default_dev_model,
    "/dev/pib": _default_dev_model,
    "/dev/sc_led": _default_dev_model,
    "/dev/tca0": _default_dev_model,
    "/dev/ticfg": _default_dev_model,
    "/dev/wdt": _default_dev_model,
    "/dev/zybtnio": _default_dev_model,

    # Hardcoded /proc entries from FirmAE
    "/proc/blankstatus": _default_pseudo_model,
    "/proc/btnCnt": _default_pseudo_model,
    "/proc/br_igmpProxy": _default_pseudo_model,
    "/proc/BtnMode": _default_pseudo_model,
    "/proc/push_button": _default_pseudo_model,
    "/proc/rtk_promiscuous": _default_pseudo_model,
    "/proc/rtk_vlan_support": _default_pseudo_model,
    "/proc/RstBtnCnt": _default_pseudo_model,
    "/proc/sw_nat": _default_pseudo_model,
    "/proc/simple_config/reset_button_s": _default_pseudo_model,
    "/proc/quantum/drv_ctl": _default_pseudo_model,
    "/proc/rt3052/mii/ctrl": _default_pseudo_model,
    "/proc/rt3052/mii/data": _default_pseudo_model,
}

# LIB INJECT MAPPINGS
default_libinject_string_introspection: dict[str, str] = {
    "strcmp": "libinject_strcmp",
    "strncmp": "libinject_strncmp",
    "getenv": "libinject_getenv",
    "strstr": "libinject_strstr"
}

atheros_broadcom: dict[str, str] = {
    "nvram_get_nvramspace": "libinject_nvram_get_nvramspace",
    "nvram_nget": "libinject_nvram_nget",
    "nvram_nset": "libinject_nvram_nset",
    "nvram_nset_int": "libinject_nvram_nset_int",
    "nvram_nmatch": "libinject_nvram_nmatch"
}

realtek: dict[str, str] = {
    "apmib_get": "libinject_apmib_get",
    "apmib_set": "libinject_apmib_set"
}

netgear_acos: dict[str, str] = {
    "WAN_ith_CONFIG_GET": "libinject_WAN_ith_CONFIG_GET"
}

zyxel_or_edimax: dict[str, str] = {
    "nvram_getall_adv": "libinject_nvram_getall_adv",
    "nvram_get_adv": "libinject_nvram_get_adv",
    "nvram_set_adv": "libinject_nvram_set_adv",
    "nvram_state": "libinject_nvram_state",
    "envram_commit": "libinject_envram_commit",
    "envram_default": "libinject_envram_default",
    "envram_load": "libinject_envram_load",
    "envram_safe_load": "libinject_envram_safe_load",
    "envram_match": "libinject_envram_match",
    "envram_get": "libinject_envram_get",
    "envram_getf": "libinject_envram_getf",
    "envram_set": "libinject_envram_set",
    "envram_setf": "libinject_envram_setf",
    "envram_unset": "libinject_envram_unset"
}

ralink: dict[str, str] = {
    "nvram_bufget": "libinject_nvram_bufget",
    "nvram_bufset": "libinject_nvram_bufset"
}

# One to one mappings of orig fn to shim
base_names: dict[str, str] = {
    "nvram_init": "libinject_nvram_init",
    "nvram_reset": "libinject_nvram_reset",
    "nvram_clear": "libinject_nvram_clear",
    "nvram_close": "libinject_nvram_close",
    "nvram_commit": "libinject_nvram_commit",
    "nvram_get": "libinject_nvram_get",
    "nvram_safe_get": "libinject_nvram_safe_get",
    "nvram_default_get": "libinject_nvram_default_get",
    "nvram_get_buf": "libinject_nvram_get_buf",
    "nvram_get_int": "libinject_nvram_get_int",
    "nvram_getall": "libinject_nvram_getall",
    "nvram_set": "libinject_nvram_set",
    "nvram_set_int": "libinject_nvram_set_int",
    "nvram_unset": "libinject_nvram_unset",
    "nvram_safe_unset": "libinject_nvram_safe_unset",
    "nvram_list_add": "libinject_nvram_list_add",
    "nvram_list_exist": "libinject_nvram_list_exist",
    "nvram_list_del": "libinject_nvram_list_del",
    "nvram_match": "libinject_nvram_match",
    "nvram_invmatch": "libinject_nvram_invmatch",
    "nvram_parse_nvram_from_file": "libinject_parse_nvram_from_file",
}

# Alternative names for the same function
base_aliases: dict[str, str] = {
    # Some seem sort of reasonable/generic (load -> init?)
    "nvram_load": "libinject_nvram_init",
    "nvram_loaddefault": "libinject_ret_1",
    "_nvram_get": "libinject_nvram_get",
    "nvram_get_state": "libinject_nvram_get_int",
    "nvram_set_state": "libinject_nvram_set_int",
    "nvram_restore_default": "libinject_nvram_reset",
    "nvram_upgrade": "libinject_nvram_commit",
    "VCTGetPortAutoNegSetting": "libinject_ret_0_arg",
    "nvram_commit_adv": "libinject_nvram_commit",
    "nvram_check": "libinject_ret_1",
    "nvram_flag_set": "libinject_ret_1",
    "nvram_flag_reset": "libinject_ret_1",
    "get_default_mac": "libinject_ret_1",

    # getf/setf -> envram implementation
    "nvram_getf": "libinject_envram_getf",
    "nvram_setf": "libinject_envram_setf",

    # Master/slave -> ret 0
    "nvram_master_init": "libinject_ret_0",
    "nvram_slave_init": "libinject_ret_0",

    # _adv -> ret 1
    "nvram_unlock_adv": "libinject_ret_1",
    "nvram_lock_adv": "libinject_ret_1",

    # "WAN_" shims
    "WAN_ith_CONFIG_SET_AS_STR": "libinject_nvram_nset",
    "WAN_ith_CONFIG_SET_AS_INT": "libinject_nvram_nset_int",

    # Netgear (6250/6400) specific FirmAE hack
    "agApi_fwGetFirstTriggerConf": "libinject_ret_1_arg",
    "agApi_fwGetNextTriggerConf": "libinject_ret_1_arg",

    # Realtek specific FirmAE hacks
    "apmib_init": "libinject_ret_1",
    "apmib_reinit": "libinject_ret_1",
    "apmib_update": "libinject_ret_1",

    # Netgear (acos) specific FirmAE hack
    "acos_nvram_init": "libinject_nvram_init",
    "acos_nvram_get": "libinject_nvram_get",
    "acos_nvram_read": "libinject_nvram_get_buf",
    "acos_nvram_set": "libinject_nvram_set",
    "acos_nvram_loaddefault": "libinject_ret_1",
    "acos_nvram_unset": "libinject_nvram_unset",
    "acos_nvram_commit": "libinject_nvram_commit",
    "acosNvramConfig_init": "libinject_nvram_init",
    "acosNvramConfig_get": "libinject_nvram_get",
    "acosNvramConfig_read": "libinject_nvram_get_buf",
    "acosNvramConfig_set": "libinject_nvram_set",
    "acosNvramConfig_write": "libinject_nvram_set",
    "acosNvramConfig_unset": "libinject_nvram_unset",
    "acosNvramConfig_match": "libinject_nvram_match",
    "acosNvramConfig_invmatch": "libinject_nvram_invmatch",
    "acosNvramConfig_save": "libinject_nvram_commit",
    "acosNvramConfig_save_config": "libinject_nvram_commit",
    "acosNvramConfig_loadFactoryDefault": "libinject_ret_1",

    # D-Link specific FirmAE hacks
    "artblock_get": "libinject_nvram_get",
    "artblock_fast_get": "libinject_nvram_safe_get",
    "artblock_safe_get": "libinject_nvram_safe_get",
    "artblock_set": "libinject_nvram_set",

    # ASUS specific FirmAE hacks
    "envram_get_func": "libinject_envram_get",
    "envram_set_func": "libinject_envram_set",
    "envram_unset_func": "libinject_envram_unset",
}

# All variables together
default_lib_aliases: dict[str, str] = {k: v for x in [
    atheros_broadcom,
    realtek,
    netgear_acos,
    zyxel_or_edimax,
    ralink,
    base_names,
    base_aliases
] for k, v in x.items()}
