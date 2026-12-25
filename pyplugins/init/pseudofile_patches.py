"""
Pseudofile model patches: FirmAE expert knowledge, models tailored from
filesystem references, and the FirmAE Linksys GPIO hack.
"""

import os

from collections import defaultdict

from penguin import getColoredLogger
from penguin.defaults import expert_knowledge_pseudofiles
from penguin.init_plugin import InitContext, InitPlugin

logger = getColoredLogger("penguin.init.pseudofile_patches")

# Char devices we must never (re)model or nest a child under. Backstop for the
# PseudofileFinder filtering: even if a bad path reaches here (hand-edited static
# result, future finder), modeling a child turns /dev/null into a directory and
# breaks the guest. See penguin#830.
CRITICAL_DEV_NODES: tuple[str, ...] = (
    "/dev/null", "/dev/zero", "/dev/full", "/dev/console", "/dev/tty",
    "/dev/ptmx", "/dev/random", "/dev/urandom", "/dev/mem", "/dev/kmem",
)


class PseudofilesExpert(InitPlugin):
    '''
    Fixed set of pseudofile models from FirmAE, except those that can't exist
    beside a path this firmware uses.
    '''
    patch_name = "pseudofiles.expert_knowledge"
    order = 80

    def patch(self, ctx: InitContext) -> dict:
        try:
            nested = self.plugins.PseudofileFinder.nested
        except Exception:
            # The analysis is disabled, or failed and reported it. The list
            # doesn't depend on it.
            nested = {}
        return {'pseudofiles': {path: model for path, model in expert_knowledge_pseudofiles.items()
                                if path not in nested}}


class PseudofilesTailored(InitPlugin):
    '''
    For all missing pseudofiles we saw referenced during static analysis,
    try adding them with a default model
    '''
    patch_name = "pseudofiles.dynamic"
    order = 90

    def patch(self, ctx: InitContext) -> dict | None:
        pseudofiles = self.plugins.PseudofileFinder.pseudofiles
        nested = self.plugins.PseudofileFinder.nested
        results = {}

        for section, file_names in pseudofiles.items():
            for file_name in file_names:
                if file_name in nested:
                    continue

                # Never (re)model a critical char device or anything nested
                # under one - see CRITICAL_DEV_NODES / penguin#830.
                if file_name in CRITICAL_DEV_NODES or any(
                    file_name.startswith(node + "/") for node in CRITICAL_DEV_NODES
                ):
                    logger.warning(
                        f"Refusing to model critical device path {file_name!r} "
                        "(would shadow a devtmpfs node or recreate it as a directory)"
                    )
                    continue

                if section == 'dev' and file_name.startswith("/dev/mtd"):
                    # MTD is deliberately not modelled here. Flash has its own
                    # native subsystem (plugins.mtd.devices, with geometry and
                    # a personality); a generic zero/discard pseudofile would
                    # be the wrong shape for it and would shadow the real
                    # device. See docs/pseudofile_models.md.
                    continue

                if file_name.endswith("/"):
                    # We don't want to treat a directory as a pseudofile, instead we'll
                    # add a placehodler into the directory. This ensures the directory is created
                    # XXX: hyperfs doesn't allow userspace to create files in these directories yet
                    # https://github.com/rehosting/hyperfs/issues/20
                    file_name += ".placeholder"
                results[file_name] = {
                    'read': {
                        "model": "zero",
                        "provenance": "default",
                    },
                    'write': {
                        "model": "discard",
                        "provenance": "default",
                    }
                }

                if section == "dev":
                    # /dev files get a default IOCTL model
                    results[file_name]['ioctl'] = {
                        '*': {"model": "return_const", "val": 0, "provenance": "default"}
                    }

        if len(results):
            return {'pseudofiles': results}


class LinksysHack(InitPlugin):
    '''
    Linksys specific hack from FirmAE with pseudofile model.
    '''
    patch_name = "pseudofiles.linksys"
    order = 200

    def patch(self, ctx: InitContext) -> dict:
        self.extract_dir = str(ctx.extracted_fs)
        result = defaultdict(dict)
        # TODO: The following changes from FirmAE should likely be disabled by default
        # as we can't consider this information as part of our search if it's in the initial config
        # Linksys specific hack from firmae
        if all(
            os.path.isfile(os.path.join(self.extract_dir, x[1:]))
            for x in ["/bin/gpio", "/usr/lib/libcm.so", "/usr/lib/libshared.so"]
        ):
            result["pseudofiles"]["/dev/gpio/in"] = {
                "read": {
                    "model": "return_const",
                    "val": 0xFFFFFFFF,
                    "provenance": "expert",
                }
            }
            # /dev/gpio/in needs /dev/gpio to be a directory, but the expert
            # knowledge patch models /dev/gpio as a device. A path can't be both
            # (penguin#931), so switch that device off for these targets.
            result["pseudofiles"]["/dev/gpio"] = {"disabled": True}

        return result
