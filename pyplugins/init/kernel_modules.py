"""
Symlink the guest kernel module directory to the emulated kernel's version.
"""

import os

from penguin.init_plugin import InitContext, InitPlugin
from penguin.static_analyses import resolve_in_root


class KernelModules(InitPlugin):
    """
    Create a symlink from the guest kernel module path to our kernel's module path.
    (ie.., /lib/modules/1.2.0-custom -> /lib/modules/4.10.0)
    """
    patch_name = "static.kernel_modules"
    order = 210

    def patch(self, ctx: InitContext) -> dict | None:
        versions = self.plugins.KernelVersionFinder.versions
        if versions["source"] != "lib/modules":
            return None
        # uname -r in the guest has three numbers (4.10.0)
        guest = ".".join((versions["selected_kernel"].split(".") + ["0", "0"])[:3])
        modules_dir = resolve_in_root(str(ctx.extracted_fs), "/lib/modules")
        if modules_dir and os.path.lexists(os.path.join(modules_dir, guest)):
            return None  # the firmware has that directory
        return {"static_files": {
            f"/lib/modules/{guest}": {
                "type": "symlink",
                "target": f"/lib/modules/{versions['firmware_kernel']}",
            },
        }}
