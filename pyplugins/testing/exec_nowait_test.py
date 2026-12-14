"""fs.exec_program with wait=False and wait=True (test_target exec_nowait.yaml).

Guest portalcall 0xe7ec0001:

* a1=1: start N wait=False execs back to back in one portal call, each with
  its own argv and envp. The portal region is rewritten with the next exec's
  blob while the earlier helpers may not have started yet, so a driver that
  reads argv/envp after the EXEC op has returned hands a child another exec's
  arguments (rehosting/igloo_driver#139). The guest script checks each child.
* a1=2: one wait=True exec whose exit code (7) must come back.
"""
from os.path import join

from penguin import Plugin, plugins

MAGIC = 0xe7ec0001
N = 16
SH = "/igloo/utils/sh"


class ExecNowaitTest(Plugin):
    def __init__(self):
        self.out = open(join(self.get_arg("outdir"), "exec_nowait_test.txt"), "w", buffering=1)

    @plugins.portalcall.portalcall(MAGIC)
    def go(self, a1, a2, a3, a4):
        if a1 == 1:
            for i in range(N):
                pad = [f"p{i}_{k}" for k in range(10)]
                argv = [SH, "-c",
                        'echo "i=$1 last=${11} env=$ENW" > /tmp/enw.$1',
                        "x", str(i)] + pad
                r = yield from plugins.fs.exec_program(
                    exe_path=SH, argv=argv, envp={"ENW": f"E{i}", "PATH": "/igloo/utils"},
                    wait=False)
                self.out.write(f"nowait {i} ret={r}\n")
            return 0
        if a1 == 2:
            r = yield from plugins.fs.exec_program(
                exe_path=SH, argv=[SH, "-c", 'echo "wait env=$ENW" > /tmp/ew; exit 7'],
                envp={"ENW": "W1"}, wait=True)
            self.out.write(f"wait ret={r}\n")
            return 1 if r in (7, 7 << 8) else 2
        return 3
