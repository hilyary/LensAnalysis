import contextlib

from volatility3.framework import constants, exceptions
from volatility3.framework.automagic import pdbscan
from volatility3.framework.symbols.windows import pdbutil


def _lens_check_kernel_offset(self, context, vlayer, address, progress_callback=None):
    try:
        valid_kernel = None
        kernel_pdb_names = [
            bytes(name + ".pdb", "utf-8")
            for name in constants.windows.KERNEL_MODULE_NAMES
        ]
        with contextlib.suppress(exceptions.InvalidAddressException):
            if vlayer.read(address, 0x2) == b"MZ":
                res = list(
                    pdbutil.PDBUtility.pdbname_scan(
                        ctx=context,
                        layer_name=vlayer.name,
                        page_size=vlayer.page_size,
                        pdb_names=kernel_pdb_names,
                        progress_callback=progress_callback,
                        start=address,
                        end=address + self.max_pdb_size,
                    )
                )
                for candidate in res:
                    if candidate.get("mz_offset") == address:
                        valid_kernel = (vlayer.name, address, candidate)
                        break
        return valid_kernel
    except Exception:
        if _original is not None:
            return _original(self, context, vlayer, address, progress_callback)
        raise


_original = getattr(pdbscan.KernelPDBScanner, "check_kernel_offset", None)
if _original is not None and not getattr(_original, "_lens_mz_owner_fix", False):
    _lens_check_kernel_offset._lens_mz_owner_fix = True
    pdbscan.KernelPDBScanner.check_kernel_offset = _lens_check_kernel_offset