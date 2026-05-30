from pathlib import Path
import re

# Repository root (two levels up from this file: repo/tool/config.py -> repo)
REPO_ROOT = Path(__file__).resolve().parents[1]

# Point to the volatility runner inside the repo by default (works on Windows)
VOLATILITY_PATH = REPO_ROOT / "volatility3-stable" / "vol.py"

# Output directory inside the repo
OUTPUT_DIR = REPO_ROOT / "output"

# Ripgrep settings for fast byte-safe string search in dumps/extracted files.
RIPGREP_INSTALL_CMD = "winget install BurntSushi.ripgrep.MSVC"
RIPGREP_BINARY = "rg.exe"


def build_ripgrep_command(pattern, target_path):
    """Build a ripgrep command for scanning memory dumps or extracted files."""
    return [RIPGREP_BINARY, "-a", str(pattern), str(target_path)]


# Helper: normalize a Windows-style path for drive-agnostic comparisons
def normalize_path_for_comparison(p):
        """Return a lowercase path with backslashes and no drive letter.

        Examples:
            'C:\\\Windows\\System32\\cmd.exe' -> '\\windows\\system32\\cmd.exe'
            '\\Device\\HarddiskVolume...'
        """
        if p is None:
                return p
        s = str(p).lower().replace('/', '\\')
        # strip leading drive letter like 'c:'
        s = re.sub(r'^[a-z]:', '', s)
        return s

# Tri thức bộ nhớ: Tiến trình hệ thống được phép mồ côi kèm Session ID bắt buộc
# Cấu trúc: "tên_tiến_trình": ( {tập_hợp_đường_dẫn_hợp_lệ}, session_id_hợp_lệ )
# Nếu session_id_hợp_lệ là None nghĩa là tiến trình đó chấp nhận mọi Session
ORPHAN_WHITELIST = {
    "csrss.exe": ({"c:\\windows\\system32\\csrss.exe"}, None),
    "wininit.exe": ({"c:\\windows\\system32\\wininit.exe"}, 0),
    "winlogon.exe": ({"c:\\windows\\system32\\winlogon.exe"}, None),
    "explorer.exe": ({"c:\\windows\\explorer.exe"}, None),
    "lsass.exe": ({"c:\\windows\\system32\\lsass.exe"}, 0),
    "lsm.exe": ({"c:\\windows\\system32\\lsm.exe"}, 0),
    "smss.exe": ({"c:\\windows\\system32\\smss.exe"}, 0),
}

# ---------------------------------------------------------------------------
# Path-based suspicion — blacklist thư mục bất thường
# ---------------------------------------------------------------------------

SUSPICIOUS_PATH_KEYWORDS = {
    "\\temp\\",
    "\\tmp\\",
    "\\appdata\\local\\temp\\",
    "\\appdata\\roaming\\",
    "\\downloads\\",
    "\\desktop\\",
    "\\public\\",
    "\\recycle",
    "\\users\\default\\",
}

# Path prefix hợp lệ — nếu path bắt đầu bằng các thư mục này thì không cần nghi ngờ
SAFE_PATH_PREFIXES = {
    "c:\\windows\\system32\\",
    "c:\\windows\\syswow64\\",
    "c:\\windows\\",
    "c:\\program files\\",
    "c:\\program files (x86)\\",
    "\\systemroot\\",
    "\\device\\harddiskvolume",
}
