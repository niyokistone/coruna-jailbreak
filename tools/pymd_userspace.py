#!/usr/bin/env python3
"""Run pymobiledevice3 with a Windows-friendly mDNS address formatting.

Windows interface names can exceed the 63 byte scope-zone limit accepted by
getaddrinfo's IDNA path. Keep IPv6 scopes only when short enough; unscoped
link-local attempts fail cleanly and the following IPv4 address is used.
"""
from pymobiledevice3.bonjour import Address

_original_full_ip = Address.full_ip


def _safe_full_ip(self):
    if self.iface and len(self.iface) > 24:
        return self.ip
    return _original_full_ip.fget(self)


Address.full_ip = property(_safe_full_ip)

from pymobiledevice3.__main__ import main  # noqa: E402

if __name__ == "__main__":
    main()
