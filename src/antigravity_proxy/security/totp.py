import secrets

import pyotp


def matched_step(secret: str, code: str, now: float) -> int | None:
    if not (len(code) == 6 and code.isascii() and code.isdigit()):
        return None
    otp = pyotp.TOTP(secret)
    current = int(now) // otp.interval
    for step in (current, current - 1, current + 1):
        if secrets.compare_digest(otp.generate_otp(step), code):
            return step
    return None
