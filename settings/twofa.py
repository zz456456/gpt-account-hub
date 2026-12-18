"""Bounded retry settings for standalone 2FA reauthentication."""
from settings.env_loader import apply_env_overrides
TWOFA_REAUTH_MAX_ATTEMPTS = 3
TWOFA_REAUTH_RETRY_DELAY = 3.0
apply_env_overrides(globals(), {
    'TWOFA_REAUTH_MAX_ATTEMPTS': 'int',
    'TWOFA_REAUTH_RETRY_DELAY': 'float',
})
