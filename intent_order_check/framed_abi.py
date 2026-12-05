"""Classify framed ABI values."""
ZERO_WORD = bytes(32)
DYNAMIC_PREFIX = (64).to_bytes(32, 'big') + (96).to_bytes(32, 'big') + ZERO_WORD

def classify_framed_abi(raw: bytes) -> tuple[str, str]:
    if len(raw) < 96 or len(raw) % 32: return ('error', 'invalid framed ABI value: length must be at least 96 and a multiple of 32 bytes')
    if raw[:96] == DYNAMIC_PREFIX and len(raw) > 96: return ('info', f'framed ABI value is dynamic ({len(raw)} bytes)')
    bad = []
    if int.from_bytes(raw[:32], 'big') != len(raw)-32: bad.append('prefix word does not match length')
    if raw[-32:] != ZERO_WORD: bad.append('trailing 32-byte suffix word is non-zero')
    if bad: return ('error', 'invalid framed ABI value: ' + ' and '.join(bad))
    return ('info', f'framed ABI value is static ({len(raw)} bytes)')
