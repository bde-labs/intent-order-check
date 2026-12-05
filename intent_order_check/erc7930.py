"""Decode the ERC-7930 v1 envelope and report its diagnostics."""
def decode_erc7930(raw: bytes, *, require_address: bool = False) -> list[tuple[str, str]]:
    if len(raw) < 2: return [('error', 'too short for version')]
    version = int.from_bytes(raw[:2], 'big')
    if version != 1:
        return [('error', f'unsupported version 0x{version:04x}' + (' (incompatible MSB)' if version & 0x8000 else ''))]
    if len(raw) < 6: return [('error', 'too short for address envelope')]
    chain_type = int.from_bytes(raw[2:4], 'big'); n = raw[4]
    if 5 + n >= len(raw): return [('error', 'truncated before AddressLength')]
    a = raw[5+n]
    if len(raw) != 6+n+a: return [('error', 'address length mismatch')]
    if n == 0 and a == 0: return [('error', 'chain reference and address lengths are both zero')]
    out = []
    if chain_type == 0:
        if n and raw[5] == 0: out.append(('error', f'eip155 ChainReference has prohibited leading 0x00 byte (0x{raw[5:5+n].hex()})'))
        if a and a != 20: out.append(('warn', f'eip155 address has {a} bytes, expected 20'))
    else: out.append(('info', f'opaque chain type 0x{chain_type:04x} (chainRefLen={n}, addrLen={a})'))
    if require_address and not a: out.append(('error', 'Chain Identifier (AddressLength=0) is not allowed where an account or contract address is required'))
    return out
