"""Toy slice decoder scanned by the proof-explorer fixture. Never imported.

`decode_slice` lets a live slice number reach the reserved 0xFFFF sentinel.
`decode_slice_checked` is the same code with the guard that fixes it.
`copy_block` looks like an out-of-bounds write but resizes its buffer first.
"""


def decode_slice(slice_num, index, neighbor):
    state_table = [0xFFFF] * 8
    slice_num += 1
    state_table[index] = slice_num
    return state_table[neighbor]


def decode_slice_checked(slice_id, index, neighbor):
    checked_table = [0xFFFF] * 8
    slice_id += 1
    if slice_id >= 0xFFFF:
        return None
    checked_table[index] = slice_id
    return checked_table[neighbor]


def copy_block(packet, length):
    block = bytearray(64)
    block = grow_block(block, length)
    block[0:length] = packet[0:length]
    return block


def grow_block(block, length):
    if length > len(block):
        block.extend(bytes(length - len(block)))
    return block
