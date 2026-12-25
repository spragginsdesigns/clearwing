#include <stdint.h>
#include "hdr.h"

static uint16_t slice_table[16] = {
    1,
    2,
};

int decode(struct slice *slice, int index)
{
    slice->slice_num = slice_table[SLOT(index)];
    return slice->slice_num;
}

int after_decode;
