#ifndef HDR_H
#define HDR_H

#include <stdint.h>

#define SLOT(value) ((value) & 15)

struct slice {
    uint16_t slice_num;
};

int decode(struct slice *slice, int index);

#endif
