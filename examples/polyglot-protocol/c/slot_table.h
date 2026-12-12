#ifndef ECHORPC_SLOT_TABLE_H
#define ECHORPC_SLOT_TABLE_H

#include <stdint.h>

// @atlas:contract echorpc.slot_geometry
#define MAX_SLOTS 16

typedef struct {
    uint32_t stream_id;
    uint8_t active;
} EchoSlot;

static inline int echorpc_slot_valid(uint32_t idx) {
    return idx < MAX_SLOTS;
}

#endif
