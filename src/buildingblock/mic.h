#pragma once

#include "commons/types.h"
#include "commons/keypack.h"

namespace dfss {

MICKeyPack micOffline(int party_id, int Bin, int Bout, GroupElement payload);
void micOfflineBatch(int party_id, int Bin, int Bout, GroupElement payload,
                     MICKeyPack* keys, int count);

void mic(int party_id, GroupElement input, const PublicInterval* intervals,
         int interval_count, GroupElement* output, const MICKeyPack& key);

// Stores interval_count consecutive shares for each input in order.
void micBatch(int party_id, const GroupElement* inputs, int count,
              const PublicInterval* intervals, int interval_count,
              GroupElement* outputs, const MICKeyPack* keys);

MICBooleanKeyPack micBooleanOffline(int party_id, int Bin);

void micBoolean(int party_id, GroupElement input,
                const PublicInterval* intervals, int interval_count,
                BooleanElement* output, const MICBooleanKeyPack& key);

}  // namespace dfss
