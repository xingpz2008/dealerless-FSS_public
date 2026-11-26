#pragma once

#include "commons/types.h"
#include "commons/keypack.h"
#include "commons/public_data.h"

namespace dfss {

MICPolyEvalKeyPack micPolyEvalOffline(
    int party_id, const PublicPiecewisePolyData& poly);

// Generate independent single-use keys for inputs with the same public spline.
void micPolyEvalOfflineBatch(int party_id, const PublicPiecewisePolyData& poly,
                             MICPolyEvalKeyPack* keys, int count);

GroupElement micPolyEval(int party_id, GroupElement input,
                         const PublicPiecewisePolyData& poly,
                         const MICPolyEvalKeyPack& key);

}  // namespace dfss
