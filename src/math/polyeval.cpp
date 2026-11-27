#include "math/polyeval.h"

#include <algorithm>
#include <array>
#include <limits>
#include <stdexcept>
#include <unordered_map>
#include <utility>
#include <vector>

#include "mpc/secure_ops.h"
#include "mpc/api.h"
#include "buildingblock/comparison.h"
#include "buildingblock/mic.h"
#include "buildingblock/ring_extension.h"
#include "buildingblock/truncation.h"
#include "fss/internal/ggm.h"
#include "fss/internal/payload_conversion.h"

namespace {

GroupElement signExtendPublicValue(GroupElement value, int output_bits) {
    assert(output_bits >= value.bitsize);
    uint64_t extended_value = value.value;
    if (value.bitsize < 64 &&
        value.value > ((uint64_t(1) << (value.bitsize - 1)) - 1)) {
        extended_value |= ((uint64_t(1) << (output_bits - value.bitsize)) - 1)
                          << value.bitsize;
    }
    return GroupElement(extended_value, output_bits);
}

uint64_t binomialCoefficient(int n, int k) {
    if (k < 0 || k > n) {
        return 0;
    }
    if (k > n - k) {
        k = n - k;
    }
    __uint128_t result = 1;
    for (int i = 1; i <= k; i++) {
        result = (result * static_cast<uint64_t>(n - k + i)) /
                 static_cast<uint64_t>(i);
    }
    return static_cast<uint64_t>(result);
}

GroupElement publicPower(uint64_t base, int exponent, int bits) {
    GroupElement result(1, bits);
    GroupElement cur(base, bits);
    int e = exponent;
    while (e > 0) {
        if (e & 1) {
            result = result * cur;
        }
        e >>= 1;
        if (e > 0) {
            cur = cur * cur;
        }
    }
    return result;
}

BooleanElement blockLsb(const osuCrypto::block& input) {
    return _mm_cvtsi128_si64x(input) & 1;
}

GroupElement prescalePublicCoefficient(GroupElement coefficient,
                                       int coefficient_bits, int wide_bits,
                                       int scale_shift) {
    coefficient.bitsize = coefficient_bits;
    GroupElement extended = signExtendPublicValue(coefficient, wide_bits);
    __uint128_t shifted =
        static_cast<__uint128_t>(extended.value) << scale_shift;
    return GroupElement(static_cast<uint64_t>(shifted), wide_bits);
}

void validateMicPolyEvalShape(const PublicPiecewisePolyData& poly,
                              const MICPolyEvalKeyPack& key) {
    if (poly.Bin != key.Bin || poly.Bout != key.Bout ||
        poly.scale != key.scale || poly.degree != key.degree ||
        static_cast<int>(poly.breakpoints.size()) != key.segment_count + 1) {
        throw std::invalid_argument("MIC PolyEval public data does not match key");
    }
}

uint64_t prefixStateKey(int level, uint64_t prefix) {
    return (static_cast<uint64_t>(level) << 32) | prefix;
}

GroupElement evalPrefixPayload(int party_id, const DPFKeyPack& key,
                               const GroupElement& root_payload_cw,
                               int prefix_level, osuCrypto::block node,
                               BooleanElement control_bit) {
    const osuCrypto::block label = dfss::internal::setBlockLsb(
        node, static_cast<osuCrypto::u8>(control_bit));
    const uint64_t converted_value =
        dfss::internal::convertPayload_iDPF(key.Bout, label);
    GroupElement converted(converted_value, key.Bout);
    const GroupElement& cw =
        prefix_level == 0 ? root_payload_cw : key.g[prefix_level - 1];
    GroupElement local_output =
        converted + cw * static_cast<uint64_t>(control_bit);
    return party_id == SERVER ? local_output : -local_output;
}

struct PrefixEvalState {
    osuCrypto::block node = osuCrypto::ZeroBlock;
    BooleanElement control_bit = 0;
    GroupElement prefix_sum;
    int sign_count = 0;
    BooleanElement previous_direction = 0;
};

std::unordered_map<uint64_t, GroupElement> evalPrefixBoundaries(
    int party_id, const DPFKeyPack& key, const GroupElement& root_payload_cw,
    GroupElement payload_share, const std::vector<uint64_t>& endpoints) {
    if (key.Bin >= 32) {
        throw std::invalid_argument("MIC prefix evaluation supports Bin < 32");
    }
    const int n = key.Bin;
    const uint64_t domain = uint64_t(1) << n;
    std::vector<uint64_t> sorted = endpoints;
    std::sort(sorted.begin(), sorted.end());
    sorted.erase(std::unique(sorted.begin(), sorted.end()), sorted.end());

    std::unordered_map<uint64_t, PrefixEvalState> memo;
    PrefixEvalState root;
    root.node = key.k[0];
    root.control_bit = static_cast<BooleanElement>(party_id - 2);
    root.prefix_sum = GroupElement(0, key.Bout);
    memo[prefixStateKey(0, 0)] = root;

    std::unordered_map<uint64_t, GroupElement> result;
    osuCrypto::AES aes;
    const static osuCrypto::block pt[2] = {osuCrypto::ZeroBlock,
                                           osuCrypto::OneBlock};
    osuCrypto::block ct[2];

    for (uint64_t endpoint : sorted) {
        if (endpoint == 0) {
            result[endpoint] = GroupElement(0, key.Bout);
            continue;
        }
        if (endpoint == domain) {
            result[endpoint] = payload_share;
            continue;
        }
        if (endpoint > domain) {
            throw std::invalid_argument("MIC endpoint outside domain");
        }

        const uint64_t phi = endpoint - 1;
        int cached_level = 0;
        uint64_t cached_prefix = 0;
        for (int level = n; level >= 0; level--) {
            const uint64_t prefix =
                level == 0 ? 0 : (phi >> (n - level));
            if (memo.find(prefixStateKey(level, prefix)) != memo.end()) {
                cached_level = level;
                cached_prefix = prefix;
                break;
            }
        }

        PrefixEvalState state =
            memo[prefixStateKey(cached_level, cached_prefix)];
        for (int level = cached_level; level < n; level++) {
            const BooleanElement direction =
                static_cast<BooleanElement>((phi >> (n - 1 - level)) & 1);
            if (direction != state.previous_direction) {
                GroupElement prefix_output = evalPrefixPayload(
                    party_id, key, root_payload_cw, level, state.node,
                    state.control_bit);
                state.prefix_sum =
                    (state.sign_count % 2 == 0)
                        ? state.prefix_sum + prefix_output
                        : state.prefix_sum - prefix_output;
                state.sign_count++;
            }

            aes.setKey(state.node);
            aes.ecbEncTwoBlocks(pt, ct);
            const osuCrypto::block level_cw = key.k[level + 1];
            const BooleanElement level_tau = key.v[2 * level + direction];
            if (state.control_bit == static_cast<BooleanElement>(1)) {
                state.node = ct[direction] ^ level_cw;
                state.control_bit = blockLsb(ct[direction]) ^ level_tau;
            } else {
                state.node = ct[direction];
                state.control_bit = blockLsb(ct[direction]);
            }
            state.previous_direction = direction;

            const uint64_t next_prefix =
                level + 1 == 0 ? 0 : (phi >> (n - (level + 1)));
            memo[prefixStateKey(level + 1, next_prefix)] = state;
        }

        if ((phi & 1) == 0) {
            GroupElement leaf_output = evalPrefixPayload(
                party_id, key, root_payload_cw, n, state.node,
                state.control_bit);
            state.prefix_sum =
                (state.sign_count % 2 == 0)
                    ? state.prefix_sum + leaf_output
                    : state.prefix_sum - leaf_output;
        }
        result[endpoint] = state.prefix_sum;
    }
    return result;
}

void micWithDeltaValue(int party_id, uint64_t delta_value,
                       const PublicInterval* intervals, int interval_count,
                       GroupElement* output, const MICKeyPack& key) {
    if (key.Bin <= 0 || key.Bin >= 32) {
        throw std::invalid_argument("mic requires 0 < Bin < 32");
    }
    const uint64_t domain = uint64_t(1) << key.Bin;
    delta_value %= domain;

    std::vector<uint64_t> shifted_left(interval_count, 0);
    std::vector<uint64_t> shifted_right(interval_count, 0);
    std::vector<uint64_t> lengths(interval_count, 0);
    std::vector<uint64_t> endpoints;

    for (int i = 0; i < interval_count; i++) {
        if (intervals[i].left > intervals[i].right ||
            intervals[i].right > domain) {
            throw std::invalid_argument(
                "mic interval must satisfy 0 <= left <= right <= 2^Bin");
        }
        const uint64_t length = intervals[i].right - intervals[i].left;
        lengths[i] = length;
        if (length == 0 || length == domain) {
            continue;
        }
        shifted_left[i] = (intervals[i].left + domain - delta_value) % domain;
        shifted_right[i] =
            (intervals[i].right % domain + domain - delta_value) % domain;
        endpoints.push_back(shifted_left[i]);
        endpoints.push_back(shifted_right[i]);
    }

    std::unordered_map<uint64_t, GroupElement> prefix_values =
        evalPrefixBoundaries(party_id, key.iDPFKey, key.root_payload_cw,
                             key.payload_share, endpoints);

    for (int i = 0; i < interval_count; i++) {
        if (lengths[i] == 0) {
            output[i] = GroupElement(0, key.Bout);
        } else if (lengths[i] == domain) {
            output[i] = key.payload_share;
        } else if (shifted_left[i] < shifted_right[i]) {
            output[i] =
                prefix_values[shifted_right[i]] - prefix_values[shifted_left[i]];
        } else {
            output[i] = key.payload_share - prefix_values[shifted_left[i]] +
                        prefix_values[shifted_right[i]];
        }
    }
}

}  // namespace

namespace dfss {

MICPolyEvalKeyPack micPolyEvalOffline(
    int party_id, const PublicPiecewisePolyData& poly) {
    if (poly.Bin <= 0 || poly.Bin >= 31 || poly.Bout <= 0 ||
        poly.scale < 0 || poly.degree < 0) {
        throw std::invalid_argument("micPolyEvalOffline invalid parameters");
    }
    const int segment_count = static_cast<int>(poly.breakpoints.size()) - 1;
    if (segment_count <= 0) {
        throw std::invalid_argument("micPolyEvalOffline requires segments");
    }
    const int64_t truncation = int64_t(poly.degree) * poly.scale;
    const int64_t widened_bits = poly.Bout + truncation;
    if (widened_bits < poly.Bin || widened_bits <= 0 || widened_bits > 63) {
        throw std::invalid_argument(
            "micPolyEvalOffline requires Bin <= Bout + degree*scale <= 63");
    }
    if (poly.degree > std::numeric_limits<int>::max() / 4 || truncation >= 31) {
        throw std::invalid_argument("micPolyEvalOffline preprocessing dimensions are too large");
    }
    const int wide_bits = static_cast<int>(widened_bits);

    MICPolyEvalKeyPack key;
    key.Bin = poly.Bin;
    key.Bout = poly.Bout;
    key.wide_bits = wide_bits;
    key.scale = poly.scale;
    key.degree = poly.degree;
    key.segment_count = segment_count;

    GroupElement one(static_cast<uint64_t>(party_id - SERVER), wide_bits);
    if (poly.degree > 0 && wide_bits != poly.Bin) {
        // The selection and sign masks are independent and use the same ring widths.
        std::array<MICKeyPack, 2> mic_keys;
        micOfflineBatch(party_id, poly.Bin, wide_bits, one, mic_keys.data(),
                        static_cast<int>(mic_keys.size()));
        key.MICKey = std::move(mic_keys[0]);
        key.ExtKey.input_bits = poly.Bin;
        key.ExtKey.output_bits = wide_bits;
        key.ExtKey.SignKey = {poly.Bin, wide_bits, 0, std::move(mic_keys[1])};
        key.ExtKey.CarryKey = comparisonOffline(party_id, poly.Bin + 1, wide_bits, one);
    } else {
        key.MICKey = micOffline(party_id, poly.Bin, wide_bits, one);
    }
    if (truncation > 0) {
        key.TruncKey = signedTruncateOffline(
            party_id, wide_bits, static_cast<int>(truncation));
    }

    key.r_powers = makeKeyArray<GroupElement>(poly.degree + 1);
    key.r_powers[0] = one;
    if (poly.degree == 0) {
        return key;
    }

    auto rng = secure_prng();
    key.r_powers[1] = random_ge_from_prng(rng, wide_bits);
    const int power_count = poly.degree - 1;
    const int triple_count = power_count + poly.degree;
    const GroupElement zero(0, wide_bits);
    std::vector<GroupElement> a(triple_count, zero), b(triple_count, zero);
    std::vector<GroupElement> c(triple_count, zero);
    beaver_mult_offline(party_id, a.data(), b.data(), c.data(), peer, triple_count);

    // Offline shares of r^j let online evaluation recover all powers from one
    // opened delta. Each offline multiplication opens both differences together.
    for (int power = 2; power <= poly.degree; ++power) {
        const int index = power - 2;
        beaverMultOnlineOneRound(party_id, &key.r_powers[power - 1], &key.r_powers[1],
                                 a.data() + index, b.data() + index, c.data() + index,
                                 &key.r_powers[power], 1);
    }

    key.MulAList = makeKeyArray<GroupElement>(poly.degree);
    key.MulBList = makeKeyArray<GroupElement>(poly.degree);
    key.MulCList = makeKeyArray<GroupElement>(poly.degree);
    std::copy_n(a.data() + power_count, poly.degree, key.MulAList.data());
    std::copy_n(b.data() + power_count, poly.degree, key.MulBList.data());
    std::copy_n(c.data() + power_count, poly.degree, key.MulCList.data());
    return key;
}

void micPolyEvalOfflineBatch(int party_id, const PublicPiecewisePolyData& poly,
                             MICPolyEvalKeyPack* keys, int count) {
    if (count == 1) {
        keys[0] = micPolyEvalOffline(party_id, poly);
        return;
    }
    const int64_t truncation = int64_t(poly.degree) * poly.scale;
    const int64_t wide_bits = poly.Bout + truncation;
    const int segment_count = static_cast<int>(poly.breakpoints.size()) - 1;
    const int64_t triples_per_input = poly.degree > 0 ? 2LL * poly.degree - 1 : 0;
    if (count <= 0 || poly.Bin <= 0 || poly.Bin >= 31 || poly.Bout <= 0 ||
        poly.scale < 0 || poly.degree < 0 || segment_count <= 0 ||
        wide_bits < poly.Bin || wide_bits > 63 || truncation >= 31 ||
        triples_per_input * count > std::numeric_limits<int>::max() / 2) {
        throw std::invalid_argument("micPolyEvalOfflineBatch invalid parameters");
    }

    const int ring_bits = static_cast<int>(wide_bits);
    const GroupElement one(static_cast<uint64_t>(party_id - SERVER), ring_bits);
    const GroupElement zero(0, ring_bits);
    {
        std::vector<MICKeyPack> mic_keys(count);
        micOfflineBatch(party_id, poly.Bin, ring_bits, one, mic_keys.data(), count);
        for (int i = 0; i < count; ++i) {
            keys[i] = {};
            keys[i].Bin = poly.Bin;
            keys[i].Bout = poly.Bout;
            keys[i].wide_bits = ring_bits;
            keys[i].scale = poly.scale;
            keys[i].degree = poly.degree;
            keys[i].segment_count = segment_count;
            keys[i].MICKey = std::move(mic_keys[i]);
        }
    }
    if (poly.degree == 0) {
        return;
    }
    if (ring_bits != poly.Bin) {
        std::vector<SignedRingExtensionKeyPack> extension_keys(count);
        signedRingExtendOfflineBatch(party_id, poly.Bin, ring_bits,
                                     extension_keys.data(), count);
        for (int i = 0; i < count; ++i) {
            keys[i].ExtKey = std::move(extension_keys[i]);
        }
    }
    if (truncation > 0) {
        std::vector<SignedTruncateKeyPack> truncation_keys(count);
        signedTruncateOfflineBatch(party_id, ring_bits, truncation,
                                    truncation_keys.data(), count);
        for (int i = 0; i < count; ++i) {
            keys[i].TruncKey = std::move(truncation_keys[i]);
        }
    }

    const int triple_count = static_cast<int>(triples_per_input * count);
    std::vector<GroupElement> a(triple_count, zero), b(triple_count, zero);
    std::vector<GroupElement> c(triple_count, zero);
    beaver_mult_offline(party_id, a.data(), b.data(), c.data(), peer, triple_count);
    auto rng = secure_prng();
    std::vector<GroupElement> masks(count);
    for (int i = 0; i < count; ++i) {
        masks[i] = random_ge_from_prng(rng, ring_bits);
        auto& key = keys[i];
        key.r_powers = makeKeyArray<GroupElement>(poly.degree + 1);
        key.r_powers[0] = one;
        key.r_powers[1] = masks[i];
        key.MulAList = makeKeyArray<GroupElement>(poly.degree);
        key.MulBList = makeKeyArray<GroupElement>(poly.degree);
        key.MulCList = makeKeyArray<GroupElement>(poly.degree);
        const int eval_offset = (poly.degree - 1) * count + i * poly.degree;
        std::copy_n(a.data() + eval_offset, poly.degree, key.MulAList.get());
        std::copy_n(b.data() + eval_offset, poly.degree, key.MulBList.get());
        std::copy_n(c.data() + eval_offset, poly.degree, key.MulCList.get());
    }

    // All masks at a given power are independent and use one opening.
    std::vector<GroupElement> previous = masks;
    std::vector<GroupElement> next(count);
    for (int power = 2; power <= poly.degree; ++power) {
        const int offset = (power - 2) * count;
        beaverMultOnlineOneRound(party_id, previous.data(), masks.data(),
                                 a.data() + offset, b.data() + offset,
                                 c.data() + offset, next.data(), count);
        for (int i = 0; i < count; ++i) {
            keys[i].r_powers[power] = next[i];
        }
        previous.swap(next);
    }
}

GroupElement micPolyEval(int party_id, GroupElement input,
                         const PublicPiecewisePolyData& poly,
                         const MICPolyEvalKeyPack& key) {
    GroupElement output;
    micPolyEvalBatch(party_id, &input, poly, &key, &output, 1);
    return output;
}

void micPolyEvalBatch(int party_id, const GroupElement* inputs,
                     const PublicPiecewisePolyData& poly,
                     const MICPolyEvalKeyPack* keys, GroupElement* outputs,
                     int count) {
    if (count <= 0 || count > std::numeric_limits<int>::max() / 3 ||
        poly.degree < 0 ||
        int64_t(count) * poly.degree > std::numeric_limits<int>::max() / 2) {
        throw std::invalid_argument("MIC PolyEval invalid batch size or degree");
    }

    const auto& first = keys[0];
    validateMicPolyEvalShape(poly, first);
    const int input_bits = poly.Bin;
    const int wide_bits = first.wide_bits;
    const int degree = poly.degree;
    const int segments = first.segment_count;
    const uint64_t domain = uint64_t(1) << input_bits;
    std::vector<PublicInterval> intervals(segments);
    for (int m = 0; m < segments; ++m) {
        intervals[m] = {poly.breakpoints[m], poly.breakpoints[m + 1]};
        if (intervals[m].left >= intervals[m].right ||
            intervals[m].right > domain) {
            throw std::invalid_argument("MIC PolyEval invalid breakpoint");
        }
    }

    const bool extend = degree > 0 && wide_bits != input_bits;
    const int offsets_per_input = extend ? 3 : 1;
    const int offset_bits = input_bits + extend;
    std::vector<GroupElement> offsets(count * offsets_per_input);
    for (int i = 0; i < count; ++i) {
        const auto& key = keys[i];
        const auto input = inputs[i];
        validateMicPolyEvalShape(poly, key);
        if (input.bitsize != input_bits || key.wide_bits != wide_bits) {
            throw std::invalid_argument("MIC PolyEval input or key ring mismatch");
        }
        const int j = i * offsets_per_input;
        offsets[j] = GroupElement((input - key.MICKey.rho_share).value, offset_bits);
        if (extend) {
            offsets[j + 1] = GroupElement(input.value, offset_bits) -
                             key.ExtKey.CarryKey.MICKey.rho_share;
            offsets[j + 2] = GroupElement(
                (input - key.ExtKey.SignKey.MICKey.rho_share).value, offset_bits);
        }
    }

    // The segment and extension masks for all inputs are opened together.
    reconstruct(static_cast<int>(offsets.size()), offsets.data(), offset_bits);
    const GroupElement zero(0, wide_bits);
    const GroupElement one(static_cast<uint64_t>(party_id - SERVER), wide_bits);
    std::vector<GroupElement> coefficients(
        static_cast<size_t>(count) * (degree + 1), zero);
    std::vector<GroupElement> indicators(segments);
    std::vector<GroupElement> deltas(degree > 0 ? count : 0);
    const PublicInterval carry_interval = {0, domain};
    const PublicInterval sign_interval = {0, domain / 2};
    for (int i = 0; i < count; ++i) {
        const auto& key = keys[i];
        const int j = i * offsets_per_input;
        micWithDeltaValue(party_id, offsets[j].value, intervals.data(),
                          segments, indicators.data(), key.MICKey);
        if (degree > 0) {
            GroupElement x = inputs[i];
            if (extend) {
                GroupElement below_modulus(0, wide_bits), nonnegative(0, wide_bits);
                micWithDeltaValue(party_id, offsets[j + 1].value, &carry_interval,
                                  1, &below_modulus, key.ExtKey.CarryKey.MICKey);
                micWithDeltaValue(party_id, offsets[j + 2].value, &sign_interval,
                                  1, &nonnegative, key.ExtKey.SignKey.MICKey);
                x = GroupElement(x.value, wide_bits) -
                    (one - below_modulus) * domain - (one - nonnegative) * domain;
            }
            deltas[i] = x + key.r_powers[1];
        }
        auto* selected = coefficients.data() + static_cast<size_t>(i) * (degree + 1);
        for (int m = 0; m < segments; ++m) {
            for (int power = 0; power <= degree; ++power) {
                const auto coefficient = prescalePublicCoefficient(
                    poly.coefficients[static_cast<size_t>(m) * (degree + 1) + power],
                    poly.Bout, wide_bits, (degree - power) * poly.scale);
                selected[power] = selected[power] + coefficient * indicators[m];
            }
        }
    }

    if (degree == 0) {
        for (int i = 0; i < count; ++i) {
            outputs[i] = GroupElement(coefficients[i].value, poly.Bout);
        }
        return;
    }

    reconstruct(count, deltas.data(), wide_bits);
    const int products = count * degree;
    std::vector<GroupElement> lhs(products), rhs(products), a(products), b(products),
        c(products), product(products);
    std::vector<GroupElement> sums(count);
    for (int i = 0; i < count; ++i) {
        const auto& key = keys[i];
        const auto* selected = coefficients.data() + static_cast<size_t>(i) * (degree + 1);
        sums[i] = selected[0];
        for (int power = 1; power <= degree; ++power) {
            GroupElement power_share = zero;
            for (int j = 0; j <= power; ++j) {
                const uint64_t binom = binomialCoefficient(power, j);
                const auto delta_power = publicPower(deltas[i].value, power - j, wide_bits);
                const auto term = key.r_powers[j] * binom * delta_power.value;
                power_share = power_share + ((j % 2 == 1) ? -term : term);
            }
            const int slot = i * degree + power - 1;
            lhs[slot] = selected[power];
            rhs[slot] = power_share;
            a[slot] = key.MulAList[power - 1];
            b[slot] = key.MulBList[power - 1];
            c[slot] = key.MulCList[power - 1];
        }
    }

    beaverMultOnlineOneRound(party_id, lhs.data(), rhs.data(), a.data(), b.data(),
                             c.data(), product.data(), products);
    for (int i = 0; i < count; ++i) {
        for (int j = 0; j < degree; ++j) {
            sums[i] = sums[i] + product[i * degree + j];
        }
    }

    const int truncation = degree * poly.scale;
    if (truncation == 0) {
        for (int i = 0; i < count; ++i) {
            outputs[i] = GroupElement(sums[i].value, poly.Bout);
        }
        return;
    }
    if (count == 1) {
        outputs[0] = signedTruncate(party_id, sums[0], truncation, first.TruncKey);
        return;
    }
    std::vector<SignedTruncateKeyPack> truncations(count);
    for (int i = 0; i < count; ++i) {
        truncations[i] = keys[i].TruncKey;
    }
    signedTruncateBatch(party_id, sums.data(), truncation, truncations.data(),
                        outputs, count);
}

}  // namespace dfss
