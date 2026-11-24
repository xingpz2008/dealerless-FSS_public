#include "fss/idpf.h"

#include <algorithm>
#include <limits>
#include <memory>
#include <stdexcept>
#include <vector>

#include "mpc/secure_ops.h"
#include "mpc/api.h"
#include "fss/internal/ggm.h"
#include "fss/internal/payload_conversion.h"

namespace {

constexpr int kMaxFullTreeBits = 24;

void ensureSupportedFullTreeBits(const int bits, const char* caller) {
    if (bits < 0 || bits > kMaxFullTreeBits) {
        throw std::invalid_argument(
            std::string(caller) + " requires 0 <= bit length <= " +
            std::to_string(kMaxFullTreeBits) +
            " in the current full-tree implementation");
    }
}

BooleanElement blockLsb(const osuCrypto::block& input) {
    return _mm_cvtsi128_si64x(input) & 1;
}

}  // namespace

namespace dfss {

DPFKeyPack keyGeniDPF(int party_id, int Bin, int Bout,
                      const BooleanElement* alpha_bits,
                      const GroupElement* beta_per_level) {
    DPFKeyPack key;
    keyGeniDPFBatch(party_id, Bin, Bout, alpha_bits, beta_per_level, &key, 1);
    return key;
}

void keyGeniDPFBatch(int party_id, int Bin, int Bout,
                      const BooleanElement* alpha_bits,
                      const GroupElement* beta_per_level,
                      DPFKeyPack* keys, int count) {
    ensureSupportedFullTreeBits(Bin, "dfss::keyGeniDPFBatch");
    if (count <= 0 || count > std::numeric_limits<int>::max() / std::max(2, Bin)) {
        throw std::invalid_argument("dfss::keyGeniDPFBatch invalid key count");
    }
    const auto party_bit = static_cast<BooleanElement>(party_id - SERVER);
    const GroupElement sign(party_bit == 1 ? 1 : -1, Bout);
    auto rng = secure_prng();
    std::vector<internal::KeyGenTreeLevels<osuCrypto::block>> nodes;
    std::vector<internal::KeyGenTreeLevels<BooleanElement>> control;
    nodes.reserve(count);
    control.reserve(count);
    for (int key = 0; key < count; ++key) {
        nodes.emplace_back(Bin);
        control.emplace_back(Bin);
        auto& pack = keys[key];
        pack.Bin = Bin;
        pack.Bout = Bout;
        pack.groupSize = 1;
        pack.k = makeKeyArray<osuCrypto::block>(Bin + 1);
        pack.g = makeKeyArray<GroupElement>(Bin);
        pack.v = makeKeyArray<BooleanElement>(2 * Bin);
        pack.k[0] = nodes[key].current[0] = rng.get<osuCrypto::block>();
        control[key].current[0] = party_bit;
    }

    std::vector<osuCrypto::block> left(count), right(count), sigma(count);
    std::vector<BooleanElement> mux_inputs(count), tau(2 * count);
    const int payload_count = Bin * count;
    std::vector<BooleanElement> payload_choices(payload_count);
    std::vector<GroupElement> cw0(payload_count), cw1(payload_count);
    std::vector<GroupElement> payload_cw(payload_count, GroupElement(0, Bout));

    for (int level = 0; level < Bin; ++level) {
        const size_t level_size = size_t(1) << level;
        for (int key = 0; key < count; ++key) {
            const auto bit = alpha_bits[key * Bin + level];
            internal::expandDpfPrgLevel(nodes[key].current.get(), nodes[key].next.get(),
                                        level_size, left[key], right[key]);
            mux_inputs[key] = bit ^ party_bit;
            tau[2 * key] = blockLsb(left[key]) ^ bit ^ party_bit;
            tau[2 * key + 1] = blockLsb(right[key]) ^ bit;
        }
        multiplexer2(party_id, mux_inputs, left.data(), right.data(),
                     sigma.data(), count, peer);
        reconstruct(count, sigma.data(), tau.data(), 2 * count);

        for (int key = 0; key < count; ++key) {
            const auto tau0 = tau[2 * key];
            const auto tau1 = tau[2 * key + 1];
            keys[key].k[level + 1] = sigma[key];
            keys[key].v[2 * level] = tau0;
            keys[key].v[2 * level + 1] = tau1;

            auto& next = nodes[key].next;
            const auto& current_control = control[key].current;
            auto& next_control = control[key].next;
            uint64_t control_sum = 0;
            uint64_t level_sum = 0;
            for (size_t j = 0; j < level_size; ++j) {
                next_control[2 * j] = blockLsb(next[2 * j]);
                next_control[2 * j + 1] = blockLsb(next[2 * j + 1]);
                if (current_control[j]) {
                    next[2 * j] = next[2 * j] ^ sigma[key];
                    next[2 * j + 1] = next[2 * j + 1] ^ sigma[key];
                    next_control[2 * j] ^= tau0;
                    next_control[2 * j + 1] ^= tau1;
                }
            }
            for (size_t j = 0; j < 2 * level_size; ++j) {
                const auto label = internal::setBlockLsb(next[j], next_control[j]);
                level_sum += internal::convertPayload_iDPF(Bout, label);
                control_sum += next_control[j];
            }
            nodes[key].current.swap(next);
            control[key].current.swap(next_control);

            const int slot = key * Bin + level;
            payload_choices[slot] =
                internal::dpfPayloadChoiceBit(party_id, control_sum, 1);
            cw0[slot] = beta_per_level[level] + level_sum * sign;
            cw1[slot] = -beta_per_level[level] + level_sum * (-sign);
        }
    }

    if (payload_count > 0) {
        multiplexer2(party_id, payload_choices.data(), cw0.data(), cw1.data(),
                     payload_cw.data(), payload_count, peer);
        reconstruct(payload_count, payload_cw.data(), Bout);
        for (int key = 0; key < count; ++key) {
            std::copy_n(payload_cw.data() + key * Bin, Bin, keys[key].g.data());
        }
    }
}

DPFKeyPack keyGeniDPFBit(int party_id, int Bin,
                         const BooleanElement* alpha_bits) {
    ensureSupportedFullTreeBits(Bin, "dfss::keyGeniDPFBit");

    auto rng = secure_prng();
    auto s = rng.get<osuCrypto::block>();
    const size_t leafCapacity = size_t(1) << Bin;
    const size_t halfCapacity = (leafCapacity > 1) ? (leafCapacity / 2) : 1;
    auto largeLevelNodes =
        std::make_unique<osuCrypto::block[]>(leafCapacity);
    auto smallLevelNodes =
        std::make_unique<osuCrypto::block[]>(halfCapacity);
    auto largeControlBits = std::make_unique<BooleanElement[]>(leafCapacity);
    auto smallControlBits = std::make_unique<BooleanElement[]>(halfCapacity);
    osuCrypto::block* levelNodes =
        (Bin % 2 == 0) ? largeLevelNodes.get() : smallLevelNodes.get();
    osuCrypto::block* nextLevelNodes =
        (Bin % 2 == 0) ? smallLevelNodes.get() : largeLevelNodes.get();
    BooleanElement* levelControlBits =
        (Bin % 2 == 0) ? largeControlBits.get() : smallControlBits.get();
    BooleanElement* nextLevelControlBits =
        (Bin % 2 == 0) ? smallControlBits.get() : largeControlBits.get();

    levelNodes[0] = s;
    levelControlBits[0] = static_cast<BooleanElement>(party_id - 2);

    auto tau = makeKeyArray<BooleanElement>(Bin * 2);
    auto scw = makeKeyArray<osuCrypto::block>(Bin + 1);
    scw[0] = s;

    for (int i = 0; i < Bin; i++) {
        osuCrypto::block leftChildren = osuCrypto::ZeroBlock;
        osuCrypto::block rightChildren = osuCrypto::ZeroBlock;
        const size_t expandNum = size_t(1) << i;
        internal::expandDpfPrgLevel(levelNodes, nextLevelNodes, expandNum,
                                    leftChildren, rightChildren);

        const uint8_t mux_input =
            alpha_bits[i] ^ static_cast<BooleanElement>(party_id - 2);
        osuCrypto::block sigma =
            multiplexer2(party_id, mux_input, leftChildren, rightChildren,
                         peer);
        BooleanElement tau_0 =
            blockLsb(leftChildren) ^ alpha_bits[i] ^
            static_cast<BooleanElement>(party_id - 2);
        BooleanElement tau_1 = blockLsb(rightChildren) ^ alpha_bits[i];

        BooleanElement tau_bits[2] = {tau_0, tau_1};
        reconstruct(&sigma, tau_bits, 2);
        tau_0 = tau_bits[0];
        tau_1 = tau_bits[1];

        tau[i * 2] = tau_0;
        tau[i * 2 + 1] = tau_1;
        scw[i + 1] = sigma;

        for (size_t j = 0; j < expandNum; j++) {
            nextLevelControlBits[2 * j] = blockLsb(nextLevelNodes[2 * j]);
            nextLevelControlBits[2 * j + 1] =
                blockLsb(nextLevelNodes[2 * j + 1]);
            if (levelControlBits[j] == static_cast<BooleanElement>(1)) {
                nextLevelNodes[2 * j] =
                    nextLevelNodes[2 * j] ^ scw[i + 1];
                nextLevelNodes[2 * j + 1] =
                    nextLevelNodes[2 * j + 1] ^ scw[i + 1];
                nextLevelControlBits[2 * j] =
                    nextLevelControlBits[2 * j] ^ tau_0;
                nextLevelControlBits[2 * j + 1] =
                    nextLevelControlBits[2 * j + 1] ^ tau_1;
            }
        }

        std::swap(levelNodes, nextLevelNodes);
        std::swap(levelControlBits, nextLevelControlBits);
    }

    DPFKeyPack key;
    key.Bin = Bin;
    key.Bout = 1;
    key.groupSize = 1;
    key.k = scw;
    key.v = tau;
    return key;
}

std::vector<GroupElement> evaliDPF(int party_id, GroupElement public_x,
                                   const DPFKeyPack& key) {
    osuCrypto::AES aes;
    const int Bin = key.Bin;
    const int Bout = key.Bout;
    std::vector<GroupElement> result(Bin);
    const osuCrypto::block* scw = key.k;
    const GroupElement* wcw = key.g;
    const BooleanElement* tau = key.v;

    osuCrypto::block node = scw[0];
    BooleanElement controlBit = static_cast<BooleanElement>(party_id - 2);
    BooleanElement level_tau = controlBit;
    const static osuCrypto::block pt[2] = {osuCrypto::ZeroBlock,
                                           osuCrypto::OneBlock};
    osuCrypto::block ct[2];

    for (int i = 0; i < Bin; i++) {
        aes.setKey(node);
        aes.ecbEncTwoBlocks(pt, ct);
        const osuCrypto::block levelCW = scw[i + 1];
        level_tau = tau[2 * i + static_cast<int>(public_x[i])];
        if (controlBit == static_cast<BooleanElement>(1)) {
            node = ct[static_cast<int>(public_x[i])] ^ levelCW;
            controlBit =
                blockLsb(ct[static_cast<int>(public_x[i])]) ^ level_tau;
        } else {
            node = ct[static_cast<int>(public_x[i])];
            controlBit = blockLsb(ct[static_cast<int>(public_x[i])]);
        }

        const int sign = (party_id - 2) ? -1 : 1;
        const osuCrypto::block label =
            internal::setBlockLsb(node, static_cast<osuCrypto::u8>(controlBit));
        const uint64_t converted =
            internal::convertPayload_iDPF(Bout, label);
        result[i] =
            (wcw[i] * static_cast<uint64_t>(controlBit) + converted) * sign;
    }
    return result;
}

}  // namespace dfss
