#include "buildingblock/lut.h"

#include <algorithm>
#include <cmath>
#include <stdexcept>
#include <vector>

#include "mpc/api.h"
#include "mpc/secure_ops.h"
#include "fss/dpf.h"
#include "fss/fss_wrapper.h"
#include "fss/internal/ggm.h"

namespace dfss {

namespace {

void validatePublicLutShape(int idx_bitlen, int output_bitlen,
                            size_t table_entries) {
    if (idx_bitlen <= 0 || idx_bitlen >= 31 || output_bitlen <= 0 ||
        table_entries != (size_t(1) << idx_bitlen)) {
        throw std::invalid_argument("public LUT parameters do not match table");
    }
}

void validatePublicLutKey(const PublicLUTData& table,
                          const PublicLutKeyPack& key) {
    if (table.Bin != key.idx_bitlen || table.Bout != key.output_bitlen ||
        static_cast<int>(table.values.size()) != key.table_size) {
        throw std::invalid_argument("public LUT table does not match key");
    }
}

GroupElement evaluatePublicLut(int party_id, uint64_t shift,
                               const PublicLUTData& table,
                               const PublicLutKeyPack& key,
                               GroupElement* full_domain_res,
                               GroupElement* shifted_full_domain_res) {
    wrapper::evalAllDPF(party_id, full_domain_res, key.DPFKey);
    GroupElement output(0, key.output_bitlen);
    const int index_mask = key.table_size - 1;
    const int first = (key.table_size - (shift & index_mask)) & index_mask;
    for (int i = 0; i < key.table_size; ++i) {
        const GroupElement entry = full_domain_res[(first + i) & index_mask];
        if (shifted_full_domain_res != nullptr) {
            shifted_full_domain_res[i] = entry;
        }
        output = output + entry * table.values[i];
    }
    return output;
}

}  // namespace

PublicLutKeyPack publicLutOffline(int party_id, const PublicLUTData& table,
                                  PublicLutOptions options) {
    validatePublicLutShape(table.Bin, table.Bout, table.values.size());
    return publicLutOffline(party_id, table.Bin, table.Bout, options);
}

PublicLutKeyPack publicLutOffline(int party_id, int idx_bitlen,
                                  int output_bitlen,
                                  PublicLutOptions options) {
    validatePublicLutShape(idx_bitlen, output_bitlen,
                           size_t(1) << idx_bitlen);

    GroupElement one(party_id - SERVER, output_bitlen);

    wrapper::DPFOptions dpf_options;
    dpf_options.masked = false;
    dpf_options.correlated = true;
    dpf_options.earlyTerminationSuffixBits =
        options.early_termination
            ? (options.suffix_bits < 0
                   ? (options.lambda_bits == 128
                          ? -2
                          : defaultDPFETSuffixBits(idx_bitlen, output_bitlen,
                                                   options.lambda_bits))
                   : options.suffix_bits)
            : -1;

    PublicLutKeyPack output;
    output.idx_bitlen = idx_bitlen;
    output.output_bitlen = output_bitlen;
    output.table_size = 1 << idx_bitlen;
    output.earlyTermination = options.early_termination;
    output.DPFKey = wrapper::keyGenRandomDPF(
        party_id, idx_bitlen, one, &output.random_mask, dpf_options);
    output.suffixBits = output.DPFKey.suffixBits;
    return output;
}

void publicLutOfflineBatch(int party_id, const PublicLUTData& table,
                           PublicLutKeyPack* keys, int count,
                           PublicLutOptions options) {
    validatePublicLutShape(table.Bin, table.Bout, table.values.size());
    if (count <= 0) {
        throw std::invalid_argument("publicLutOfflineBatch requires a positive count");
    }
    const int suffix = !options.early_termination ? 0 :
        (options.suffix_bits >= 0 ? options.suffix_bits :
         defaultETSuffixBits(table.Bin, table.Bout, options.lambda_bits));
    if (suffix == 0) {
        for (int i = 0; i < count; ++i) {
            keys[i] = publicLutOffline(party_id, table.Bin, table.Bout, options);
        }
        return;
    }
    if (suffix >= table.Bin) {
        throw std::invalid_argument("public LUT suffix must be smaller than its input width");
    }

    const GroupElement one(party_id - SERVER, table.Bout);
    const int batch_size = internal::fullTreeKeyGenBatchSize(
        std::max(table.Bin - suffix, 2 * suffix));
    auto rng = secure_prng();
    for (int offset = 0; offset < count;) {
        const int size = std::min(batch_size, count - offset);
        std::vector<GroupElement> masks(size);
        std::vector<BooleanElement> alpha_bits(size * table.Bin);
        std::vector<DPFKeyPack> dpf_keys(size);
        for (auto& mask : masks) {
            mask = random_ge_from_prng(rng, table.Bin);
        }
        BitDecBatch(party_id, masks.data(), size, table.Bin, alpha_bits.data(), peer);
        keyGenETBatch(party_id, table.Bin, table.Bout, suffix, alpha_bits.data(),
                      one, dpf_keys.data(), size);
        for (int i = 0; i < size; ++i) {
            auto& key = keys[offset + i];
            key.idx_bitlen = table.Bin;
            key.output_bitlen = table.Bout;
            key.table_size = 1 << table.Bin;
            key.earlyTermination = true;
            key.suffixBits = suffix;
            key.random_mask = masks[i];
            key.DPFKey = std::move(dpf_keys[i]);
        }
        offset += size;
    }
}

GroupElement publicLut(int party_id, GroupElement input,
                       const PublicLUTData& table,
                       const PublicLutKeyPack& key,
                       GroupElement* shifted_full_domain_res) {
    validatePublicLutShape(table.Bin, table.Bout, table.values.size());
    validatePublicLutKey(table, key);

    GroupElement shift_amount = input - key.random_mask;
    reconstruct(&shift_amount);
    std::vector<GroupElement> full_domain_res(key.table_size,
                                              GroupElement(0, key.output_bitlen));
    return evaluatePublicLut(party_id, shift_amount.value, table, key,
                             full_domain_res.data(), shifted_full_domain_res);
}

void publicLutBatch(int party_id, const GroupElement* inputs, int count,
                    const PublicLUTData& table, const PublicLutKeyPack* keys,
                    GroupElement* outputs) {
    if (count <= 0) {
        throw std::invalid_argument("public LUT batch requires a positive count");
    }
    validatePublicLutShape(table.Bin, table.Bout, table.values.size());
    std::vector<GroupElement> shifts(count);
    for (int i = 0; i < count; ++i) {
        validatePublicLutKey(table, keys[i]);
        if (inputs[i].bitsize != table.Bin) {
            throw std::invalid_argument("public LUT input bitsize must match table");
        }
        shifts[i] = inputs[i] - keys[i].random_mask;
    }
    reconstruct(count, shifts.data(), table.Bin);

    std::vector<GroupElement> full_domain_res(table.values.size(),
                                              GroupElement(0, table.Bout));
    for (int i = 0; i < count; ++i) {
        outputs[i] = evaluatePublicLut(party_id, shifts[i].value, table, keys[i],
                                       full_domain_res.data(), nullptr);
    }
}

PrivateLutKey privateLutOffline(int party_id, int idx_bitlen, int lut_bitlen,
                                const GroupElement* private_list) {
    PrivateLutKey output;
    int entry = 1 << idx_bitlen;
    output.entryNum = entry;
    output.lut_bitlen = lut_bitlen;

    auto rng = secure_prng();
    GroupElement random_mask = random_ge_from_prng(rng, idx_bitlen);
    output.DPFKeyList = makeKeyArray<DPFKeyPack>(entry);
    for (int i = 0; i < entry; i++) {
        GroupElement shifted_mask =
            random_mask +
            GroupElement(i * static_cast<uint64_t>(party_id - 2), idx_bitlen);
        wrapper::DPFOptions options;
        options.masked = false;
        options.correlated = true;
        output.DPFKeyList[i] = wrapper::keyGenDPF(
            party_id, shifted_mask, private_list[i], options);
    }
    output.random_mask = random_mask;
    return output;
}

GroupElement privateLut(int party_id, GroupElement idx,
                        const PrivateLutKey& key) {
    GroupElement random_mask = key.random_mask;
    int entry_num = key.entryNum;
    const DPFKeyPack* dpf_key_list = key.DPFKeyList;
    GroupElement output(0, key.lut_bitlen);
    GroupElement real_input = idx + random_mask;
    reconstruct(&real_input);
    for (int i = 0; i < entry_num; i++) {
        output = output + wrapper::evalDPF(
                              party_id, real_input, dpf_key_list[i],
                              {false, true, -1});
    }
    return output;
}

}  // namespace dfss
