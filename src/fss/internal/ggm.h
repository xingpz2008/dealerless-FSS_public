#pragma once

#include <cryptoTools/Common/Defines.h>
#include <algorithm>
#include <cstddef>
#include <memory>

// Ordinary GGM helpers for FSS constructions will be moved here from
// legacy DPF code during the staged refactor.
namespace dfss::internal {

// Keep only consecutive levels during full-tree key generation.
template <class T>
struct KeyGenTreeLevels {
    explicit KeyGenTreeLevels(int depth) {
        const std::size_t leaves = std::size_t(1) << depth;
        const std::size_t parents = std::max(std::size_t(1), leaves / 2);
        current = std::make_unique<T[]>(depth % 2 == 0 ? leaves : parents);
        next = std::make_unique<T[]>(depth % 2 == 0 ? parents : leaves);
    }

    std::unique_ptr<T[]> current;
    std::unique_ptr<T[]> next;
};

// Bound the aggregate leaf count and the size of OT buffers in each batch.
inline int fullTreeKeyGenBatchSize(int depth) {
    return 1 << std::clamp(23 - depth, 0, 8);
}

osuCrypto::block setBlockLsb(osuCrypto::block input, osuCrypto::u8 bit);
osuCrypto::block clearBlockLsb(const osuCrypto::block& input);
osuCrypto::block ccrHash(const osuCrypto::block& input);

void expandDpfPrgLevel(const osuCrypto::block* levelNodes,
                       osuCrypto::block* nextLevelNodes,
                       std::size_t expandNum,
                       osuCrypto::block& leftChildren,
                       osuCrypto::block& rightChildren);

void expandPdfGgmLevel(const osuCrypto::block* levelNodes,
                       osuCrypto::block* nextLevelNodes,
                       std::size_t expandNum,
                       osuCrypto::block& leftSeedXor,
                       osuCrypto::block& rightSeedXor,
                       osuCrypto::u8& leftControlXor,
                       osuCrypto::u8& rightControlXor);

}  // namespace dfss::internal
