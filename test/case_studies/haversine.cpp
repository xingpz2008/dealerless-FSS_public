#include "ArgMapping.h"
#include "common.h"
#include "legacy/basic_ops.h"
#include "legacy/lut.h"
#include "math/luteval.h"
#include "mpc/secure_ops.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <random>
#include <sstream>
#include <stdexcept>
#include <utility>
#include <vector>

int party_instance = 0;
int party = 0;
int32_t bitlength = 32;
int num_threads = 1;
int port = 32000;
std::string address = "127.0.0.1";
int num_argmax = 1000;
uint8_t choice_bit = 0;
bool verbose = false;
int length = 1;
Peer* client = nullptr;
Peer* server = nullptr;
Dealer* dealer = nullptr;
Peer* peer = nullptr;

namespace {

constexpr double pi = 3.14159265358979323846264338327950288;
constexpr int splineDegree = 2;
constexpr int intervalsPerSide = 8;

struct Point {
    int x;
    int y;
};

struct Sample {
    Point a;
    Point b;
};

struct Metric {
    PhaseMetric peer;
    uint64_t sciSent;
};

template <typename Fn>
Metric measure(Fn&& fn) {
    const uint64_t before = peer->getIOPack()->get_comm();
    const auto metrics = measure_phase(std::forward<Fn>(fn));
    return {metrics, peer->getIOPack()->get_comm() - before};
}

void printMetric(const char* phase, const Metric& metric) {
    std::cout << phase << ',' << metric.peer.time_us << ',' << metric.peer.sent
              << ',' << metric.peer.received << ',' << metric.peer.peer_rounds
              << ',' << metric.peer.reconstruct_rounds << ',' << metric.sciSent
              << '\n';
}

std::vector<Sample> syntheticSamples(int count, int bound) {
    const std::array<Sample, 8> edges = {{
        {{0, 0}, {0, 0}},
        {{0, 0}, {bound, bound}},
        {{bound, bound}, {0, 0}},
        {{0, bound}, {0, 0}},
        {{bound, 0}, {bound, bound}},
        {{1, bound - 1}, {bound - 1, 1}},
        {{bound / 2, bound / 3}, {bound / 3, bound / 2}},
        {{0, bound / 2}, {bound / 4, 0}},
    }};
    std::mt19937 random(20261123);
    const auto coordinate = [&] { return static_cast<int>(random() % (bound + 1)); };
    std::vector<Sample> samples;
    samples.reserve(count);
    for (int row = 0; row < count; ++row) {
        if (row < static_cast<int>(edges.size())) {
            samples.push_back(edges[row]);
        } else {
            samples.push_back({{coordinate(), coordinate()},
                               {coordinate(), coordinate()}});
        }
    }
    return samples;
}

std::vector<Point> readPoints(const std::string& path, int count, int bound) {
    std::ifstream input(path);
    std::vector<Point> points;
    points.reserve(count);
    for (int row = 0; row < count; ++row) {
        std::string line, extra;
        std::getline(input, line);
        std::istringstream fields(line);
        Point point;
        if (!input || !(fields >> point.x >> point.y) || (fields >> extra) ||
            point.x < 0 || point.x > bound || point.y < 0 || point.y > bound) {
            throw std::invalid_argument("Invalid Haversine coordinate at row " +
                                        std::to_string(row + 1) + " in " + path);
        }
        points.push_back(point);
    }
    return points;
}

double sineSquared(double delta) {
    const double sine = std::sin(pi * delta / 2);
    return sine * sine;
}

int64_t fixedCosine(int coordinate, int unit) {
    return std::llround(unit * std::cos(pi * coordinate / unit));
}

PublicLUTData makeSineSquaredLut(int bits, int resultBits, int unit) {
    return generatePublicLUT(bits, resultBits, [=](uint64_t raw) {
        const double delta = static_cast<double>(signed_from_twos(raw, bits)) / unit;
        return static_cast<uint64_t>(std::llround(unit * sineSquared(delta)));
    });
}

PublicPiecewisePolyData makeSineSquaredSpline(int bits, int resultBits, int scale) {
    const int unit = 1 << scale;
    const int bound = unit / 2;
    const int step = bound / intervalsPerSide;
    const uint64_t modulus = uint64_t(1) << bits;

    std::vector<uint64_t> breakpoints;
    for (int segment = 0; segment < intervalsPerSide; ++segment) {
        breakpoints.push_back(segment * step);
    }
    // The benchmark's legal signed differences are inclusive at both ends.
    // Mirror the positive half-open intervals on the encoded integer grid.
    breakpoints.push_back(bound + 1);
    breakpoints.push_back(modulus - bound);
    for (int segment = intervalsPerSide - 1; segment > 0; --segment) {
        breakpoints.push_back(modulus - segment * step + 1);
    }
    breakpoints.push_back(modulus);

    return generatePublicPiecewisePolynomial(
        bits, resultBits, scale, splineDegree, breakpoints,
        [&](int segment, int coefficient) {
            if (segment == intervalsPerSide) {
                return static_cast<uint64_t>(coefficient == 0 ? bound : 0);
            }
            const int64_t left = signed_from_twos(breakpoints[segment], bits);
            const int interval = std::min<int>(std::abs(left) / step,
                                               intervalsPerSide - 1);
            const double midpoint = (interval + 0.5) * step / unit;
            const double slope = pi * std::sin(pi * midpoint) / 2;
            const double quadratic = pi * pi * std::cos(pi * midpoint) / 4;
            const std::array<double, splineDegree + 1> coefficients = {
                sineSquared(midpoint) - slope * midpoint + quadratic * midpoint * midpoint,
                (left < 0 ? -1 : 1) * (slope - 2 * quadratic * midpoint),
                quadratic,
            };
            return twos_from_signed(std::llround(unit * coefficients[coefficient]),
                                    resultBits);
        });
}

struct FixedMultiplication {
    GroupElement a, b, c;
    SignedTruncateKeyPack truncation;
    LegacyTRKeyPack legacyTruncation;
};

FixedMultiplication prepareLegacyMultiply(int bits, int scale) {
    const GroupElement zero(0, bits);
    FixedMultiplication key{zero, zero, zero, {}, {}};
    beaver_mult_offline(party, &key.a, &key.b, &key.c, peer, 1);
    key.legacyTruncation = dfss::legacy::truncateOffline(party, bits, scale);
    return key;
}

GroupElement multiplyLegacyFixed(GroupElement lhs, GroupElement rhs, int scale,
                                 const FixedMultiplication& key) {
    const auto product = beaver_mult_online(party, lhs, rhs, key.a, key.b, key.c, peer);
    return dfss::legacy::truncate(party, product, scale, key.legacyTruncation);
}

struct CaseKeys {
    std::array<LegacyPublicLutKeyPack, 2> legacyLut;
    FixedMultiplication cosineProduct;
    FixedMultiplication weightedSine;
};

void prepareMultiplications(int bits, int scale, CaseKeys* keys, int count,
                             FixedMultiplication CaseKeys::*product) {
    const GroupElement zero(0, bits);
    std::vector<GroupElement> a(count, zero), b(count, zero), c(count, zero);
    std::vector<SignedTruncateKeyPack> truncations(count);
    beaver_mult_offline(party, a.data(), b.data(), c.data(), peer, count);
    dfss::signedTruncateOfflineBatch(party, bits, scale, truncations.data(), count);
    for (int i = 0; i < count; ++i) {
        keys[i].*product = {a[i], b[i], c[i], std::move(truncations[i]), {}};
    }
}

void multiplyFixedBatch(const GroupElement* lhs, const GroupElement* rhs,
                        int scale, const CaseKeys* keys, int count,
                        FixedMultiplication CaseKeys::*member, GroupElement* outputs) {
    std::vector<GroupElement> a(count), b(count), c(count), products(count);
    std::vector<SignedTruncateKeyPack> truncations(count);
    for (int i = 0; i < count; ++i) {
        const auto& key = keys[i].*member;
        a[i] = key.a;
        b[i] = key.b;
        c[i] = key.c;
        truncations[i] = key.truncation;
    }
    beaverMultOnlineOneRound(party, lhs, rhs, a.data(), b.data(), c.data(),
                             products.data(), count);
    dfss::signedTruncateBatch(party, products.data(), scale, truncations.data(),
                             outputs, count);
}

int64_t clearSineSquared(int difference, int bits, const PublicLUTData& lut,
                         const PublicPiecewisePolyData& spline) {
    const uint64_t raw = twos_from_signed(difference, bits);
    if (!lut.values.empty()) {
        return signed_from_twos(lut.values[raw].value, lut.Bout);
    }
    const auto right = std::upper_bound(spline.breakpoints.begin(),
                                        spline.breakpoints.end(), raw);
    const auto segment = right - spline.breakpoints.begin() - 1;
    const auto coefficient = [&](int power) {
        return signed_from_twos(
            spline.coefficients[segment * (splineDegree + 1) + power].value,
            spline.Bout);
    };
    const int64_t unit = int64_t(1) << spline.scale;
    const int64_t dividend = coefficient(0) * unit * unit +
                             coefficient(1) * unit * difference +
                             coefficient(2) * difference * difference;
    const int64_t divisor = unit * unit;
    return dividend / divisor - (dividend % divisor < 0);
}

bool checkAccuracy(const std::vector<int64_t>& deltas, const std::vector<Sample>& samples,
                   int bits, int unit, const PublicLUTData& lut,
                   const PublicPiecewisePolyData& spline) {
    size_t matches = 0;
    int64_t totalUlp = 0, maxUlp = 0;
    for (size_t row = 0; row < samples.size(); ++row) {
        const auto [a, b] = samples[row];
        const int dx = a.x - b.x;
        const int dy = a.y - b.y;
        const int64_t cosineProduct = fixedCosine(a.x, unit) * fixedCosine(b.x, unit) / unit;
        const int64_t fixed = clearSineSquared(dx, bits, lut, spline) +
            cosineProduct * clearSineSquared(dy, bits, lut, spline) / unit;
        matches += deltas[row] == fixed;

        const double real = sineSquared(static_cast<double>(dx) / unit) +
            std::cos(pi * a.x / unit) * std::cos(pi * b.x / unit) *
            sineSquared(static_cast<double>(dy) / unit);
        const int64_t ulp = std::abs(deltas[row] - std::llround(unit * real));
        totalUlp += ulp;
        maxUlp = std::max(maxUlp, ulp);
    }
    std::cerr << "Haversine accuracy fixed_matches=" << matches << '/' << samples.size()
              << " mean_ulp=" << std::setprecision(8)
              << static_cast<double>(totalUlp) / samples.size()
              << " max_ulp=" << maxUlp << '\n';
    return matches == samples.size();
}

}  // namespace

int main(int argc, char** argv) {
    int bits = 16, scale = 9, count = 1, useLut = 1;
    std::string path, outputPath;
    ArgMapping args;
    args.arg("r", party, "Role: 2 (A), 3 (B)");
    args.arg("p", port, "Base port");
    args.arg("i", bits, "Coordinate and result ring width");
    args.arg("s", scale, "Fixed-point scale");
    args.arg("l", useLut, "0 for Spline, 1 for LUT, 2 for legacy LUT");
    args.arg("n", count, "Number of independent pairs");
    args.arg("t", path, "Local fixed-coordinate rows, or empty for synthetic inputs");
    args.arg("o", outputPath, "Optional result CSV for A");
    args.parse(argc, argv);

    const bool knownParameters = (bits == 8 && scale == 5) ||
        ((bits == 16 || bits == 18) && scale == 9);
    if ((party != SERVER && party != CLIENT) || !knownParameters ||
        count <= 0 || useLut < 0 || useLut > 2 || port <= 0 ||
        port > 65435 || (party == CLIENT && !outputPath.empty())) {
        std::cerr << "Require r=2/3, i/s=8/5,16/9,18/9, l=0/1/2, n>0, "
                     "a valid port, and o= only at A.\n";
        return 2;
    }

    try {
        const bool legacy = useLut == 2;
        const int unit = 1 << scale;
        const int productBits = bits + scale;
        const int cosineBits = productBits + scale;
        std::vector<Sample> samples;
        std::vector<Point> points;
        if (path.empty()) {
            samples = syntheticSamples(count, unit / 2);
            points.reserve(count);
            for (const auto& sample : samples) {
                points.push_back(party == SERVER ? sample.a : sample.b);
            }
        } else {
            points = readPoints(path, count, unit / 2);
        }

        PublicLUTData lut;
        PublicPiecewisePolyData spline;
        if (useLut) {
            lut = makeSineSquaredLut(bits, productBits, unit);
        } else {
            spline = makeSineSquaredSpline(bits, productBits, scale);
        }

        std::ofstream output;
        if (!outputPath.empty()) {
            output.open(outputPath);
            if (!output) {
                throw std::runtime_error("Cannot write " + outputPath);
            }
        }

        std::unique_ptr<Peer> connection;
        if (party == SERVER) {
            connection.reset(waitForPeer(port));
            client = connection.get();
        } else {
            connection = std::make_unique<Peer>(address, port);
            server = connection.get();
        }
        peer = connection.get();
        peer->reset_ot_precompute();

        constexpr int batch = 100;
        std::vector<CaseKeys> keys(count);
        const size_t lookupCount = 2 * static_cast<size_t>(count);
        std::vector<PublicLutKeyPack> lutKeys(useLut && !legacy ? lookupCount : 0);
        std::vector<MICPolyEvalKeyPack> splineKeys(useLut ? 0 : lookupCount);
        const Metric offline = measure([&] {
            if (legacy) {
                for (auto& key : keys) {
                    for (auto& item : key.legacyLut) {
                        item = dfss::legacy::publicLutOffline(party, lut.Bin, lut.Bout);
                    }
                    key.cosineProduct = prepareLegacyMultiply(cosineBits, scale);
                    key.weightedSine = prepareLegacyMultiply(productBits, scale);
                }
                return;
            }
            for (int start = 0; start < count;) {
                const int size = std::min(batch, count - start);
                const size_t offset = 2 * static_cast<size_t>(start);
                if (useLut) {
                    dfss::publicLutOfflineBatch(party, lut, lutKeys.data() + offset, 2 * size);
                } else {
                    dfss::micPolyEvalOfflineBatch(party, spline,
                                                 splineKeys.data() + offset, 2 * size);
                }
                prepareMultiplications(cosineBits, scale, keys.data() + start, size,
                                       &CaseKeys::cosineProduct);
                prepareMultiplications(productBits, scale, keys.data() + start, size,
                                       &CaseKeys::weightedSine);
                start += size;
            }
        });

        const int sign = party == SERVER ? 1 : -1;
        std::vector<GroupElement> delta(count, GroupElement(0, bits));
        const Metric online = measure([&] {
            const GroupElement zero(0, cosineBits);
            if (legacy) {
                for (int row = 0; row < count; ++row) {
                    const auto& point = points[row];
                    const auto& key = keys[row];
                    const std::array<GroupElement, 2> differences = {
                        GroupElement(sign * point.x, bits), GroupElement(sign * point.y, bits),
                    };
                    std::array<GroupElement, 2> sineSquares;
                    for (size_t axis = 0; axis < differences.size(); ++axis) {
                        sineSquares[axis] = dfss::legacy::publicLut(
                            party, differences[axis], lut.values.data(), nullptr,
                            static_cast<int>(lut.values.size()), lut.Bout, key.legacyLut[axis]);
                    }
                    const GroupElement localCosine(fixedCosine(point.x, unit), cosineBits);
                    const auto cosA = party == SERVER ? localCosine : zero;
                    const auto cosB = party == CLIENT ? localCosine : zero;
                    const auto cosineProduct = multiplyLegacyFixed(
                        cosA, cosB, scale, key.cosineProduct);
                    delta[row] = GroupElement(sineSquares[0].value, bits) +
                        multiplyLegacyFixed(cosineProduct, sineSquares[1], scale,
                                             key.weightedSine);
                }
                return;
            }

            for (int start = 0; start < count;) {
                const int size = std::min(batch, count - start);
                const size_t offset = 2 * static_cast<size_t>(start);
                std::vector<GroupElement> differences(2 * size), sineSquares(2 * size);
                std::vector<GroupElement> cosA(size), cosB(size);
                for (int i = 0; i < size; ++i) {
                    const auto& point = points[start + i];
                    differences[2 * i] = GroupElement(sign * point.x, bits);
                    differences[2 * i + 1] = GroupElement(sign * point.y, bits);
                    const GroupElement localCosine(fixedCosine(point.x, unit), cosineBits);
                    cosA[i] = party == SERVER ? localCosine : zero;
                    cosB[i] = party == CLIENT ? localCosine : zero;
                }
                if (useLut) {
                    dfss::publicLutBatch(party, differences.data(), 2 * size, lut,
                                         lutKeys.data() + offset, sineSquares.data());
                } else {
                    dfss::micPolyEvalBatch(party, differences.data(), spline,
                                           splineKeys.data() + offset, sineSquares.data(),
                                           2 * size);
                }

                std::vector<GroupElement> cosineProducts(size), longitudeSines(size);
                multiplyFixedBatch(cosA.data(), cosB.data(), scale, keys.data() + start,
                                   size, &CaseKeys::cosineProduct, cosineProducts.data());
                for (int i = 0; i < size; ++i) {
                    longitudeSines[i] = sineSquares[2 * i + 1];
                }
                multiplyFixedBatch(cosineProducts.data(), longitudeSines.data(), scale,
                                   keys.data() + start, size, &CaseKeys::weightedSine,
                                   delta.data() + start);
                for (int i = 0; i < size; ++i) {
                    delta[start + i] = delta[start + i] +
                                       GroupElement(sineSquares[2 * i].value, bits);
                }
                start += size;
            }
        });

        std::vector<uint64_t> received(count);
        const Metric reveal = measure([&] {
            if (party == CLIENT) {
                peer->send_batched_input(delta.data(), count, bits);
            } else {
                peer->recv_batched_input(received.data(), count, bits);
            }
        });
        std::cout << "phase,time_us,peer_bytes_sent,direct_bytes_received,peer_rounds,"
                     "openings,sci_bytes_sent\n";
        printMetric("offline", offline);
        printMetric("online", online);
        printMetric("reveal", reveal);

        if (party == SERVER) {
            std::vector<int64_t> results;
            results.reserve(count);
            for (int row = 0; row < count; ++row) {
                results.push_back(signed_from_twos((delta[row] + received[row]).value, bits));
            }
            if (output.is_open()) {
                output << "delta\n";
                for (const int64_t value : results) {
                    output << value << '\n';
                }
                output.close();
                if (!output) {
                    throw std::runtime_error("Failed writing " + outputPath);
                }
            }
            if (!samples.empty() && !checkAccuracy(results, samples, bits, unit, lut, spline)) {
                return 1;
            }
        }
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
