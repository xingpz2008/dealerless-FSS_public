#include "ArgMapping.h"
#include "common.h"
#include "legacy/lut.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>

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

constexpr double pi = 3.14159265358979323846;
constexpr int degree = 2;
constexpr int segmentCount = 16;
constexpr std::array<uint64_t, 4> weights{1, 2, 3, 4};
using Features = std::array<GroupElement, weights.size()>;

struct Metric {
    PhaseMetric peer;
    uint64_t sciSent = 0;
};

template <typename Fn>
void measure(Metric& metric, bool offline, Fn&& fn) {
    if (offline) {
        peer->reset_ot_precompute();
    }
    const uint64_t sciBefore = peer->getIOPack()->get_comm();
    add_metric(metric.peer, measure_phase(std::forward<Fn>(fn)));
    metric.sciSent += peer->getIOPack()->get_comm() - sciBefore;
}

void printMetric(const char* phase, const Metric& metric) {
    std::cout << phase << ',' << metric.peer.time_us << ',' << metric.peer.sent << ','
              << metric.peer.received << ',' << metric.peer.peer_rounds << ','
              << metric.peer.reconstruct_rounds << ',' << metric.sciSent << '\n';
}

std::vector<Features> readFeatures(const std::string& path, int count,
                                   int bits, int maxCode) {
    std::ifstream input(path);
    std::vector<Features> samples;
    samples.reserve(count);
    const GroupElement zero(0, bits);
    for (int row = 0; row < count; ++row) {
        std::string line, extra;
        std::getline(input, line);
        std::istringstream fields(line);
        int x, y;
        if (!input || !(fields >> x >> y) || (fields >> extra) ||
            x < 0 || x > maxCode || y < 0 || y > maxCode) {
            throw std::runtime_error("invalid or missing features at row " +
                                     std::to_string(row + 1) + " in " + path);
        }
        const GroupElement first(x, bits), second(y, bits);
        // A supplies x_A and y_A while B supplies x_B and y_B.
        samples.push_back(party == SERVER
                              ? Features{first, zero, second, zero}
                              : Features{zero, first, zero, second});
    }
    return samples;
}

PublicLUTData makeTangentLut(int bits, int factor, int maxCode) {
    return generatePublicLUT(bits, bits, [=](uint64_t raw) {
        if (raw > static_cast<uint64_t>(maxCode)) {
            return uint64_t(0);
        }
        return static_cast<uint64_t>(
            std::tan(pi * static_cast<double>(raw) / factor) * factor);
    });
}

PublicPiecewisePolyData makeTangentSpline(int bits, int scale, int factor,
                                         int maxCode) {
    std::vector<uint64_t> breakpoints{0};
    for (int m = 1; m < segmentCount; ++m) {
        // Small input grids use unused intervals outside the declared domain.
        const auto cut = static_cast<uint64_t>(m * (maxCode + 1) / segmentCount);
        breakpoints.push_back(std::max(cut, breakpoints.back() + 1));
    }
    breakpoints.push_back(uint64_t(1) << bits);

    return generatePublicPiecewisePolynomial(
        bits, bits, scale, degree, breakpoints, [&](int segment, int power) {
            const uint64_t left = breakpoints[segment];
            if (left > static_cast<uint64_t>(maxCode)) {
                return uint64_t(0);
            }
            const uint64_t right = std::min(
                breakpoints[segment + 1] - 1, static_cast<uint64_t>(maxCode));
            // Convert the quadratic Taylor expansion about the segment center
            // to coefficients of 1, x, and x^2 for PolyEval.
            const double center = static_cast<double>(left + right) / (2 * factor);
            const double tangent = std::tan(pi * center);
            const double slope = pi * (1 + tangent * tangent);
            const double half_curvature = pi * tangent * slope;
            const std::array<double, 3> coefficients{
                tangent - slope * center + half_curvature * center * center,
                slope - 2 * half_curvature * center, half_curvature};
            return twos_from_signed(std::llround(coefficients[power] * factor), bits);
        });
}

GroupElement fuse(const Features& values) {
    GroupElement score(0, values.front().bitsize);
    for (size_t i = 0; i < weights.size(); ++i) {
        score = score + values[i] * weights[i];
    }
    return score;
}

GroupElement evaluateLegacyLut(const Features& sample, const PublicLUTData& table,
                               Metric& offline, Metric& online) {
    std::array<LegacyPublicLutKeyPack, weights.size()> keys;
    measure(offline, true, [&] {
        for (auto& key : keys) {
            key = dfss::legacy::publicLutOffline(party, table.Bin, table.Bout);
        }
    });
    GroupElement score;
    measure(online, false, [&] {
        Features values;
        const int tableSize = static_cast<int>(table.values.size());
        for (size_t i = 0; i < values.size(); ++i) {
            values[i] = dfss::legacy::publicLut(
                party, sample[i], table.values.data(), nullptr,
                tableSize, table.Bout, keys[i]);
        }
        score = fuse(values);
    });
    return score;
}

void evaluateBatch(const Features* samples, int count, bool useLut,
                   const PublicLUTData& table, const PublicPiecewisePolyData& spline,
                   std::vector<GroupElement>& scores, Metric& offline, Metric& online) {
    const int terms = static_cast<int>(weights.size());
    const int total = count * terms;
    std::vector<PublicLutKeyPack> lutKeys(useLut ? total : 0);
    std::vector<MICPolyEvalKeyPack> splineKeys(useLut ? 0 : total);
    measure(offline, true, [&] {
        if (useLut) {
            dfss::publicLutOfflineBatch(party, table, lutKeys.data(), total);
        } else {
            dfss::micPolyEvalOfflineBatch(party, spline, splineKeys.data(), total);
        }
    });
    measure(online, false, [&] {
        std::vector<GroupElement> inputs(total), values(total);
        for (int i = 0; i < count; ++i) {
            std::copy_n(samples[i].data(), terms, inputs.data() + i * terms);
        }
        if (useLut) {
            dfss::publicLutBatch(party, inputs.data(), total, table,
                                 lutKeys.data(), values.data());
        } else {
            for (int i = 0; i < total; ++i) {
                values[i] = dfss::micPolyEval(party, inputs[i], spline, splineKeys[i]);
            }
        }
        for (int i = 0; i < count; ++i) {
            Features row;
            std::copy_n(values.data() + i * terms, terms, row.data());
            scores.push_back(fuse(row));
        }
    });
}

}  // namespace

int main(int argc, char** argv) {
    int count = 10, bits = 16, scale = 9;
    std::string input, output, method = "lut";
    ArgMapping args;
    args.arg("r", party, "Role: 2 (A), 3 (B)");
    args.arg("p", port, "Port");
    args.arg("i", input, "This party's file of encoded x y features");
    args.arg("o", output, "CSV of encoded scores for party A");
    args.arg("n", count, "Number of samples");
    args.arg("b", bits, "Ring width");
    args.arg("s", scale, "Fractional bits");
    args.arg("method", method, "lut, spline, or legacy-lut");
    args.parse(argc, argv);

    const bool supportedFormat = (bits == 8 && scale == 5) ||
                                 ((bits == 16 || bits == 18) && scale == 9);
    if ((party != SERVER && party != CLIENT) || input.empty() ||
        (party == SERVER && output.empty()) || count <= 0 ||
        port <= 0 || port > 65435 || !supportedFormat ||
        (method != "lut" && method != "spline" && method != "legacy-lut")) {
        std::cerr << "Pass r=, i= and valid benchmark parameters; A also needs o=.\n";
        return 2;
    }

    try {
        const int factor = 1 << scale;
        const int maxCode = factor / 16;
        const auto samples = readFeatures(input, count, bits, maxCode);
        const bool useLut = method != "spline";
        const auto table = useLut ? makeTangentLut(bits, factor, maxCode)
                                  : PublicLUTData{};
        const auto spline = useLut ? PublicPiecewisePolyData{}
                                   : makeTangentSpline(bits, scale, factor, maxCode);

        std::ofstream results;
        std::unique_ptr<Peer> connection;
        if (party == SERVER) {
            results.open(output);
            if (!results) {
                throw std::runtime_error("cannot open output path: " + output);
            }
            connection.reset(waitForPeer(port));
            client = connection.get();
        } else {
            connection = std::make_unique<Peer>(address, port);
            server = connection.get();
        }
        peer = connection.get();

        Metric offline, online, reveal;
        std::vector<GroupElement> scores;
        scores.reserve(count);
        if (method == "legacy-lut") {
            for (const auto& sample : samples) {
                scores.push_back(evaluateLegacyLut(sample, table, offline, online));
            }
        } else {
            constexpr int batch = 100;
            for (int start = 0; start < count;) {
                const int size = std::min(batch, count - start);
                evaluateBatch(samples.data() + start, size, useLut, table, spline,
                              scores, offline, online);
                start += size;
            }
        }

        std::vector<uint64_t> received(count);
        measure(reveal, false, [&] {
            if (party == CLIENT) {
                peer->send_batched_input(scores.data(), count, bits);
            } else {
                peer->recv_batched_input(received.data(), count, bits);
            }
        });
        if (party == SERVER) {
            results << "score\n";
            for (int row = 0; row < count; ++row) {
                results << (scores[row] + received[row]).value << '\n';
            }
            results.close();
            if (!results) {
                throw std::runtime_error("failed writing output: " + output);
            }
        }

        std::cout << "phase,time_us,peer_bytes_sent,direct_bytes_received,peer_rounds,openings,sci_bytes_sent\n";
        printMetric("offline", offline);
        printMetric("online", online);
        printMetric("reveal", reveal);
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
