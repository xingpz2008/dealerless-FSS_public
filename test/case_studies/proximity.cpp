#include "ArgMapping.h"
#include "common.h"
#include "legacy/comparison.h"
#include "legacy/lut.h"

#include <algorithm>
#include <array>
#include <fstream>
#include <iostream>
#include <limits>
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

constexpr int coordinateBits = 16;
constexpr int coordinateLimit = 1 << (coordinateBits - 2);
constexpr int levelBits = 8;
constexpr uint64_t cap = 1 << 14;
using Point = std::array<GroupElement, 2>;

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

std::vector<PublicInterval> parseIntervals(const std::string& radii, int scale) {
    std::vector<PublicInterval> intervals;
    std::stringstream stream(radii);
    std::string token;
    uint64_t previous = 0;
    while (std::getline(stream, token, ',')) {
        size_t end = 0;
        const int radius = std::stoi(token, &end);
        if (end != token.size() || radius <= 0) {
            throw std::invalid_argument("radii must be positive integers");
        }
        const uint64_t threshold = (uint64_t(radius) * radius) >> (scale + 2);
        if (threshold <= previous || threshold > cap) {
            throw std::invalid_argument("thresholds must increase and be at most 16384");
        }
        intervals.push_back({0, threshold});
        previous = threshold;
    }
    if (intervals.empty() || intervals.size() >= (1 << levelBits)) {
        throw std::invalid_argument("provide 1 to 255 radii");
    }
    return intervals;
}

std::vector<Point> readPoints(const std::string& path, int offset, int count) {
    std::ifstream input(path);
    std::string line;
    for (int row = 0; row < offset; ++row) {
        if (!std::getline(input, line)) {
            throw std::runtime_error("input has fewer rows than the offset: " + path);
        }
    }
    std::vector<Point> points;
    points.reserve(count);
    const int sign = party == SERVER ? 1 : -1;
    for (int row = 0; row < count; ++row) {
        std::getline(input, line);
        std::istringstream fields(line);
        int x, y;
        std::string extra;
        if (!input || !(fields >> x >> y) || (fields >> extra) ||
            x < -coordinateLimit || x >= coordinateLimit ||
            y < -coordinateLimit || y >= coordinateLimit) {
            throw std::runtime_error("invalid or missing coordinate at row " +
                                     std::to_string(offset + row + 1) + " in " + path);
        }
        points.push_back({GroupElement(sign * x, coordinateBits),
                          GroupElement(sign * y, coordinateBits)});
    }
    return points;
}

void screen(const Point* points, int count, const PublicLUTData& table,
            const std::vector<PublicInterval>& intervals, GroupElement* levels,
            Metric& offline, Metric& online) {
    const int parts = static_cast<int>(intervals.size());
    std::vector<PublicLutKeyPack> lutKeys(2 * count);
    std::vector<MICKeyPack> micKeys(count);
    const GroupElement one(party - SERVER, levelBits);
    measure(offline, true, [&] {
        for (int row = 0; row < count; ++row) {
            lutKeys[2 * row] = dfss::publicLutOffline(party, table);
            lutKeys[2 * row + 1] = dfss::publicLutOffline(party, table);
            micKeys[row] = dfss::micOffline(party, coordinateBits, levelBits, one);
        }
    });

    std::vector<GroupElement> coordinates(2 * count);
    std::vector<GroupElement> squared(2 * count);
    std::vector<GroupElement> distances(count);
    std::vector<GroupElement> hits(count * parts);
    measure(online, false, [&] {
        for (int row = 0; row < count; ++row) {
            coordinates[2 * row] = points[row][0];
            coordinates[2 * row + 1] = points[row][1];
        }
        dfss::publicLutBatch(party, coordinates.data(), 2 * count, table,
                             lutKeys.data(), squared.data());
        for (int row = 0; row < count; ++row) {
            distances[row] = squared[2 * row] + squared[2 * row + 1];
        }
        dfss::micBatch(party, distances.data(), count, intervals.data(), parts,
                       hits.data(), micKeys.data());
        for (int row = 0; row < count; ++row) {
            for (int part = 0; part < parts; ++part) {
                levels[row] = levels[row] + hits[row * parts + part];
            }
        }
    });
}

void screenLegacy(const Point* points, int count, const PublicLUTData& table,
                  const std::vector<PublicInterval>& intervals, GroupElement* levels,
                  Metric& offline, Metric& online) {
    const int parts = static_cast<int>(intervals.size());
    const int comparisons = count * parts;
    std::vector<std::array<LegacyPublicLutKeyPack, 2>> lutKeys(count);
    std::vector<LegacyComparisonKeyPack> comparisonKeys(comparisons);
    const GroupElement one(party - SERVER, levelBits);
    measure(offline, true, [&] {
        for (int row = 0; row < count; ++row) {
            for (auto& key : lutKeys[row]) {
                key = dfss::legacy::publicLutOffline(party, table.Bin, table.Bout);
            }
            for (int part = 0; part < parts; ++part) {
                const GroupElement threshold(intervals[part].right * (party - SERVER),
                                             coordinateBits);
                comparisonKeys[row * parts + part] = dfss::legacy::legacyComparisonOffline(
                    party, coordinateBits, levelBits, threshold, one);
            }
        }
    });

    std::vector<GroupElement> inputs(comparisons, GroupElement(0, coordinateBits));
    std::vector<GroupElement> hits(comparisons, GroupElement(0, levelBits));
    measure(online, false, [&] {
        for (int row = 0; row < count; ++row) {
            const int tableSize = static_cast<int>(table.values.size());
            const auto x = dfss::legacy::publicLut(party, points[row][0], table.values.data(),
                                                   nullptr, tableSize, table.Bout, lutKeys[row][0]);
            const auto y = dfss::legacy::publicLut(party, points[row][1], table.values.data(),
                                                   nullptr, tableSize, table.Bout, lutKeys[row][1]);
            std::fill_n(inputs.data() + row * parts, parts, x + y);
        }
        dfss::legacy::legacyComparison(party, hits.data(), inputs.data(), comparisonKeys.data(),
                                       comparisons, coordinateBits);
        for (int row = 0; row < count; ++row) {
            for (int part = 0; part < parts; ++part) {
                levels[row] = levels[row] + hits[row * parts + part];
            }
        }
    });
}

void printMetric(const char* phase, const Metric& metric) {
    std::cout << phase << ',' << metric.peer.time_us << ',' << metric.peer.sent << ','
              << metric.peer.received << ',' << metric.peer.peer_rounds << ','
              << metric.peer.reconstruct_rounds << ',' << metric.sciSent << '\n';
}

}  // namespace

int main(int argc, char** argv) {
    int count = 100, offset = 0, batch = 100, scale = 4;
    std::string path, output, protocol = "dfss", radii = "50,100,500,1000";
    ArgMapping args;
    args.arg("r", party, "Role: 2 (A), 3 (B)");
    args.arg("p", port, "Port");
    args.arg("i", path, "This party's coordinate file");
    args.arg("o", output, "Output file for party A");
    args.arg("n", count, "Number of pairs");
    args.arg("offset", offset, "Starting input row (zero-based)");
    args.arg("batch", batch, "Number of pairs per preprocessing batch");
    args.arg("s", scale, "Right shift after squaring");
    args.arg("radii", radii, "Comma-separated radii in meters");
    args.arg("protocol", protocol, "dfss or legacy");
    args.parse(argc, argv);

    if ((party != SERVER && party != CLIENT) || path.empty() ||
        (party == SERVER && output.empty()) || port <= 0 || port > 65435 ||
        count <= 0 || offset < 0 ||
        batch <= 0 || scale < 0 || scale > 30 ||
        (protocol != "dfss" && protocol != "legacy")) {
        std::cerr << "Pass a valid role, input path, batch size, scale and protocol; A also needs o=.\n";
        return 2;
    }

    try {
        const auto intervals = parseIntervals(radii, scale);
        if (offset > std::numeric_limits<int>::max() - count ||
            std::min(batch, count) > std::numeric_limits<int>::max() /
                                        std::max(2, static_cast<int>(intervals.size()))) {
            throw std::invalid_argument("input slice or batch is too large");
        }
        const auto points = readPoints(path, offset, count);
        const auto table = generatePublicLUT(coordinateBits, coordinateBits, [scale](uint64_t raw) {
            const auto delta = signed_from_twos(raw, coordinateBits);
            return std::min(static_cast<uint64_t>(delta * delta) >> scale, cap);
        });
        std::ofstream results;
        if (party == SERVER) {
            results.open(output);
            if (!results) {
                throw std::runtime_error("cannot open output path: " + output);
            }
            client = waitForPeer(port);
            peer = client;
        } else {
            server = new Peer(address, port);
            peer = server;
        }

        Metric offline, online, reveal;
        std::vector<GroupElement> levels(count, GroupElement(0, levelBits));
        const auto evaluate = protocol == "dfss" ? screen : screenLegacy;
        for (int start = 0; start < count;) {
            const int size = std::min(batch, count - start);
            evaluate(points.data() + start, size, table, intervals, levels.data() + start,
                     offline, online);
            start += size;
        }

        std::vector<uint64_t> received(count);
        measure(reveal, false, [&] {
            if (party == CLIENT) {
                peer->send_batched_input(levels.data(), count, levelBits);
            } else {
                peer->recv_batched_input(received.data(), count, levelBits);
            }
        });
        if (party == SERVER) {
            results << "level\n";
            for (int row = 0; row < count; ++row) {
                results << (levels[row] + received[row]).value << '\n';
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
        delete peer;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
