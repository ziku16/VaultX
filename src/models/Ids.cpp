#include "models/Ids.hpp"

#include <sodium.h>

namespace vaultx {

namespace {

constexpr char kHexDigits[] = "0123456789abcdef";

int hex_value(char c) noexcept {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

}  // namespace

std::string record_id_to_hex(const RecordID& id) {
    std::string text;
    text.reserve(kRecordIdBytes * 2);
    for (const std::uint8_t byte : id) {
        text.push_back(kHexDigits[byte >> 4]);
        text.push_back(kHexDigits[byte & 0x0F]);
    }
    return text;
}

std::optional<RecordID> record_id_from_hex(std::string_view text) {
    if (text.size() != kRecordIdBytes * 2) {
        return std::nullopt;
    }

    RecordID id{};
    for (std::size_t i = 0; i < kRecordIdBytes; ++i) {
        const int high = hex_value(text[i * 2]);
        const int low = hex_value(text[i * 2 + 1]);
        if (high < 0 || low < 0) {
            return std::nullopt;
        }
        id[i] = static_cast<std::uint8_t>((high << 4) | low);
    }
    return id;
}

bool is_null_record_id(const RecordID& id) noexcept {
    for (const std::uint8_t byte : id) {
        if (byte != 0) {
            return false;
        }
    }
    return true;
}

RecordID generate_record_id() {
    RecordID id{};
    for (int attempt = 0; attempt < 4; ++attempt) {
        randombytes_buf(id.data(), id.size());
        if (!is_null_record_id(id)) {
            return id;
        }
    }
    // The chance of four zero IDs in a row is negligible; make one non-null
    // explicitly instead of returning an unusable ID.
    id[0] = 1;
    return id;
}

}  // namespace vaultx
