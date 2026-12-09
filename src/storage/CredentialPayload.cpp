#include "storage/CredentialPayload.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <string_view>

#include "storage/VaultFormat.hpp"

namespace vaultx::storage {

namespace {

constexpr std::size_t kRecordFixedBytes = 16 + 8 + 8;  // id + timestamps
constexpr std::size_t kFieldCount = 7;
constexpr std::size_t kRecordCountFieldBytes = 2 + 2 + 4;
constexpr std::size_t kGraphCountsBytes = 4 + 4;

bool fail(StorageError value, StorageError& error) {
    error = value;
    return false;
}

std::uint32_t read_u32(const std::uint8_t* data) noexcept {
    return static_cast<std::uint32_t>(data[0]) | (static_cast<std::uint32_t>(data[1]) << 8) |
           (static_cast<std::uint32_t>(data[2]) << 16) |
           (static_cast<std::uint32_t>(data[3]) << 24);
}

std::uint64_t read_u64(const std::uint8_t* data) noexcept {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        value |= static_cast<std::uint64_t>(data[i]) << (8 * i);
    }
    return value;
}

std::uint16_t read_u16(const std::uint8_t* data) noexcept {
    return static_cast<std::uint16_t>(static_cast<std::uint16_t>(data[0]) |
                                      (static_cast<std::uint16_t>(data[1]) << 8));
}

void write_u16(std::uint8_t* data, std::uint16_t value) noexcept {
    data[0] = static_cast<std::uint8_t>(value & 0xFFU);
    data[1] = static_cast<std::uint8_t>((value >> 8) & 0xFFU);
}

void write_u32(std::uint8_t* data, std::uint32_t value) noexcept {
    data[0] = static_cast<std::uint8_t>(value & 0xFFU);
    data[1] = static_cast<std::uint8_t>((value >> 8) & 0xFFU);
    data[2] = static_cast<std::uint8_t>((value >> 16) & 0xFFU);
    data[3] = static_cast<std::uint8_t>((value >> 24) & 0xFFU);
}

void write_u64(std::uint8_t* data, std::uint64_t value) noexcept {
    for (std::size_t i = 0; i < 8; ++i) {
        data[i] = static_cast<std::uint8_t>((value >> (8 * i)) & 0xFFU);
    }
}

/// Borrowed view of the seven text fields of one record.
std::array<std::string_view, kFieldCount> text_fields(const CredentialRecord& record) {
    return {record.service_name, record.service_key, record.url, record.username,
            record.password.view(), record.category, record.notes};
}

std::array<std::size_t, kFieldCount> field_limits() {
    return {kMaxServiceNameBytes, kMaxServiceKeyBytes, kMaxUrlBytes, kMaxUsernameBytes,
            kMaxPasswordBytes, kMaxCategoryBytes, kMaxNotesBytes};
}

bool wire_record_size(const CredentialRecord& record, std::size_t& out) {
    std::size_t size = kRecordFixedBytes;
    const auto fields = text_fields(record);
    for (const std::string_view field : fields) {
        size += 4 + field.size();
        if (size > kMaxPayloadBytes) {
            return false;
        }
    }
    out = size;
    return true;
}

/// Bounds-checked reader over a byte range.
class Reader {
public:
    Reader(const std::uint8_t* data, std::size_t limit) : data_(data), limit_(limit) {}

    bool need(std::size_t count) const noexcept { return count <= limit_ - offset_; }

    bool u16(std::uint16_t& value) {
        if (!need(2)) {
            return false;
        }
        value = read_u16(data_ + offset_);
        offset_ += 2;
        return true;
    }

    bool u32(std::uint32_t& value) {
        if (!need(4)) {
            return false;
        }
        value = read_u32(data_ + offset_);
        offset_ += 4;
        return true;
    }

    bool u64(std::uint64_t& value) {
        if (!need(8)) {
            return false;
        }
        value = read_u64(data_ + offset_);
        offset_ += 8;
        return true;
    }

    bool bytes(std::size_t count, std::string_view& value) {
        if (!need(count)) {
            return false;
        }
        value = std::string_view(reinterpret_cast<const char*>(data_ + offset_), count);
        offset_ += count;
        return true;
    }

    std::size_t offset() const noexcept { return offset_; }
    std::size_t limit() const noexcept { return limit_; }

private:
    const std::uint8_t* data_;
    std::size_t limit_;
    std::size_t offset_ = 0;
};

/// Bounds-checked writer over a buffer sized by the caller.
class Writer {
public:
    Writer(std::uint8_t* data) : data_(data) {}

    void u16(std::uint16_t value) noexcept {
        write_u16(data_ + offset_, value);
        offset_ += 2;
    }

    void u32(std::uint32_t value) noexcept {
        write_u32(data_ + offset_, value);
        offset_ += 4;
    }

    void u64(std::uint64_t value) noexcept {
        write_u64(data_ + offset_, value);
        offset_ += 8;
    }

    void bytes(const std::uint8_t* source, std::size_t count) {
        if (count > 0) {
            std::memcpy(data_ + offset_, source, count);
        }
        offset_ += count;
    }

    void text(std::string_view value) {
        u32(static_cast<std::uint32_t>(value.size()));
        bytes(reinterpret_cast<const std::uint8_t*>(value.data()), value.size());
    }

    std::size_t offset() const noexcept { return offset_; }

private:
    std::uint8_t* data_;
    std::size_t offset_ = 0;
};

bool valid_record_fields(const CredentialRecord& record, StorageError& error) {
    const CredentialRecordValidation validation = validate_credential_record(record);
    if (!validation.ok) {
        error = StorageError::InvalidPayload;
        return false;
    }
    const auto fields = text_fields(record);
    const auto limits = field_limits();
    for (std::size_t i = 0; i < kFieldCount; ++i) {
        if (fields[i].size() > limits[i]) {
            error = StorageError::InvalidPayload;
            return false;
        }
    }
    return true;
}

}  // namespace

bool serialize_payload_v2(const std::vector<const CredentialRecord*>& records,
                          SecureByteBuffer& out, StorageError& error) {
    error = StorageError::None;

    if (records.size() > kMaxRecordCount) {
        return fail(StorageError::InvalidPayload, error);
    }

    std::size_t total = kRecordCountFieldBytes + kGraphCountsBytes;
    for (const CredentialRecord* record : records) {
        if (record == nullptr) {
            return fail(StorageError::InvalidPayload, error);
        }
        if (!valid_record_fields(*record, error)) {
            return false;
        }
        std::size_t record_size = 0;
        if (!wire_record_size(*record, record_size)) {
            return fail(StorageError::InvalidPayload, error);
        }
        if (total > kMaxPayloadBytes - record_size) {
            return fail(StorageError::InvalidPayload, error);
        }
        total += record_size;
    }
    if (total > kMaxPayloadBytes) {
        return fail(StorageError::InvalidPayload, error);
    }

    SecureByteBuffer buffer(total);
    Writer writer(buffer.data());
    writer.u16(kVaultPayloadVersionV2);
    writer.u16(0);
    writer.u32(static_cast<std::uint32_t>(records.size()));

    for (const CredentialRecord* record : records) {
        writer.bytes(record->id.data(), record->id.size());
        writer.u64(record->created_at);
        writer.u64(record->modified_at);
        for (const std::string_view field : text_fields(*record)) {
            writer.text(field);
        }
    }

    writer.u32(0);  // graph vertices: not stored yet
    writer.u32(0);  // graph edges: not stored yet

    if (writer.offset() != total) {
        return fail(StorageError::InvalidPayload, error);
    }

    out = std::move(buffer);
    return true;
}

bool parse_payload_any(const std::uint8_t* data, std::size_t size, ParsedPayload& out,
                       StorageError& error) {
    error = StorageError::None;
    out = ParsedPayload{};

    if (data == nullptr || size < 2) {
        return fail(StorageError::InvalidPayload, error);
    }
    if (size > kMaxPayloadBytes) {
        return fail(StorageError::InvalidPayload, error);
    }

    const std::uint16_t version = read_u16(data);
    if (version == kVaultPayloadVersion) {
        // Legacy empty payload: reuse the v1 rules (exact size, zero counts).
        VaultPayload legacy;
        if (!parse_payload(data, size, legacy, error)) {
            return false;
        }
        out.version = legacy.version;
        return true;
    }
    if (version != kVaultPayloadVersionV2) {
        return fail(StorageError::UnsupportedVersion, error);
    }

    if (size < kRecordCountFieldBytes + kGraphCountsBytes) {
        return fail(StorageError::InvalidPayload, error);
    }
    if (read_u16(data + 2) != 0) {
        return fail(StorageError::InvalidPayload, error);
    }

    const std::uint32_t record_count = read_u32(data + 4);
    if (record_count > kMaxRecordCount) {
        return fail(StorageError::InvalidPayload, error);
    }
    const std::size_t record_region_limit = size - kGraphCountsBytes;
    const std::size_t minimum_bytes = kRecordCountFieldBytes +
                                      static_cast<std::size_t>(record_count) *
                                          kMinSerializedRecordBytes +
                                      kGraphCountsBytes;
    if (minimum_bytes > size) {
        return fail(StorageError::InvalidPayload, error);
    }

    const std::size_t record_bytes_limit = record_region_limit - kRecordCountFieldBytes;
    Reader reader(data + kRecordCountFieldBytes, record_bytes_limit);
    std::vector<CredentialRecord> records;
    records.reserve(record_count);
    const auto limits = field_limits();

    for (std::uint32_t index = 0; index < record_count; ++index) {
        CredentialRecord record;

        std::string_view id_bytes;
        if (!reader.bytes(record.id.size(), id_bytes) || id_bytes.size() != record.id.size()) {
            return fail(StorageError::InvalidPayload, error);
        }
        std::memcpy(record.id.data(), id_bytes.data(), record.id.size());

        if (!reader.u64(record.created_at) || !reader.u64(record.modified_at)) {
            return fail(StorageError::InvalidPayload, error);
        }

        std::array<std::string, kFieldCount> fields;
        for (std::size_t field = 0; field < kFieldCount; ++field) {
            std::uint32_t length = 0;
            if (!reader.u32(length)) {
                return fail(StorageError::InvalidPayload, error);
            }
            if (length > limits[field]) {
                return fail(StorageError::InvalidPayload, error);
            }
            std::string_view bytes;
            if (!reader.bytes(length, bytes)) {
                return fail(StorageError::InvalidPayload, error);
            }
            fields[field] = std::string(bytes);
        }

        record.service_name = std::move(fields[0]);
        record.service_key = std::move(fields[1]);
        record.url = std::move(fields[2]);
        record.username = std::move(fields[3]);
        record.password.assign(fields[4]);
        record.category = std::move(fields[5]);
        record.notes = std::move(fields[6]);

        const CredentialRecordValidation validation = validate_credential_record(record);
        if (!validation.ok) {
            return fail(StorageError::InvalidPayload, error);
        }
        records.push_back(std::move(record));
    }

    if (reader.offset() != record_bytes_limit) {
        return fail(StorageError::InvalidPayload, error);
    }

    const std::uint32_t vertex_count = read_u32(data + record_region_limit);
    const std::uint32_t edge_count = read_u32(data + record_region_limit + 4);
    if (vertex_count != 0 || edge_count != 0) {
        return fail(StorageError::InvalidPayload, error);  // graph bodies are not supported
    }

    // Duplicate IDs are rejected before the session is built.
    std::vector<RecordID> ids;
    ids.reserve(records.size());
    for (const CredentialRecord& record : records) {
        ids.push_back(record.id);
    }
    std::sort(ids.begin(), ids.end());
    if (std::adjacent_find(ids.begin(), ids.end()) != ids.end()) {
        return fail(StorageError::InvalidPayload, error);
    }

    out.version = version;
    out.records = std::move(records);
    return true;
}

}  // namespace vaultx::storage
