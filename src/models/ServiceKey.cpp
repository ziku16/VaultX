#include "models/ServiceKey.hpp"

#include <cctype>

namespace vaultx {

namespace {

bool is_ascii_space(unsigned char c) noexcept {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

std::string_view trim(std::string_view text) noexcept {
    while (!text.empty() && is_ascii_space(static_cast<unsigned char>(text.front()))) {
        text.remove_prefix(1);
    }
    while (!text.empty() && is_ascii_space(static_cast<unsigned char>(text.back()))) {
        text.remove_suffix(1);
    }
    return text;
}

bool has_non_ascii(std::string_view text) noexcept {
    for (const char c : text) {
        if (static_cast<unsigned char>(c) >= 0x80U) {
            return true;
        }
    }
    return false;
}

/// Remove scheme marker, userinfo, port, path, query and fragment from host-like
/// input. Returns the remaining host candidate (not yet lower-cased).
std::string_view strip_to_host(std::string_view text) noexcept {
    const auto scheme_end = text.find("://");
    if (scheme_end != std::string_view::npos) {
        text.remove_prefix(scheme_end + 3);
    } else if (text.starts_with("//")) {
        text.remove_prefix(2);
    }

    const auto path_start = text.find_first_of("/?#");
    if (path_start != std::string_view::npos) {
        text = text.substr(0, path_start);
    }

    const auto at = text.rfind('@');
    if (at != std::string_view::npos) {
        text.remove_prefix(at + 1);
    }

    if (!text.empty() && text.front() == '[') {
        return {};  // IPv6 literal: not supported
    }
    const auto colon = text.find(':');
    if (colon != std::string_view::npos) {
        text = text.substr(0, colon);
    }
    return text;
}

std::string to_lower_ascii(std::string_view text) {
    std::string result(text);
    for (char& c : result) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return result;
}

ServiceKeyResult fail(std::string message) {
    ServiceKeyResult result;
    result.ok = false;
    result.error = std::move(message);
    return result;
}

bool is_label_character(unsigned char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
}

}  // namespace

ServiceKeyResult normalize_service_key(std::string_view input) {
    std::string_view text = trim(input);
    if (text.empty()) {
        return fail("service key is empty");
    }
    if (has_non_ascii(text)) {
        return fail("service key must be ASCII (IDNA conversion is not supported)");
    }

    text = strip_to_host(text);
    if (text.empty()) {
        return fail("service key is empty");
    }

    std::string key = to_lower_ascii(text);

    while (!key.empty() && key.back() == '.') {
        key.pop_back();
    }
    if (key.empty()) {
        return fail("service key is empty");
    }
    if (key.size() > kMaxServiceKeyLength) {
        return fail("service key is too long");
    }

    std::size_t label_start = 0;
    for (std::size_t i = 0; i <= key.size(); ++i) {
        const bool at_end = i == key.size();
        if (!at_end && key[i] != '.') {
            continue;
        }

        const std::size_t label_length = i - label_start;
        if (label_length == 0) {
            return fail("service key has an empty label");
        }
        if (label_length > 63) {
            return fail("service key label is too long");
        }
        if (key[label_start] == '-' || key[i - 1] == '-') {
            return fail("service key label cannot start or end with '-'");
        }
        for (std::size_t j = label_start; j < i; ++j) {
            if (!is_label_character(static_cast<unsigned char>(key[j]))) {
                return fail("service key contains an invalid character");
            }
        }
        label_start = i + 1;
    }

    ServiceKeyResult result;
    result.ok = true;
    result.key = std::move(key);
    return result;
}

std::optional<std::string> normalize_service_prefix(std::string_view input) {
    std::string_view text = trim(input);
    if (has_non_ascii(text)) {
        return std::nullopt;
    }

    text = strip_to_host(text);
    std::string prefix = to_lower_ascii(text);
    while (!prefix.empty() && prefix.back() == '.') {
        prefix.pop_back();
    }
    return prefix;
}

}  // namespace vaultx
