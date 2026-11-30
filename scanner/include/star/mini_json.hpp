#pragma once

#include <map>
#include <string>
#include <variant>
#include <vector>

namespace star {

struct JsonValue;
using JsonArray = std::vector<JsonValue>;
using JsonObject = std::map<std::string, JsonValue>;

struct JsonValue {
    using Variant = std::variant<std::nullptr_t, bool, double, std::string, JsonArray, JsonObject>;
    Variant data = nullptr;

    bool IsNull() const { return std::holds_alternative<std::nullptr_t>(data); }
    bool IsBool() const { return std::holds_alternative<bool>(data); }
    bool IsNumber() const { return std::holds_alternative<double>(data); }
    bool IsString() const { return std::holds_alternative<std::string>(data); }
    bool IsArray() const { return std::holds_alternative<JsonArray>(data); }
    bool IsObject() const { return std::holds_alternative<JsonObject>(data); }

    std::string AsString(const std::string& def = "") const;
    const JsonArray* AsArray() const;
    const JsonObject* AsObject() const;
    const JsonValue* Get(const std::string& key) const;
};

bool ParseJson(const std::string& text, JsonValue& out);

struct TomlModInfo {
    std::string mod_id;
    std::string display_name;
    std::string authors;
    std::string homepage;
    std::vector<std::string> mixin_configs;
};

// Extracts modId, displayName, authors, displayURL, and [[mixins]] config entries from mods.toml.
TomlModInfo ParseModsToml(const std::string& text);

} // namespace star
