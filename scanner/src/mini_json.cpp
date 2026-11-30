#include "star/mini_json.hpp"
#include "star/win_utils.hpp"
#include <cctype>
#include <sstream>

namespace star {

std::string JsonValue::AsString(const std::string& def) const {
    if (auto* p = std::get_if<std::string>(&data)) return *p;
    return def;
}

const JsonArray* JsonValue::AsArray() const {
    return std::get_if<JsonArray>(&data);
}

const JsonObject* JsonValue::AsObject() const {
    return std::get_if<JsonObject>(&data);
}

const JsonValue* JsonValue::Get(const std::string& key) const {
    auto* obj = AsObject();
    if (!obj) return nullptr;
    auto it = obj->find(key);
    return (it != obj->end()) ? &it->second : nullptr;
}

namespace {
class JsonParser {
public:
    explicit JsonParser(const std::string& src) : s_(src) {}

    bool Parse(JsonValue& out) {
        SkipWs();
        if (!ParseValue(out)) return false;
        SkipWs();
        return true;
    }

private:
    const std::string& s_;
    size_t pos_ = 0;

    void SkipWs() {
        while (pos_ < s_.size()) {
            unsigned char c = static_cast<unsigned char>(s_[pos_]);
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++pos_;
            } else if (pos_ + 1 < s_.size() && s_[pos_] == '/' && s_[pos_ + 1] == '/') {
                while (pos_ < s_.size() && s_[pos_] != '\n') ++pos_;
            } else {
                break;
            }
        }
    }

    bool ParseValue(JsonValue& out) {
        SkipWs();
        if (pos_ >= s_.size()) return false;
        char c = s_[pos_];
        if (c == '{') return ParseObject(out);
        if (c == '[') return ParseArray(out);
        if (c == '"') {
            std::string str;
            if (!ParseString(str)) return false;
            out.data = std::move(str);
            return true;
        }
        if (c == 't' && s_.compare(pos_, 4, "true") == 0) {
            pos_ += 4;
            out.data = true;
            return true;
        }
        if (c == 'f' && s_.compare(pos_, 5, "false") == 0) {
            pos_ += 5;
            out.data = false;
            return true;
        }
        if (c == 'n' && s_.compare(pos_, 4, "null") == 0) {
            pos_ += 4;
            out.data = nullptr;
            return true;
        }
        return ParseNumber(out);
    }

    bool ParseString(std::string& out) {
        if (pos_ >= s_.size() || s_[pos_] != '"') return false;
        ++pos_;
        out.clear();
        while (pos_ < s_.size()) {
            char c = s_[pos_++];
            if (c == '"') return true;
            if (c == '\\') {
                if (pos_ >= s_.size()) return false;
                char esc = s_[pos_++];
                switch (esc) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        if (pos_ + 4 <= s_.size()) {
                            unsigned int cp = 0;
                            for (int i = 0; i < 4; ++i) {
                                char h = s_[pos_++];
                                cp <<= 4;
                                if (h >= '0' && h <= '9') cp |= (h - '0');
                                else if (h >= 'a' && h <= 'f') cp |= (h - 'a' + 10);
                                else if (h >= 'A' && h <= 'F') cp |= (h - 'A' + 10);
                            }
                            if (cp < 0x80) out.push_back(static_cast<char>(cp));
                            else out.push_back('?');
                        }
                        break;
                    }
                    default: out.push_back(esc); break;
                }
            } else {
                out.push_back(c);
            }
        }
        return false;
    }

    bool ParseNumber(JsonValue& out) {
        size_t start = pos_;
        if (s_[pos_] == '-') ++pos_;
        while (pos_ < s_.size() && (std::isdigit(static_cast<unsigned char>(s_[pos_])) ||
               s_[pos_] == '.' || s_[pos_] == 'e' || s_[pos_] == 'E' ||
               s_[pos_] == '+' || s_[pos_] == '-')) {
            ++pos_;
        }
        if (pos_ == start) return false;
        try {
            out.data = std::stod(s_.substr(start, pos_ - start));
            return true;
        } catch (...) {
            return false;
        }
    }

    bool ParseArray(JsonValue& out) {
        ++pos_; // '['
        JsonArray arr;
        SkipWs();
        if (pos_ < s_.size() && s_[pos_] == ']') {
            ++pos_;
            out.data = std::move(arr);
            return true;
        }
        while (pos_ < s_.size()) {
            JsonValue elem;
            if (!ParseValue(elem)) return false;
            arr.push_back(std::move(elem));
            SkipWs();
            if (pos_ < s_.size() && s_[pos_] == ',') {
                ++pos_;
                SkipWs();
                continue;
            }
            if (pos_ < s_.size() && s_[pos_] == ']') {
                ++pos_;
                out.data = std::move(arr);
                return true;
            }
            return false;
        }
        return false;
    }

    bool ParseObject(JsonValue& out) {
        ++pos_; // '{'
        JsonObject obj;
        SkipWs();
        if (pos_ < s_.size() && s_[pos_] == '}') {
            ++pos_;
            out.data = std::move(obj);
            return true;
        }
        while (pos_ < s_.size()) {
            SkipWs();
            std::string key;
            if (!ParseString(key)) return false;
            SkipWs();
            if (pos_ >= s_.size() || s_[pos_] != ':') return false;
            ++pos_;
            JsonValue val;
            if (!ParseValue(val)) return false;
            obj.emplace(std::move(key), std::move(val));
            SkipWs();
            if (pos_ < s_.size() && s_[pos_] == ',') {
                ++pos_;
                SkipWs();
                continue;
            }
            if (pos_ < s_.size() && s_[pos_] == '}') {
                ++pos_;
                out.data = std::move(obj);
                return true;
            }
            return false;
        }
        return false;
    }
};

std::string UnquoteToml(std::string val) {
    val = TrimAscii(val);
    if (val.size() >= 2 && ((val.front() == '"' && val.back() == '"') ||
                            (val.front() == '\'' && val.back() == '\''))) {
        return val.substr(1, val.size() - 2);
    }
    return val;
}
} // namespace

bool ParseJson(const std::string& text, JsonValue& out) {
    JsonParser p(text);
    return p.Parse(out);
}

TomlModInfo ParseModsToml(const std::string& text) {
    TomlModInfo info;
    std::istringstream iss(text);
    std::string line;
    std::string section;
    while (std::getline(iss, line)) {
        size_t hash = line.find('#');
        if (hash != std::string::npos) line = line.substr(0, hash);
        line = TrimAscii(line);
        if (line.empty()) continue;
        if (line.front() == '[') {
            section = ToLowerAscii(line);
            continue;
        }
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string key = ToLowerAscii(TrimAscii(line.substr(0, eq)));
        std::string val = UnquoteToml(line.substr(eq + 1));
        if (section.find("mixins") != std::string::npos && key == "config") {
            if (!val.empty()) info.mixin_configs.push_back(val);
        } else if (section.find("mods") != std::string::npos || section.empty()) {
            if (key == "modid" && info.mod_id.empty()) info.mod_id = val;
            else if (key == "displayname" && info.display_name.empty()) info.display_name = val;
            else if (key == "authors" && info.authors.empty()) info.authors = val;
            else if (key == "displayurl" && info.homepage.empty()) info.homepage = val;
        }
    }
    return info;
}

} // namespace star
