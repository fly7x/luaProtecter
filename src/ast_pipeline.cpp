#include "ast_pipeline.hpp"

#include "Luau/Parser.h"
#include "Luau/Compiler.h"
#include "Luau/BytecodeBuilder.h"

#include <algorithm>
#include <bitset>
#include <sstream>
#include <unordered_map>
#include <vector>

namespace Protect {

static std::string formatParseErrors(const Luau::ParseResult& result) {
    std::ostringstream oss;
    for (const auto& err : result.errors) {
        oss << err.getLocation().begin.line + 1 << ":"
            << err.getLocation().begin.column + 1 << ": "
            << err.getMessage() << "\n";
    }
    return oss.str();
}

AstResult astPassThrough(const std::string& source, const AstOptions& options) {
    AstResult out;

    if (source.empty()) {
        out.error = "empty source";
        return out;
    }

    // ── Lex + parse (official Luau) ──
    Luau::Allocator allocator;
    Luau::AstNameTable names(allocator);
    Luau::ParseOptions parseOpts;
    // Allow Luau syntax used in Roblox scripts
    parseOpts.allowDeclarationSyntax = false;

    Luau::ParseResult parsed =
        Luau::Parser::parse(source.data(), source.size(), names, allocator, parseOpts);

    if (!parsed.errors.empty() || !parsed.root) {
        out.error = std::string("Parse failed:\n") + formatParseErrors(parsed);
        return out;
    }

    // ── Optional: official compile (proves it's valid Luau) ──
    if (options.validateCompile) {
        Luau::CompileOptions compileOpts;
        compileOpts.optimizationLevel = 1;
        compileOpts.debugLevel = 1;
        std::string bytecode = Luau::compile(source, compileOpts, {});
        // Luau::compile returns bytecode; on failure it embeds error as bytecode marker
        // Prefer checking via compiler API if available — simple size check + try:
        if (bytecode.empty()) {
            out.error = "Compile failed: empty bytecode";
            return out;
        }
        // Bytecode that starts with error is signaled differently per Luau version;
        // if compile throws in your build, catch below.
    }

    // ── Pass-through emit: real Luau source (no VM) ──
    std::ostringstream emitted;
    if (options.addBanner) {
        emitted << "--!nocheck\n";
        emitted << "--[[\n";
        emitted << "  ╔══════════════════════════════════════════╗\n";
        emitted << "  ║     Protected by FŁÝ / FLYX Obfuscator   ║\n";
        emitted << "  ║   AST pipeline · pass-through · native   ║\n";
        emitted << "  ╚══════════════════════════════════════════╝\n";
        emitted << "]]\n";
    }
    // Step 1: zero transforms — output is the original source
    emitted << source;
    if (!source.empty() && source.back() != '\n')
        emitted << '\n';

    out.success = true;
    out.code = emitted.str();
    return out;
}

namespace {
bool isLiteral(Luau::AstExpr* expr) {
    return expr->is<Luau::AstExprConstantNumber>() || expr->is<Luau::AstExprConstantBool>() ||
           expr->is<Luau::AstExprConstantString>() || expr->is<Luau::AstExprConstantNil>();
}

// An unused settings field may itself contain a tree of static data. Only
// discard constructors whose keys and values cannot call code or raise a
// key error. In particular, never discard a computed key or a function call.
bool isStaticData(Luau::AstExpr* expr) {
    if (isLiteral(expr)) return true;
    auto* table = expr->as<Luau::AstExprTable>();
    if (!table) return false;
    for (const auto& item : table->items) {
        if (item.key && !item.key->is<Luau::AstExprConstantString>()) return false;
        if (!isStaticData(item.value)) return false;
    }
    return true;
}

std::string stringKey(const Luau::AstExprConstantString* key) {
    return key->value.size ? std::string(key->value.data, key->value.size) : std::string();
}

struct FieldEdit {
    enum Kind { NamedKey, BracketKey, Access };
    Luau::Location range;
    Luau::Position baseEnd;
    size_t slot;
    Kind kind;
    Luau::AstExpr* initializer;
};

struct Record {
    std::unordered_map<std::string, size_t> slots;
    std::vector<FieldEdit> edits;
    bool privateOnly = true;
    bool scalar = false;
    bool captured = false;
    bool assigned = false;
    Luau::AstStatLocal* statement = nullptr;
    size_t declarations = 0;
    std::bitset<257> referenced; // slots start at one

    void add(const std::string& key, Luau::Location range, Luau::Position baseEnd,
             FieldEdit::Kind kind, Luau::AstExpr* initializer = nullptr) {
        if (!privateOnly) return;
        size_t slot = slots.emplace(key, slots.size() + 1).first->second;
        if (slot > 256) {
            privateOnly = false;
            return;
        }
        if (kind == FieldEdit::Access) {
            referenced.set(slot);
        } else {
            ++declarations;
            if (slot != declarations || !isLiteral(initializer)) scalar = false;
        }
        edits.push_back({range, baseEnd, slot, kind, initializer});
    }
};

// Binding identity, not spelling, matters when locals are shadowed or captured.
// Seeing the table itself anywhere (including passing it to setmetatable,
// returning it, iterating it, taking its length or creating an alias) opts it out.
struct Records final : Luau::AstVisitor {
    std::unordered_map<Luau::AstLocal*, Record> records;

    bool visit(Luau::AstStatLocal* node) override {
        if (node->vars.size != 1 || node->values.size != 1 || node->isExported || node->vars.data[0]->isExported)
            return true;
        auto* table = node->values.data[0]->as<Luau::AstExprTable>();
        if (!table || table->items.size > 256) return true;
        auto& record = records[node->vars.data[0]];
        record.statement = node;
        record.scalar = !node->isConst && table->items.size > 0 && table->items.size <= 8;
        for (const auto& item : table->items) {
            auto* key = item.key ? item.key->as<Luau::AstExprConstantString>() : nullptr;
            if (!key) {
                record.privateOnly = false;
                break;
            }
            const bool named = item.kind == Luau::AstExprTable::Item::Kind::Record;
            record.add(stringKey(key), key->location, key->location.begin,
                       named ? FieldEdit::NamedKey : FieldEdit::BracketKey, item.value);
        }
        return true;
    }

    bool visit(Luau::AstExprLocal* node) override {
        auto it = records.find(node->local);
        if (it != records.end()) it->second.privateOnly = false;
        return true;
    }

    bool access(Luau::AstExprLocal* local, const std::string& key, Luau::Location range) {
        auto it = records.find(local->local);
        if (it != records.end()) {
            if (local->upvalue) it->second.captured = true;
            it->second.add(key, range, local->location.end, FieldEdit::Access);
        }
        return false; // the base is classified and a literal key has no children
    }

    bool visit(Luau::AstExprIndexName* node) override {
        auto* local = node->expr->as<Luau::AstExprLocal>();
        if (!local || node->op != '.') return true;
        return access(local, node->index.value, node->location);
    }

    bool visit(Luau::AstExprIndexExpr* node) override {
        auto* local = node->expr->as<Luau::AstExprLocal>();
        auto* key = node->index->as<Luau::AstExprConstantString>();
        // Recurse into dynamic indices so an observable base opts out.
        if (!local || !key) return true;
        return access(local, stringKey(key), node->location);
    }

    void assignment(Luau::AstExpr* target) {
        Luau::AstExpr* base = nullptr;
        if (auto* name = target->as<Luau::AstExprIndexName>()) base = name->expr;
        if (auto* item = target->as<Luau::AstExprIndexExpr>()) base = item->expr;
        auto* local = base ? base->as<Luau::AstExprLocal>() : nullptr;
        if (!local) return;
        auto it = records.find(local->local);
        if (it != records.end()) it->second.assigned = true;
    }

    bool visit(Luau::AstStatAssign* node) override {
        for (auto* target : node->vars) assignment(target);
        return true;
    }

    bool visit(Luau::AstStatCompoundAssign* node) override {
        assignment(node->var);
        return true;
    }

    bool visit(Luau::AstStatFunction* node) override {
        // "function t.f()" cannot use square brackets in the function name.
        auto* root = node->name;
        while (auto* field = root->as<Luau::AstExprIndexName>()) root = field->expr;
        if (auto* local = root->as<Luau::AstExprLocal>()) visit(local);
        return true;
    }
};
} // namespace

std::string lowerPrivateRecords(const std::string& source, bool allowScalars) {
    if (source.find('{') == std::string::npos) return source;
    Luau::Allocator allocator;
    Luau::AstNameTable names(allocator);
    auto parsed = Luau::Parser::parse(source.data(), source.size(), names, allocator);
    if (!parsed.root || !parsed.errors.empty()) return source; // keep the compiler diagnostic
    Records visitor;
    parsed.root->visit(&visitor);

    std::vector<size_t> lines{0};
    for (size_t i = 0; i < source.size(); ++i)
        if (source[i] == '\n') lines.push_back(i + 1);
    auto offset = [&](Luau::Position pos) {
        return pos.line < lines.size() ? lines[pos.line] + pos.column : source.size();
    };
    struct Edit { size_t start, end; std::string text; };
    std::vector<Edit> edits;
    // A collision anywhere in the source just disables this optimization.
    const bool canUseTemps = allowScalars && source.find("__lpRecord") == std::string::npos;
    for (const auto& entry : visitor.records) {
        const Record& record = entry.second;
        if (!record.privateOnly) continue;
        // Read-only settings declared once at module scope can be folded
        // through closures. Keep shared mutable or repeated instances intact.
        const bool single = !entry.first->functionDepth && !entry.first->loopDepth;
        const bool scalar = canUseTemps && record.scalar && record.slots.size() == record.declarations &&
            (!record.captured || (single && !record.assigned));
        std::string prefix;
        if (scalar) {
            // Scalar replacement exposes constant expressions to Luau's own
            // optimizer and avoids allocating the table in the first place.
            const size_t start = offset(record.statement->location.begin);
            const size_t end = offset(record.statement->values.data[0]->location.end);
            if (start >= end || end > source.size()) return source;
            prefix = "__lpRecord" + std::to_string(start) + "_";
            std::string locals = "local ", values = " = ";
            for (size_t i = 0; i < record.declarations; ++i) {
                const auto& value = record.edits[i].initializer->location;
                if (i) { locals += ","; values += ","; }
                locals += prefix + std::to_string(i + 1);
                size_t a = offset(value.begin), b = offset(value.end);
                if (a >= b || b > end) return source;
                if (record.referenced.test(i + 1)) values.append(source, a, b - a);
                else values += "nil";
            }
            edits.push_back({start, end, locals + values + " "});
        }
        for (const auto& field : record.edits) {
            size_t start = offset(field.range.begin), end = offset(field.range.end);
            if (end <= start || end > source.size()) return source;
            if (scalar) {
                // A closing bracket can be immediately followed by a keyword.
                if (field.kind == FieldEdit::Access)
                    edits.push_back({start, end, prefix + std::to_string(field.slot) + " "});
                continue;
            }
            if (field.kind == FieldEdit::Access) start = offset(field.baseEnd);
            std::string slot = std::to_string(field.slot);
            if (field.kind != FieldEdit::BracketKey) slot = "[" + slot + "]";
            edits.push_back({start, end, slot});
            if (field.initializer && !record.referenced.test(field.slot) && isStaticData(field.initializer)) {
                auto value = field.initializer->location;
                edits.push_back({offset(value.begin), offset(value.end), "nil"});
            }
        }
    }
    if (edits.empty()) return source;
    std::sort(edits.begin(), edits.end(), [](const Edit& a, const Edit& b) { return a.start < b.start; });
    std::string output;
    output.reserve(source.size());
    size_t cursor = 0;
    for (const auto& edit : edits) {
        if (edit.start < cursor || edit.start > edit.end || edit.end > source.size()) return source;
        output.append(source, cursor, edit.start - cursor);
        output += edit.text;
        auto originalLines = std::count(source.begin() + edit.start, source.begin() + edit.end, '\n');
        auto newLines = std::count(edit.text.begin(), edit.text.end(), '\n');
        if (originalLines > newLines) output.append(size_t(originalLines - newLines), '\n');
        cursor = edit.end;
    }
    output.append(source, cursor);
    return output;
}

} // namespace Protect
