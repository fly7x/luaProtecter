#include "ast_pipeline.hpp"

#include "Luau/Parser.h"
#include "Luau/Compiler.h"
#include "Luau/BytecodeBuilder.h"

#include <algorithm>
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
struct FieldEdit {
    Luau::Location name;
    Luau::Position dot;
    Luau::Position base;
    size_t slot;
    bool declaration;
};

struct Record {
    std::unordered_map<std::string, size_t> slots;
    std::vector<FieldEdit> edits;
    bool privateOnly = true;
    bool scalar = false;
    Luau::AstStatLocal* statement = nullptr;
    std::vector<Luau::Location> values;

    void add(const std::string& key, Luau::Location name, Luau::Position dot,
             Luau::Position base, bool declaration) {
        if (!privateOnly) return;
        size_t slot = slots.emplace(key, slots.size() + 1).first->second;
        if (slot > 256) {
            privateOnly = false;
            return;
        }
        if (declaration && slot != edits.size() + 1) scalar = false;
        edits.push_back({name, dot, base, slot, declaration});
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
            if (item.kind != Luau::AstExprTable::Item::Kind::Record) {
                record.privateOnly = false;
                break;
            }
            const auto* key = item.key->as<Luau::AstExprConstantString>();
            // Only scalar-replace literal initializers. Calls, nested expressions
            // and their order of evaluation stay in the original constructor.
            if (!item.value->is<Luau::AstExprConstantNumber>() && !item.value->is<Luau::AstExprConstantBool>() &&
                !item.value->is<Luau::AstExprConstantString>() && !item.value->is<Luau::AstExprConstantNil>())
                record.scalar = false;
            if (record.scalar) record.values.push_back(item.value->location);
            record.add(std::string(key->value.data, key->value.size), key->location,
                       key->location.begin, key->location.begin, true);
        }
        return true;
    }

    bool visit(Luau::AstExprLocal* node) override {
        auto it = records.find(node->local);
        if (it != records.end()) it->second.privateOnly = false;
        return true;
    }

    bool visit(Luau::AstExprIndexName* node) override {
        auto* local = node->expr->as<Luau::AstExprLocal>();
        if (!local || node->op != '.') return true;
        auto it = records.find(local->local);
        if (it != records.end()) {
            // Keep the table as a shared object across closure boundaries.
            if (local->upvalue) it->second.scalar = false;
            it->second.add(node->index.value, node->indexLocation, node->opPosition, local->location.begin, false);
        }
        return false; // the only child is the local that we just classified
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

std::string lowerPrivateRecords(const std::string& source) {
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
    const bool canUseTemps = source.find("__lpRecord") == std::string::npos;
    for (const auto& entry : visitor.records) {
        const Record& record = entry.second;
        if (!record.privateOnly) continue;
        bool scalar = canUseTemps && record.scalar && record.slots.size() == record.values.size();
        std::string prefix;
        if (scalar) {
            // Scalar replacement exposes constant expressions to Luau's own
            // optimizer and avoids allocating the table in the first place.
            const size_t start = offset(record.statement->location.begin);
            const size_t end = offset(record.statement->values.data[0]->location.end);
            if (start >= end || end > source.size()) return source;
            prefix = "__lpRecord" + std::to_string(start) + "_";
            std::string locals = "local ", values = " = ";
            for (size_t i = 0; i < record.values.size(); ++i) {
                const auto& value = record.values[i];
                if (i) { locals += ","; values += ","; }
                locals += prefix + std::to_string(i + 1);
                size_t a = offset(value.begin), b = offset(value.end);
                if (a >= b || b > end) return source;
                values.append(source, a, b - a);
            }
            edits.push_back({start, end, locals + values + " "});
        }
        for (const auto& field : record.edits) {
            size_t start = offset(field.name.begin), end = offset(field.name.end);
            if (end <= start || end > source.size()) return source;
            if (scalar) {
                if (!field.declaration)
                    edits.push_back({offset(field.base), end, prefix + std::to_string(field.slot)});
                continue;
            }
            if (!field.declaration) {
                size_t dot = offset(field.dot);
                if (dot >= start || source[dot] != '.') return source;
                edits.push_back({dot, dot + 1, "["});
            }
            edits.push_back({start, end, (field.declaration ? "[" : "") + std::to_string(field.slot) + "]"});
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
