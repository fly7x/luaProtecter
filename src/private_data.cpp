#include "private_data.hpp"
#include "static_values.hpp"

#include "Luau/Allocator.h"
#include "Luau/Ast.h"

#include <algorithm>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace Protect {
namespace {
using namespace Luau;

bool literal(AstExpr* expr) {
    return expr->is<AstExprConstantNumber>() || expr->is<AstExprConstantBool>() ||
           expr->is<AstExprConstantNil>() || expr->is<AstExprConstantString>();
}

// Do not erase expressions that can call user code, raise key errors, or
// produce multiple results. Only plain constructors and literals qualify.
bool staticData(AstExpr* expr) {
    if (literal(expr)) return true;
    auto* table = expr->as<AstExprTable>();
    if (!table) return false;
    for (const auto& item : table->items)
        if ((item.key && !item.key->is<AstExprConstantString>()) || !staticData(item.value))
            return false;
    return true;
}

std::string_view keyView(AstExprConstantString* key) {
    return key->value.size ? std::string_view(key->value.data, key->value.size) : std::string_view();
}

std::string keyText(AstExprConstantString* key) {
    return std::string(keyView(key));
}

struct Binding {
    Binding* parent = this;
    size_t size = 1;
    size_t references = 0;
    size_t classified = 0;
    bool knownSource = false;
    bool written = false;
    std::vector<AstExprCall*> calls;

    Binding* root() {
        Binding* p = this;
        while (p != p->parent) {
            p->parent = p->parent->parent;
            p = p->parent;
        }
        return p;
    }

    void join(Binding& other) {
        Binding *a = root(), *b = other.root();
        if (a == b) return;
        if (a->size < b->size) std::swap(a, b);
        b->parent = a;
        a->size += b->size;
    }
};

struct Field {
    AstExpr* access;
    AstExprLocal* base;
    std::string key;
};

// Walk by binding identity. Only references accounted for by a static
// access, alias or direct call can participate in a private layout.
struct Uses final : AstVisitor {
    std::unordered_map<AstLocal*, Binding> locals;
    std::vector<AstStatLocalFunction*> functions;
    std::unordered_map<AstExprFunction*, size_t> returns;
    AstExprFunction* enclosing = nullptr;
    std::unordered_map<AstExprCall*, AstStatLocal*> destinations;
    std::vector<std::pair<AstLocal*, AstExprTable*>> sources;
    std::unordered_set<AstExpr*> writes;
    std::vector<Field> fields;
    // Track direct field chains only. Any intervening alias, dynamic index,
    // call or other use of the child table stops constant propagation.
    std::unordered_map<AstExpr*, AstExpr*> outerIndex;
    std::vector<AstStatBlock*> blocks;
    std::vector<AstStatFor*> loops;
    std::vector<AstStatLocal*> arguments;
    std::unordered_map<AstLocal*, std::vector<AstExprUnary*>> lengths;
    size_t libraryReads = 0, libraryCalls = 0;
    bool environmentAccess = false;

    // Remember the owning pointer for expression replacements. A child of an
    // unfamiliar parent has no slot and cannot be rewritten.
    std::unordered_map<AstExpr*, AstExpr**> slots;
    void slot(AstExpr*& e) {
        if (e && (e->is<AstExprIndexExpr>() || e->is<AstExprIndexName>() || e->is<AstExprCall>() || e->is<AstExprUnary>()))
            slots[e] = &e;
    }
    void slotsOf(AstArray<AstExpr*> list) {
        for (size_t i = 0; i < list.size; ++i) slot(list.data[i]);
    }

    bool visit(AstStatBlock* node) override { blocks.push_back(node); return true; }
    bool visit(AstStatIf* n) override { slot(n->condition); return true; }
    bool visit(AstStatWhile* n) override { slot(n->condition); return true; }
    bool visit(AstStatRepeat* n) override { slot(n->condition); return true; }
    bool visit(AstStatFor* n) override {
        loops.push_back(n);
        slot(n->from); slot(n->to); slot(n->step);
        return true;
    }
    bool visit(AstStatForIn* n) override { slotsOf(n->values); return true; }
    bool visit(AstExprGroup* n) override { slot(n->expr); return true; }
    bool visit(AstExprTypeAssertion* n) override { slot(n->expr); return true; }
    bool visit(AstExprInstantiate* n) override { slot(n->expr); return true; }
    bool visit(AstExprUnary* n) override {
        if (n->op == AstExprUnary::Op::Len)
            if (auto* l = n->expr->as<AstExprLocal>()) lengths[l->local].push_back(n);
        slot(n->expr);
        return true;
    }
    bool visit(AstExprBinary* n) override { slot(n->left); slot(n->right); return true; }
    bool visit(AstExprInterpString* n) override { slotsOf(n->expressions); return true; }
    bool visit(AstExprIfElse* n) override {
        slot(n->condition); slot(n->trueExpr); slot(n->falseExpr);
        return true;
    }
    bool visit(AstExprTable* n) override {
        for (size_t i = 0; i < n->items.size; ++i) {
            slot(n->items.data[i].key);
            slot(n->items.data[i].value);
        }
        return true;
    }

    bool visit(AstStatLocal* n) override {
        slotsOf(n->values);
        if (n->vars.size != 1 || n->values.size != 1 || n->isExported || n->vars.data[0]->isExported)
            return true;
        auto* name = n->vars.data[0];
        auto* init = n->values.data[0];
        if (literal(init) || init->is<AstExprIfElse>()) arguments.push_back(n);
        if (auto* table = init->as<AstExprTable>()) {
            sources.emplace_back(name, table);
            locals[name].knownSource = true;
        } else if (auto* alias = init->as<AstExprLocal>()) {
            connect(name, alias->local);
        } else if (auto* call = init->as<AstExprCall>()) {
            destinations[call] = n;
        }
        return true;
    }

    void connect(AstLocal* target, AstLocal* source) {
        locals[target].knownSource = true;
        ++locals[source].classified;
        locals[target].join(locals[source]);
    }

    void write(AstExpr* e) {
        writes.insert(e);
        if (auto* local = e->as<AstExprLocal>()) locals[local->local].written = true;
    }

    bool visit(AstStatAssign* n) override {
        slotsOf(n->vars); slotsOf(n->values);
        for (auto* e : n->vars) write(e);
        return true;
    }
    bool visit(AstStatCompoundAssign* n) override {
        slot(n->var); slot(n->value); write(n->var);
        return true;
    }
    bool visit(AstStatFunction* n) override {
        auto* base = n->name;
        while (auto* field = base->as<AstExprIndexName>()) base = field->expr;
        write(base);
        return true;
    }
    bool visit(AstStatLocalFunction* n) override {
        if (!n->name->isExported) functions.push_back(n);
        return true;
    }
    bool visit(AstExprFunction* n) override {
        auto* parent = enclosing;
        enclosing = n;
        n->body->visit(this);
        enclosing = parent;
        return false;
    }
    bool visit(AstStatReturn* n) override {
        ++returns[enclosing];
        slotsOf(n->list);
        return true;
    }

    bool visit(AstExprLocal* n) override {
        ++locals[n->local].references;
        return true;
    }
    bool visit(AstExprGlobal* n) override {
        std::string_view key = n->name.value;
        if (key == "math" || key == "table") ++libraryReads;
        if (key == "_G" || key == "_ENV" || key == "getfenv" || key == "setfenv" || key == "debug")
            environmentAccess = true;
        return true;
    }
    bool visit(AstExprCall* n) override {
        slot(n->func); slotsOf(n->args);
        if (auto* access = n->func->as<AstExprIndexName>())
            if (auto* global = access->expr->as<AstExprGlobal>()) {
                std::string_view key = global->name.value;
                if (key == "math" || key == "table") ++libraryCalls;
            }
        if (!n->self)
            if (auto* fn = n->func->as<AstExprLocal>()) locals[fn->local].calls.push_back(n);
        return true;
    }
    bool visit(AstExprIndexName* n) override {
        slot(n->expr);
        auto* base = n->expr->as<AstExprLocal>();
        if (n->op == '.') {
            if (base) fields.push_back({n, base, n->index.value});
            else outerIndex[n->expr] = n;
        }
        return true;
    }
    bool visit(AstExprIndexExpr* n) override {
        slot(n->expr); slot(n->index);
        auto* base = n->expr->as<AstExprLocal>();
        auto* key = n->index->as<AstExprConstantString>();
        if (key) {
            if (base) fields.push_back({n, base, keyText(key)});
            else outerIndex[n->expr] = n;
        }
        return true;
    }

    // A callback, exported function or reassigned function can receive data
    // from outside this file. Never infer a private layout at those boundaries.
    void connectCalls() {
        for (auto* decl : functions) {
            const auto& fn = locals[decl->name];
            if (fn.calls.empty() || fn.references != fn.calls.size() || fn.written) continue;
            auto* f = decl->func;
            bool exact = !f->vararg;
            for (auto* call : fn.calls) exact &= call->args.size == f->args.size;
            if (exact) {
                for (size_t i = 0; i < f->args.size; ++i) {
                    bool known = true;
                    for (auto* call : fn.calls) known &= call->args.data[i]->is<AstExprLocal>();
                    if (known)
                        for (auto* call : fn.calls)
                            connect(f->args.data[i], call->args.data[i]->as<AstExprLocal>()->local);
                }
            }
            // Only a single final return, with every result bound locally.
            auto body = f->body->body;
            if (returns[f] != 1 || !body.size) continue;
            auto* ret = body.data[body.size - 1]->as<AstStatReturn>();
            if (!ret || ret->list.size != 1) continue;
            auto* table = ret->list.data[0]->as<AstExprTable>();
            if (!table) continue;
            bool captured = true;
            for (auto* call : fn.calls) captured &= destinations.count(call) != 0;
            if (!captured) continue;
            AstLocal* first = destinations.at(fn.calls.front())->vars.data[0];
            sources.emplace_back(first, table);
            for (auto* call : fn.calls) {
                auto& dest = locals[destinations.at(call)->vars.data[0]];
                dest.knownSource = true;
                dest.join(locals[first]);
            }
        }
    }
};

using Replacement = std::pair<AstExpr**, AstExpr*>;

// Follow a read such as theme.Style.Colors["accent"] to a literal in a
// static constructor. Use a bounded search per step, with last write winning.
Replacement resolveRead(const Uses& uses, AstExpr* access, AstExpr* value) {
    while (auto* table = value->as<AstExprTable>()) {
        auto parent = uses.outerIndex.find(access);
        if (parent == uses.outerIndex.end() || table->items.size > 64) return {};
        access = parent->second;
        if (uses.writes.count(access)) return {};
        std::string_view key;
        if (auto* dot = access->as<AstExprIndexName>()) key = dot->index.value;
        else key = keyView(access->as<AstExprIndexExpr>()->index->as<AstExprConstantString>());
        AstExpr* next = nullptr;
        for (const auto& item : table->items) {
            if (!item.key) continue;
            if (keyView(item.key->as<AstExprConstantString>()) == key) next = item.value;
        }
        if (!next) return {};
        value = next;
    }
    auto site = uses.slots.find(access);
    if (site == uses.slots.end() || !literal(value)) return {};
    return {site->second, value};
}

struct Layout {
    bool safe = true;
    std::vector<AstExprTable*> tables;
    std::vector<const Field*> accesses;
    std::unordered_map<std::string, size_t> indices;
    std::unordered_set<std::string> written;
};

void lowerRecords(Uses& uses, Allocator& arena) {
    uses.connectCalls();
    std::unordered_map<Binding*, Layout> layouts;
    for (const auto& [name, table] : uses.sources)
        layouts[uses.locals[name].root()].tables.push_back(table);
    for (const auto& field : uses.fields) {
        if (!uses.slots.count(field.access)) continue;
        auto& local = uses.locals[field.base->local];
        ++local.classified;
        auto found = layouts.find(local.root());
        if (found == layouts.end()) continue;
        auto& layout = found->second;
        layout.accesses.push_back(&field);
        layout.indices.emplace(field.key, layout.indices.size() + 1);
        if (uses.writes.count(field.access)) layout.written.insert(field.key);
    }
    for (auto& [name, local] : uses.locals) {
        auto it = layouts.find(local.root());
        if (it != layouts.end() && (!local.knownSource || local.references != local.classified ||
                                    local.written || name->isExported))
            it->second.safe = false;
    }

    std::unordered_set<AstExprTable::Item*> discard;
    std::vector<Replacement> replacements;
    for (auto& entry : layouts) {
        auto& layout = entry.second;
        if (!layout.safe) continue;
        std::unordered_map<std::string, AstExpr*> constants;
        for (auto* table : layout.tables) {
            for (const auto& item : table->items) {
                auto* key = item.key ? item.key->as<AstExprConstantString>() : nullptr;
                if (!key) { layout.safe = false; break; }
                std::string name = keyText(key);
                bool pure = staticData(item.value);
                if (!pure) layout.indices.emplace(name, layout.indices.size() + 1);
                if (layout.tables.size() == 1 && !layout.written.count(name) && pure)
                    constants[name] = item.value;
                else
                    constants.erase(name);
            }
            if (!layout.safe) break;
        }
        if (!layout.safe || layout.indices.size() > 256) continue;

        // Every use of a given child must resolve before replacing any of
        // them. A single escape or write makes even earlier reads observable.
        std::unordered_map<AstExpr*, Replacement> reads;
        for (auto* field : layout.accesses) {
            auto value = constants.find(field->key);
            if (value == constants.end()) continue;
            Replacement read = resolveRead(uses, field->access, value->second);
            if (read.first) reads.emplace(field->access, read);
            else constants.erase(value);
        }

        // Update the existing AST, so aliases, groups, captured locals and
        // string literals keep the parser's original binding and byte semantics.
        for (auto* field : layout.accesses) {
            auto** site = uses.slots.at(field->access);
            if (constants.count(field->key)) {
                replacements.push_back(reads.at(field->access));
            } else {
                auto* index = arena.alloc<AstExprConstantNumber>(field->access->location,
                    double(layout.indices.at(field->key)));
                replacements.emplace_back(site,
                    arena.alloc<AstExprIndexExpr>(field->access->location, field->base, index));
            }
        }
        for (auto* table : layout.tables) {
            for (size_t i = 0; i < table->items.size; ++i) {
                auto& item = table->items.data[i];
                auto name = keyText(item.key->as<AstExprConstantString>());
                auto index = layout.indices.find(name);
                if (index == layout.indices.end() || (constants.count(name) && staticData(item.value))) {
                    discard.insert(&item);
                    continue;
                }
                item.kind = AstExprTable::Item::Kind::General;
                item.key = arena.alloc<AstExprConstantNumber>(item.key->location, double(index->second));
            }
        }
    }
    // Compute every layout from the original tree, regardless of hash order.
    for (auto& [slot, value] : replacements) *slot = value;
    // References from a different layout may point into the item array.
    // Move the remaining items only after all references have been patched.
    for (auto& [_, table] : uses.sources) {
        size_t kept = 0;
        for (size_t i = 0; i < table->items.size; ++i) {
            auto& item = table->items.data[i];
            if (!discard.count(&item)) table->items.data[kept++] = item;
        }
        table->items.size = kept;
    }
}

// Only specialize short arithmetic helpers whose arguments cannot run code
// or change between reads. Let Luau fold constants with its own number rules.
// No submitted code runs on the build host.
struct Substitute {
    Allocator& arena;
    AstExprFunction* fn;
    AstExprCall* call;
    unsigned remaining = 32;
    unsigned localReads = 0;

    AstExpr* expression(AstExpr* e) {
        if (!remaining) return nullptr;
        --remaining;
        if (auto* group = e->as<AstExprGroup>()) return expression(group->expr);
        if (auto* number = e->as<AstExprConstantNumber>())
            return arena.alloc<AstExprConstantNumber>(call->location, number->value, number->parseResult);
        if (auto* var = e->as<AstExprLocal>()) {
            for (size_t i = 0; i < fn->args.size; ++i)
                if (fn->args.data[i] == var->local) {
                    auto* arg = call->args.data[i];
                    if (auto* ref = arg->as<AstExprLocal>()) {
                        ++localReads;
                        return arena.alloc<AstExprLocal>(arg->location, ref->local, ref->upvalue);
                    }
                    auto* n = arg->as<AstExprConstantNumber>();
                    return arena.alloc<AstExprConstantNumber>(arg->location, n->value, n->parseResult);
                }
        } else if (auto* binary = e->as<AstExprBinary>()) {
            if (binary->op > AstExprBinary::Pow) return nullptr;
            auto* left = expression(binary->left);
            auto* right = expression(binary->right);
            if (left && right) return arena.alloc<AstExprBinary>(call->location, binary->op, left, right);
        } else if (auto* unary = e->as<AstExprUnary>()) {
            if (unary->op != AstExprUnary::Op::Minus) return nullptr;
            if (auto* operand = expression(unary->expr))
                return arena.alloc<AstExprUnary>(call->location, unary->op, operand);
        }
        return nullptr;
    }
};

// A helper called exactly once can sometimes be lowered to a scoped block.
// Limit this to calculations over parameters and local values. A call,
// capture, control transfer or external write in the body disqualifies it.
struct Calculation final : AstVisitor {
    unsigned nodes = 0;
    bool valid = true;

    bool visit(AstNode* n) override {
        if (auto* local = n->as<AstExprLocal>())
            valid &= !local->upvalue;
        else if (auto* decl = n->as<AstStatLocal>())
            valid &= !decl->isExported && decl->vars.size <= 8;
        else
            valid &= n->is<AstStatBlock>() || n->is<AstStatAssign>() || n->is<AstStatCompoundAssign>() ||
                     n->is<AstStatFor>() || n->is<AstExprGroup>() || n->is<AstExprBinary>() ||
                     n->is<AstExprUnary>() || n->is<AstExprConstantNumber>();
        return valid && ++nodes <= 64;
    }
};

template<class T>
AstArray<T*> array(Allocator& arena, size_t count) {
    return {static_cast<T**>(arena.allocate(count * sizeof(T*))), count};
}

AstStatBlock* calculationBlock(Allocator& arena, AstExprFunction* f, AstExprCall* call, AstStatLocal* target) {
    auto body = f->body->body;
    if (body.size < 2 || body.size > 12 || !f->args.size || f->args.size != call->args.size ||
        target->isConst || target->vars.data[0]->functionDepth != f->functionDepth)
        return nullptr;
    auto* ret = body.data[body.size - 1]->as<AstStatReturn>();
    if (!ret || ret->list.size != 1) return nullptr;
    Calculation check;
    for (size_t i = 0; i + 1 < body.size; ++i) body.data[i]->visit(&check);
    ret->list.data[0]->visit(&check);
    if (!check.valid || check.nodes > 64) return nullptr;

    // Evaluate every argument once, even when the calculation reads it twice.
    // The locals retain their AST identities so a shadowed name stays distinct.
    auto statements = array<AstStat>(arena, body.size + 1);
    statements.data[0] = arena.alloc<AstStatLocal>(call->location, f->args, call->args, std::nullopt);
    for (size_t i = 0; i + 1 < body.size; ++i) statements.data[i+1] = body.data[i];
    auto lhs = array<AstExpr>(arena, 1);
    lhs.data[0] = arena.alloc<AstExprLocal>(call->location, target->vars.data[0], false);
    statements.data[body.size] = arena.alloc<AstStatAssign>(call->location, lhs, ret->list);
    return arena.alloc<AstStatBlock>(call->location, statements);
}

// Dense arrays have an unambiguous length and no constructor effects.
bool denseData(AstExprTable* t) {
    for (auto& item : t->items) {
        if (item.key) return false;
        if (auto* sub = item.value->as<AstExprTable>()) {
            if (!denseData(sub)) return false;
        } else if (!literal(item.value) || item.value->is<AstExprConstantNil>()) return false;
    }
    return true;
}

bool specialize(AstStatBlock* root, Uses& uses, Allocator& arena, const CompileTimeRequirements& required) {
    StaticInputs inputs;
    inputs.standardLibraries = !uses.environmentAccess && uses.libraryReads == uses.libraryCalls;
    for (auto* decl : uses.arguments) {
        auto* local = decl->vars.data[0];
        auto& info = uses.locals[local];
        if (info.written) continue;
        inputs.arguments.emplace(local,decl->values.data[0]);
        if (info.references == 1 && decl->values.data[0]->is<AstExprIfElse>())
            inputs.selectors.emplace(local, &decl->values.data[0]);
    }
    for (auto* loop : uses.loops) {
        auto* first = loop->from->as<AstExprConstantNumber>();
        auto* last = loop->to->as<AstExprConstantNumber>();
        if (!loop->step && first && first->value == 1 && last && last->value >= 1 &&
            last->value <= 64 && size_t(last->value) == last->value && !uses.locals[loop->var].written)
            inputs.ranges.emplace(loop->var, size_t(last->value));
    }

    bool changed = false;
    for (auto* stmt : root->body) {
        if (!inputs.work || !inputs.output) break;
        if (auto* decl = stmt->as<AstStatLocal>()) {
            if (decl->isExported || decl->vars.size != 1 || decl->values.size != 1) continue;
            auto* name = decl->vars.data[0];
            const auto& info = uses.locals[name];
            if (info.written || name->isExported) continue;
            auto* init = decl->values.data[0];
            if (auto* t = init->as<AstExprTable>()) {
                if (!denseData(t)) continue;
                inputs.arrayReads.emplace(name, info.references - uses.lengths[name].size());
            } else if (!literal(init)) continue;
            inputs.bindings.emplace(name, init);
        } else if (auto* decl = stmt->as<AstStatLocalFunction>()) {
            const auto& info = uses.locals[decl->name];
            if (info.written || decl->name->isExported) continue;
            if (info.calls.size() == info.references && !info.calls.empty() && info.calls.size() <= 16) {
                std::vector<StaticCall> calls;
                for (auto* call : info.calls) {
                    auto it = uses.slots.find(call);
                    calls.push_back({call, it == uses.slots.end() ? nullptr : it->second});
                }
                changed |= specializeValues(inputs, decl->func, calls, arena,
                                             required.count(decl->name->name.value) != 0);
            }
            inputs.bindings.emplace(decl->name, decl->func);
        }
    }
    return changed;
}

// A chain such as outer -> middle -> inner may be referenced only by
// eliminated calls. Follow references from executable code, including values
// handed to callbacks, without recursively traversing the function graph.
struct Reachable final : AstVisitor {
    std::unordered_map<AstLocal*, AstStatLocalFunction*> unseen;
    std::vector<AstStatLocalFunction*> queue;

    bool visit(AstStatLocalFunction* decl) override {
        // Defer the body of every candidate to the work list.
        return decl->name->isExported || decl->func->attributes.size != 0;
    }
    bool visit(AstExprLocal* use) override {
        auto it = unseen.find(use->local);
        if (it != unseen.end()) {
            queue.push_back(it->second);
            unseen.erase(it);
        }
        return true;
    }
};

void pruneHelpers(AstStatBlock* root, const Uses& uses) {
    Reachable live;
    for (auto* decl : uses.functions)
        if (!decl->func->attributes.size)
            live.unseen.emplace(decl->name, decl);
    root->visit(&live);
    for (size_t i = 0; i < live.queue.size(); ++i)
        live.queue[i]->func->body->visit(&live);
    for (auto* block : uses.blocks) {
        size_t kept = 0;
        for (auto* stat : block->body) {
            auto* decl = stat->as<AstStatLocalFunction>();
            if (decl && live.unseen.count(decl->name)) continue;
            block->body.data[kept++] = stat;
        }
        block->body.size = kept;
    }
}

// A precomputed result can leave an input array used only for #array.
// Recheck all uses on the new tree before removing its contents.
void removeInputs(AstStatBlock* root, Uses& uses, Allocator& arena) {
    size_t kept = 0;
    for (auto* stmt : root->body) {
        auto* decl = stmt->as<AstStatLocal>();
        if (decl && !decl->isExported && decl->vars.size == 1 && decl->values.size == 1) {
            auto* t = decl->values.data[0]->as<AstExprTable>();
            auto* name = decl->vars.data[0];
            auto& lengths = uses.lengths[name];
            const auto& info = uses.locals[name];
            if (t && !name->isExported && !info.written && info.references == lengths.size() &&
                denseData(t) && std::all_of(lengths.begin(), lengths.end(),
                    [&](auto* n) { return uses.slots.count(n); })) {
                for (auto* n : lengths)
                    *uses.slots.at(n) = arena.alloc<AstExprConstantNumber>(n->location, double(t->items.size));
                continue;
            }
        }
        root->body.data[kept++] = stmt;
    }
    root->body.size = kept;
}

void simplifyHelpers(Uses& uses, Allocator& arena) {
    std::unordered_set<AstStat*> removed;
    std::unordered_map<AstStat*, AstStatBlock*> insertions;
    size_t budget = 4096;
    for (auto* decl : uses.functions) {
        auto& binding = uses.locals[decl->name];
        auto* f = decl->func;
        if (binding.references != binding.calls.size() || binding.written ||
            f->attributes.size || f->vararg || f->args.size > 8)
            continue;
        if (binding.calls.empty()) {
            removed.insert(decl);
            continue;
        }
        if (binding.calls.size() == 1 && f->body->body.size > 1 && budget) {
            auto* call = binding.calls.front();
            auto destination = uses.destinations.find(call);
            if (destination != uses.destinations.end()) {
                auto* target = destination->second;
                if (auto* block = calculationBlock(arena, f, call, target)) {
                    insertions.emplace(target, block);
                    removed.insert(decl);
                    --budget;
                }
            }
            continue;
        }
        if (binding.calls.size() > 8 || f->body->body.size != 1 || binding.calls.size() > budget)
            continue;
        auto* ret = f->body->body.data[0]->as<AstStatReturn>();
        if (!ret || ret->list.size != 1) continue;

        budget -= binding.calls.size();
        std::vector<AstExpr*> values;
        for (auto* call : binding.calls) {
            if (!uses.slots.count(call) || call->args.size != f->args.size) break;
            bool safe = true, writable = false;
            unsigned locals = 0;
            for (auto* arg : call->args) {
                if (auto* ref = arg->as<AstExprLocal>()) {
                    ++locals;
                    writable |= uses.locals[ref->local].written;
                } else if (!arg->is<AstExprConstantNumber>()) safe = false;
            }
            if (!safe || (writable && locals != 1)) break;
            Substitute replace{arena, f, call};
            auto* value = replace.expression(ret->list.data[0]);
            // A metamethod can mutate a captured operand. Only inline a
            // writable local when there is exactly one nonliteral read.
            if (!value || (writable && replace.localReads != 1)) break;
            values.push_back(value);
        }
        if (values.size() != binding.calls.size()) continue;
        for (size_t i = 0; i < values.size(); ++i)
            *uses.slots.at(binding.calls[i]) = values[i];
        removed.insert(decl);
    }
    for (auto* block : uses.blocks) {
        size_t extra = 0;
        for (auto* stat : block->body) extra += insertions.count(stat);
        auto out = extra ? array<AstStat>(arena, block->body.size + extra) : block->body;
        size_t kept = 0;
        for (auto* stat : block->body) {
            if (removed.count(stat)) continue;
            out.data[kept++] = stat;
            auto it = insertions.find(stat);
            if (it != insertions.end()) {
                auto* local = stat->as<AstStatLocal>();
                local->values = {};
                local->equalsSignLocation.reset();
                out.data[kept++] = it->second;
            }
        }
        block->body = {out.data, kept};
    }
}

// Bind the opt-in requirement before rewriting anything. A typo, a second
// declaration or an exported function must never silently disable the check.
void checkDeclarations(AstStatBlock* root, const CompileTimeRequirements& required) {
    std::unordered_set<std::string> matched;
    for (auto* stmt : root->body) {
        if (auto* fn = stmt->as<AstStatLocalFunction>()) {
            auto it = required.find(fn->name->name.value);
            if (it != required.end() && (fn->name->isExported || !matched.insert(it->first).second))
                throw std::invalid_argument("Line " + std::to_string(it->second) +
                    " --!compiletime requires a unique private top-level local function");
        } else if (auto* local = stmt->as<AstStatLocal>()) {
            for (auto* var : local->vars)
                if (required.count(var->name.value))
                    throw std::invalid_argument("--!compiletime target conflicts with a top-level local");
        }
    }
    for (const auto& [name, line] : required)
        if (!matched.count(name))
            throw std::invalid_argument("Line " + std::to_string(line) +
                " --!compiletime target must be a top-level local function");
}
} // namespace

void minimizePrivateData(Luau::AstStatBlock* root, Luau::Allocator& arena, bool inlineHelpers,
                         const CompileTimeRequirements& required) {
    if (!required.empty()) checkDeclarations(root, required);
    {
        Uses uses;
        root->visit(&uses);
        lowerRecords(uses, arena);
    }
    if (!inlineHelpers && required.empty()) return;
    // Table compaction moves argument sites. Collect fresh ownership and
    // reference counts before replacing calls or removing functions.
    Uses helpers;
    root->visit(&helpers);
    if (specialize(root, helpers, arena, required) || !required.empty()) {
        pruneHelpers(root, helpers);
        // Check before inlining. Moving a runtime calculation to its caller
        // or folding only a prefix does not satisfy the declaration.
        if (!required.empty()) {
            for (auto* stmt : root->body) {
                auto* fn = stmt->as<AstStatLocalFunction>();
                if (!fn) continue;
                auto it = required.find(fn->name->name.value);
                if (it != required.end())
                    throw std::invalid_argument("Line " + std::to_string(it->second) +
                        " --!compiletime function still needed at runtime. Separate live inputs from fixed calculations.");
            }
        }
        helpers = {};
        root->visit(&helpers);
        removeInputs(root, helpers, arena);
    }
    simplifyHelpers(helpers, arena);
}
} // namespace Protect
