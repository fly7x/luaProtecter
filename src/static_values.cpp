#include "static_values.hpp"

#include "Luau/Allocator.h"
#include "Luau/Ast.h"

#include <algorithm>
#include <cmath>
#include <deque>
#include <optional>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <variant>

namespace Protect {
namespace {
using namespace Luau;

// Static folding has no Luau state, host function pointers, or global lookup.
// Failure anywhere abandons the plan. No AST edits occur until all calls fit.
struct Unknown {};
void require(bool condition) {
    if (!condition) throw Unknown{};
}

struct Frame;
struct Record;
struct Closure {
    AstExprFunction* function;
    Frame* environment;
};
using Value = std::variant<double, bool, AstExprConstantString*, Record*, Closure>;
using Values = std::vector<Value>;

struct Frame {
    Frame* parent;
    size_t invocation;
    std::unordered_map<AstLocal*, Value> bindings;
};

struct Record {
    bool external;
    struct Item {
        AstExprConstantString* key; // null for a dense array
        Value value;
        AstExprTable::Item::Kind kind = AstExprTable::Item::Kind::List;
    };
    std::vector<Item> items;
};

double exact(double n) {
    // Keep products, sums and loop counters in an exactly representable range.
    require(std::abs(n) <= 2147483647.0 && std::trunc(n) == n && !(n == 0 && std::signbit(n)));
    return n;
}

template<typename T>
T get(const Value& value) {
    if (auto* v = std::get_if<T>(&value)) return *v;
    throw Unknown{};
}

bool truth(const Value& v) {
    auto* b = std::get_if<bool>(&v);
    return !b || *b; // nil and other unknown values are never admitted
}

Value binary(AstExprBinary::Op op, const Value& lhs, const Value& rhs) {
    using B = AstExprBinary;
    double a = get<double>(lhs), b = get<double>(rhs);
    switch (op) {
    case B::Add: return exact(a + b);
    case B::Sub: return exact(a - b);
    case B::Mul: return exact(a * b);
    case B::Mod:
        require(a >= 0 && b > 0);
        return exact(std::fmod(a, b));
    case B::CompareLt: return a < b;
    case B::CompareLe: return a <= b;
    case B::CompareGt: return a > b;
    case B::CompareGe: return a >= b;
    case B::CompareEq: return a == b;
    case B::CompareNe: return a != b;
    default: throw Unknown{};
    }
}

Value scalar(AstExpr* e) {
    if (auto* n = e->as<AstExprConstantNumber>()) return exact(n->value);
    if (auto* b = e->as<AstExprConstantBool>()) return b->value;
    if (auto* s = e->as<AstExprConstantString>()) return s;
    throw Unknown{};
}

std::string_view text(AstExprConstantString* s) {
    require(s->value.size <= 128);
    return s->value.size ? std::string_view(s->value.data, s->value.size) : std::string_view();
}

struct Reads final : AstVisitor {
    StaticInputs& inputs;
    std::unordered_map<AstLocal*, size_t> count;
    explicit Reads(StaticInputs& inputs): inputs(inputs) {}
    bool visit(AstNode*) override {
        require(inputs.work > 0);
        --inputs.work;
        return true;
    }
    bool visit(AstExprLocal* n) override {
        visit(static_cast<AstNode*>(n));
        ++count[n->local];
        return true;
    }
    bool visit(AstExprUnary* n) override {
        visit(static_cast<AstNode*>(n));
        // Reads through # do not expose the array. Still count them for
        // liveness, but separately when deciding if an array can escape.
        if (n->op == AstExprUnary::Op::Len)
            if (auto* arg = n->expr->as<AstExprLocal>())
                ++lengths[arg->local];
        return true;
    }
    std::unordered_map<AstLocal*, size_t> lengths;
};

// Frame and record storage belongs to a single attempt. Closure captures use
// stable frame addresses, without ownership cycles or references to the host.
class Fold {
    StaticInputs& inputs;
    Reads& reads;
    std::deque<Frame> frames;
    std::deque<Record> records;
    Frame globals{nullptr, 0, {}};
    unsigned depth = 0;
    size_t mutations = 0;

    void tick() {
        require(inputs.work && depth < 64);
        --inputs.work;
    }
    struct Scope {
        Fold& fold;
        explicit Scope(Fold& f): fold(f) { f.tick(); ++f.depth; }
        ~Scope() { --fold.depth; }
    };

    Value& cell(Frame& frame, AstLocal* local, bool write = false) {
        for (Frame* p = &frame; p; p = p->parent) {
            tick();
            auto it = p->bindings.find(local);
            if (it != p->bindings.end()) {
                if (write && p->invocation != frame.invocation) ++mutations;
                return it->second;
            }
        }
        // Captured external bindings cannot be assigned.
        throw Unknown{};
    }

    Value read(Frame& frame, AstLocal* local) {
        auto known = inputs.bindings.find(local);
        if (known == inputs.bindings.end()) return cell(frame, local);
        AstExpr* init = known->second;
        if (auto* f = init->as<AstExprFunction>()) return Closure{f, nullptr};
        if (auto* t = init->as<AstExprTable>()) {
            require(reads.count[local] - reads.lengths[local] == inputs.arrayReads.at(local));
            auto cached = globals.bindings.find(local);
            if (cached != globals.bindings.end()) return cached->second;
            Value v = table(frame, t, true);
            globals.bindings.emplace(local, v);
            return v;
        }
        return scalar(init);
    }

    Record* table(Frame& frame, AstExprTable* t, bool external) {
        Scope guard(*this);
        require(t->items.size <= 128);
        auto& result = records.emplace_back(Record{external, {}});
        std::unordered_set<std::string_view> fields;
        for (const auto& item : t->items) {
            tick();
            // Do not interpret mixed or sparse tables, or an open last call.
            require(!item.value->is<AstExprCall>() && !item.value->is<AstExprVarargs>());
            AstExprConstantString* key = nullptr;
            if (item.key) {
                key = item.key->as<AstExprConstantString>();
                require(!external && key && fields.insert(text(key)).second);
            }
            require(result.items.empty() || bool(result.items.front().key) == bool(key));
            if (external) {
                auto* sub = item.value->as<AstExprTable>();
                Value v = sub ? Value{table(frame, sub, true)} : scalar(item.value);
                result.items.push_back({nullptr, v});
            } else {
                result.items.push_back({key, expr(frame, item.value), item.kind});
            }
        }
        return &result;
    }

    Values invoke(Frame& caller, AstExprCall* c) {
        Scope guard(*this);
        require(!c->self && c->args.size <= 12);
        // Never evaluate arbitrary library code. Model only these primitives
        // when the source uses the standard bindings directly.
        if (auto* field = c->func->as<AstExprIndexName>()) {
            auto* base = field->expr->as<AstExprGlobal>();
            require(inputs.standardLibraries && base && c->args.size == 2);
            std::string_view object = base->name.value, key = field->index.value;
            if (object == "math" && (key == "min" || key == "max")) {
                double a = get<double>(expr(caller, c->args.data[0]));
                double b = get<double>(expr(caller, c->args.data[1]));
                return {key == "min" ? std::min(a,b) : std::max(a,b)};
            }
            if (object == "table" && key == "insert") {
                auto* list = get<Record*>(expr(caller, c->args.data[0]));
                Value value = expr(caller, c->args.data[1]);
                require(!list->external && list->items.size() < 128 &&
                        (list->items.empty() || !list->items.front().key));
                ++mutations;
                list->items.push_back({nullptr, value});
                return {};
            }
            throw Unknown{};
        }
        auto closure = get<Closure>(expr(caller, c->func));
        auto* f = closure.function;
        require(!f->vararg && !f->self && !f->attributes.size && f->args.size == c->args.size);
        auto& local = frame(closure.environment, true);
        for (size_t i = 0; i < c->args.size; ++i)
            local.bindings.emplace(f->args.data[i], expr(caller, c->args.data[i]));
        auto results = block(local, f->body->body);
        return results ? *results : Values{};
    }

    Value expr(Frame& f, AstExpr* e) {
        Scope guard(*this);
        if (auto* v = e->as<AstExprLocal>()) return read(f, v->local);
        if (auto* g = e->as<AstExprGroup>()) return expr(f, g->expr);
        if (auto* t = e->as<AstExprTable>()) return table(f, t, false);
        if (auto* i = e->as<AstExprIndexExpr>()) {
            auto* t = get<Record*>(expr(f, i->expr));
            double n = get<double>(expr(f, i->index));
            require(n >= 1 && n <= t->items.size() && !t->items.front().key);
            return t->items[size_t(n)-1].value;
        }
        if (auto* i = e->as<AstExprIndexName>()) {
            auto* t = get<Record*>(expr(f, i->expr));
            for (const auto& item : t->items) {
                tick();
                if (item.key && text(item.key) == i->index.value) return item.value;
            }
            throw Unknown{};
        }
        if (auto* c = e->as<AstExprCall>()) {
            // Do not snapshot an operand across a call that can write a
            // captured variable. Luau can reuse a live register (x += f()).
            const size_t before = mutations;
            auto result = invoke(f,c);
            require(result.size() == 1 && mutations == before);
            return result.front();
        }
        if (auto* u = e->as<AstExprUnary>()) {
            Value v = expr(f, u->expr);
            if (u->op == AstExprUnary::Op::Not) return !truth(v);
            if (u->op == AstExprUnary::Op::Minus) return exact(-get<double>(v));
            if (u->op == AstExprUnary::Op::Len) {
                auto* t = get<Record*>(v);
                require(t->items.empty() || !t->items.front().key);
                return double(t->items.size());
            }
            throw Unknown{};
        }
        if (auto* b = e->as<AstExprBinary>()) {
            Value left = expr(f, b->left);
            if (b->op == AstExprBinary::And) return truth(left) ? expr(f, b->right) : left;
            if (b->op == AstExprBinary::Or) return truth(left) ? left : expr(f, b->right);
            return binary(b->op, left, expr(f, b->right));
        }
        if (auto* cond = e->as<AstExprIfElse>())
            return expr(f, truth(expr(f,cond->condition)) ? cond->trueExpr : cond->falseExpr);
        return scalar(e);
    }

    Values list(Frame& f, AstArray<AstExpr*> values) {
        require(values.size <= 12);
        if (values.size == 1)
            if (auto* c = values.data[0]->as<AstExprCall>()) return invoke(f,c);
        Values out;
        for (auto* e : values) out.push_back(expr(f,e));
        return out;
    }

    using Return = std::optional<Values>;
    Return statement(Frame& f, AstStat* stat) {
        Scope guard(*this);
        if (auto* local = stat->as<AstStatLocal>()) {
            auto values = list(f,local->values);
            require(!local->isExported && values.size() == local->vars.size);
            for (size_t i=0; i<values.size(); ++i)
                f.bindings.emplace(local->vars.data[i], values[i]);
        } else if (auto* fn = stat->as<AstStatLocalFunction>()) {
            require(!fn->name->isExported);
            f.bindings.emplace(fn->name, Closure{fn->func, &f});
        } else if (auto* plain = stat->as<AstStatAssign>()) {
            require(plain->vars.size == 1 && plain->values.size == 1);
            auto* var = plain->vars.data[0]->as<AstExprLocal>();
            require(var && !var->local->isConst);
            Value v = expr(f,plain->values.data[0]);
            cell(f,var->local,true) = v;
        } else if (auto* update = stat->as<AstStatCompoundAssign>()) {
            auto* var = update->var->as<AstExprLocal>();
            require(var && !var->local->isConst);
            Value old = cell(f,var->local);
            Value right = expr(f,update->value);
            cell(f,var->local,true) = binary(update->op, old, right);
        } else if (auto* cond = stat->as<AstStatIf>()) {
            auto* branch = truth(expr(f,cond->condition)) ? cond->thenbody : cond->elsebody;
            if (branch) return statement(f,branch);
        } else if (auto* nested = stat->as<AstStatBlock>()) {
            return block(frame(&f), nested->body);
        } else if (auto* loop = stat->as<AstStatFor>()) {
            double i = get<double>(expr(f,loop->from));
            double end = get<double>(expr(f,loop->to));
            double step = loop->step ? get<double>(expr(f,loop->step)) : 1;
            require(step != 0);
            size_t iterations = 0;
            for (; step > 0 ? i <= end : i >= end; i += step) {
                require(++iterations <= 256);
                auto& iteration = frame(&f);
                iteration.bindings.emplace(loop->var, i);
                if (auto ret = block(iteration,loop->body->body)) return ret;
                require(get<double>(cell(iteration,loop->var)) == i);
            }
        } else if (auto* ret = stat->as<AstStatReturn>()) {
            return list(f,ret->list);
        } else if (auto* run = stat->as<AstStatExpr>()) {
            auto* call = run->expr->as<AstExprCall>();
            require(call);
            invoke(f,call);
        } else throw Unknown{};
        return std::nullopt;
    }

public:
    Fold(StaticInputs& in, Reads& r): inputs(in), reads(r) {}
    Frame& frame(Frame* parent, bool call = false) {
        tick();
        require(frames.size() < 1024);
        size_t id = parent && !call ? parent->invocation : frames.size();
        return frames.emplace_back(Frame{parent, id, {}});
    }
    Return block(Frame& f, AstArray<AstStat*> body) {
        for (auto* stat : body)
            if (auto ret = statement(f,stat)) return ret;
        return std::nullopt;
    }

    // Reify only fresh, unshared data. Never serialize a closure, a reference
    // to a captured table, a cycle or two aliases as independent objects.
    std::unordered_set<Record*> emitted;
    AstExpr* emit(Allocator& arena, const Value& v, Location loc) {
        Scope guard(*this);
        require(inputs.output > 0);
        --inputs.output;
        if (auto* n = std::get_if<double>(&v)) return arena.alloc<AstExprConstantNumber>(loc, *n);
        if (auto* b = std::get_if<bool>(&v)) return arena.alloc<AstExprConstantBool>(loc, *b);
        if (auto* s = std::get_if<AstExprConstantString*>(&v)) return *s;
        auto* t = get<Record*>(v);
        require(!t->external && emitted.insert(t).second);
        using Item = AstExprTable::Item;
        size_t count = t->items.size();
        auto* items = count ? static_cast<Item*>(arena.allocate(count*sizeof(Item))) : nullptr;
        for (size_t i=0; i<count; ++i) {
            const auto& item = t->items[i];
            items[i] = {item.kind, item.key, emit(arena,item.value,loc)};
        }
        return arena.alloc<AstExprTable>(loc, AstArray<Item>{items,count});
    }
};

template<class T>
AstArray<T> copyTo(Allocator& arena, const std::vector<T>& v) {
    if (v.empty()) return {};
    auto* items = static_cast<T*>(arena.allocate(v.size() * sizeof(T)));
    std::copy(v.begin(),v.end(),items);
    return {items,v.size()};
}

AstExpr* argument(const StaticInputs& inputs, AstExpr* e) {
    if (auto* local = e->as<AstExprLocal>()) {
        auto known = inputs.arguments.find(local->local);
        if (known != inputs.arguments.end()) return known->second;
    }
    return e;
}

// A local compared to a primitive literal cannot invoke an equality
// metamethod. Other conditions (including calls) must still run.
bool redundantChoice(AstExpr* test, AstExpr* a, AstExpr* b) {
    auto* x = a->as<AstExprConstantNumber>();
    auto* y = b->as<AstExprConstantNumber>();
    auto* eq = test->as<AstExprBinary>();
    return x && y && x->value == y->value && eq && eq->op == AstExprBinary::CompareEq &&
           eq->left->is<AstExprLocal>() && (eq->right->is<AstExprConstantString>() ||
                                            eq->right->is<AstExprConstantNumber>());
}

using Edits = std::vector<std::pair<AstExpr**, AstExpr*>>;

// A runtime choice between literals or an unmodified numeric loop index can
// provide a finite domain. Keep the condition/index live, evaluating it once.
AstExpr* resultFor(StaticInputs& inputs, Reads& reads, AstExprFunction* fn,
                   AstExprCall* call, Allocator& arena, Edits& edits, bool allowTables) {
    size_t variable = fn->args.size;
    std::vector<AstExpr*> conditions;
    Values domain;
    AstExprLocal* index = nullptr;
    AstExpr** selector = nullptr;
    Location loc = call->location;
    for (size_t i = 0; i < fn->args.size; ++i) {
        auto* original = call->args.data[i];
        auto* e = argument(inputs, original);
        if (e->is<AstExprIfElse>()) {
            require(domain.empty());
            variable = i;
            auto* ref = original->as<AstExprLocal>();
            if (ref) {
                auto slot = inputs.selectors.find(ref->local);
                if (slot != inputs.selectors.end()) selector = slot->second;
            }
            while (auto* choice = e->as<AstExprIfElse>()) {
                require(domain.size() < 15);
                domain.push_back(scalar(choice->trueExpr));
                // A shared selector must retain its original value. Its
                // conditions have already run at its declaration.
                auto* test = choice->condition;
                if (ref && !selector) {
                    auto* read = arena.alloc<AstExprLocal>(loc, ref->local, ref->upvalue);
                    test = arena.alloc<AstExprBinary>(loc, AstExprBinary::CompareEq, read, choice->trueExpr);
                }
                conditions.push_back(test);
                e = choice->falseExpr;
            }
            domain.push_back(scalar(e));
        } else if (auto* local = e->as<AstExprLocal>()) {
            auto range = inputs.ranges.find(local->local);
            require(domain.empty() && range != inputs.ranges.end());
            index = local;
            variable = i;
            for (size_t n = 1; n <= range->second; ++n) domain.emplace_back(double(n));
        }
    }
    std::vector<AstExpr*> results;
    for (size_t k = 0; k < std::max<size_t>(1, domain.size()); ++k) {
        Fold fold(inputs,reads);
        auto& f = fold.frame(nullptr);
        for (size_t i = 0; i < fn->args.size; ++i) {
            auto* arg = argument(inputs, call->args.data[i]);
            f.bindings.emplace(fn->args.data[i], i == variable ? domain[k] : scalar(arg));
        }
        auto out = fold.block(f,fn->body->body);
        require(out && out->size() == 1);
        // Only emit fresh tables at the original call site. Hoisting them
        // into a selector could share mutable state between invocations.
        if (std::holds_alternative<Record*>(out->front())) require(allowTables && domain.empty());
        results.push_back(fold.emit(arena,out->front(),loc));
    }
    if (index) {
        using Item = AstExprTable::Item;
        std::vector<Item> list;
        for (auto* v : results) list.push_back({Item::Kind::List, nullptr, v});
        auto* t = arena.alloc<AstExprTable>(loc, copyTo(arena,list));
        return arena.alloc<AstExprIndexExpr>(loc,t,index);
    }
    auto* result = results.back();
    for (size_t i = conditions.size(); i > 0; --i) {
        if (!redundantChoice(conditions[i-1], results[i-1], result))
            result = arena.alloc<AstExprIfElse>(loc, conditions[i-1], true, results[i-1], true, result);
    }
    if (selector) {
        // Preserve the position and number of condition evaluations, even
        // when the consumer runs later inside a callback or a loop.
        edits.emplace_back(selector, result);
        return call->args.data[variable];
    }
    return result;
}

// When a calculation feeds an effectful suffix, only move the calculation.
// Each caller supplies fresh data to the original code that consumes it.
// Print calls, assertions, callbacks and other effects remain in the VM.
void specializePrefix(StaticInputs& inputs, AstExprFunction* fn, const std::vector<StaticCall>& calls,
                      Allocator& arena, size_t split) {
    auto body = fn->body->body;
    Reads before(inputs), after(inputs);
    std::vector<AstLocal*> locals;
    bool computation = false;
    for (size_t i = 0; i < body.size; ++i) {
        AstStat* s = body.data[i];
        if (i >= split) {
            s->visit(&after);
            continue;
        }
        s->visit(&before);
        if (auto* l = s->as<AstStatLocal>()) {
            for (auto* name : l->vars) locals.push_back(name);
            for (auto* value : l->values) computation |= value->is<AstExprCall>();
        } else if (auto* l = s->as<AstStatLocalFunction>()) {
            locals.push_back(l->name);
        } else if (s->is<AstStatFor>()) computation = true;
    }
    require(computation);

    std::vector<size_t> passthrough;
    std::vector<AstLocal*> params, live;
    for (size_t i = 0; i < fn->args.size; ++i) {
        auto* name = fn->args.data[i];
        if (!before.count.count(name)) {
            // Preserve the order and effects of unrelated dynamic arguments.
            passthrough.push_back(i);
            params.push_back(name);
        } else if (after.count.count(name)) live.push_back(name);
    }
    for (auto* local : locals)
        if (after.count.count(local)) live.push_back(local);
    require(!live.empty() && live.size()+params.size() <= 12);
    params.insert(params.end(),live.begin(),live.end());

    std::vector<AstArray<AstExpr*>> arguments;
    for (auto [call, slot] : calls) {
        Fold fold(inputs,before);
        auto& frame = fold.frame(nullptr);
        for (size_t i=0; i < fn->args.size; ++i) {
            auto* name = fn->args.data[i];
            if (before.count.count(name))
                frame.bindings.emplace(name, scalar(argument(inputs,call->args.data[i])));
        }
        require(!fold.block(frame,{body.data,split}));
        std::vector<AstExpr*> args;
        for (auto i : passthrough) args.push_back(call->args.data[i]);
        for (auto* name : live) {
            auto it = frame.bindings.find(name);
            require(it != frame.bindings.end());
            args.push_back(fold.emit(arena,it->second,call->location));
        }
        arguments.push_back(copyTo(arena,args));
    }
    auto newParams = copyTo(arena,params);
    for (size_t i=0; i<calls.size(); ++i)
        calls[i].call->args = arguments[i];
    fn->args = newParams;
    fn->body->body = {body.data + split, body.size - split};
}
} // namespace

bool specializeValues(StaticInputs& inputs, Luau::AstExprFunction* fn,
                      const std::vector<StaticCall>& calls, Luau::Allocator& arena, bool required) {
    auto body = fn->body->body;
    if (!inputs.work || !inputs.output || calls.empty() || calls.size() > 16 ||
        fn->vararg || fn->self || fn->attributes.size || fn->args.size > 12 ||
        !body.size || body.size > 64) return false;
    for (auto site : calls)
        if (site.call->args.size != fn->args.size) return false;

    size_t split = 0;
    while (split < body.size && !body.data[split]->is<AstStatExpr>()) ++split;
    // A required function can include statements that only mutate its own
    // private data. Fold models those explicitly and rejects outside effects.
    if (required || split == body.size) {
        try {
            Reads reads(inputs);
            fn->body->visit(&reads);
            Edits edits;
            for (auto site : calls) {
                require(site.slot);
                auto* value = resultFor(inputs, reads, fn, site.call, arena, edits, required);
                edits.emplace_back(site.slot, value);
            }
            for (auto [slot, value] : edits) *slot = value;
            return true;
        } catch (const Unknown&) {
            if (required) return false; // Never settle for a partial result.
            // A final expression may need a live runtime input while the
            // calculation before it only needs a fixed set of arguments.
            --split;
        }
    }
    for (unsigned attempts = 0; split && inputs.work && attempts < 4; --split) {
        auto* last = body.data[split - 1];
        if (!last->is<AstStatFor>() && !last->is<AstStatLocal>()) continue;
        ++attempts;
        try {
            specializePrefix(inputs,fn,calls,arena,split);
            return true;
        } catch (const Unknown&) {
            // Try a shorter prefix. No partial edit is visible.
        }
    }
    return false;
}
} // namespace Protect
