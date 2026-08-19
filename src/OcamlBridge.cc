#include "OcamlBridge.h"

#include <cstdlib>
#include <cstring>

#include <zeek/IPAddr.h>
#include <zeek/Type.h>
#include <zeek/Val.h>
#include <zeek/ZeekString.h>

// Zeek's debug build defines DEBUG, which flips on CAMLassert in the OCaml
// headers -- pulling in caml_failed_assert, a symbol only present in OCaml's
// debug runtime. We bundle the release runtime, so keep the headers matched.
// (Zeek headers are included above, while DEBUG is still in effect.)
#ifdef DEBUG
#undef DEBUG
#endif

extern "C" {
#include <caml/alloc.h>
#include <caml/callback.h>
#include <caml/memory.h>
#include <caml/mlvalues.h>
}

namespace {

bool g_inited = false;
const value* g_wants = nullptr;
const value* g_wanted_events = nullptr;
const value* g_dispatch = nullptr;
const value* g_load = nullptr;

// Tags for the zeek_val variant. MUST match the constructor order in
// zeekml.ml. Every constructor there carries an argument, so all are
// "non-constant" blocks and share this single tag sequence.
enum Tag {
    TAG_BOOL = 0,
    TAG_COUNT,
    TAG_INT,
    TAG_DOUBLE,
    TAG_TIME,
    TAG_INTERVAL,
    TAG_STRING,
    TAG_ADDR,
    TAG_SUBNET,
    TAG_PORT,
    TAG_ENUM,
    TAG_RECORD,
    TAG_VECTOR,
    TAG_SET,
    TAG_TABLE,
    TAG_UNSUPPORTED,
};

// Allocate a single-field variant block holding an already-rooted payload.
// Split out so the alloc-then-store ordering is obvious: no allocation happens
// between caml_alloc and Store_field, so the uninitialized block is never
// scanned by the GC.
value box1(int tag, value payload) {
    CAMLparam1(payload);
    CAMLlocal1(block);
    block = caml_alloc(1, tag);
    Store_field(block, 0, payload);
    CAMLreturn(block);
}

value ocaml_bytes(const char* p, size_t n) {
    return caml_alloc_initialized_string(n, p);
}

// hd :: tl   (an OCaml cons cell).
value cons(value hd, value tl) {
    CAMLparam2(hd, tl);
    CAMLlocal1(cell);
    cell = caml_alloc(2, Tag_cons);
    Store_field(cell, 0, hd);
    Store_field(cell, 1, tl);
    CAMLreturn(cell);
}

// Some x
value some(value x) {
    CAMLparam1(x);
    CAMLlocal1(opt);
    opt = caml_alloc(1, 0);
    Store_field(opt, 0, x);
    CAMLreturn(opt);
}

// (a, b)
value pair(value a, value b) {
    CAMLparam2(a, b);
    CAMLlocal1(t);
    t = caml_alloc(2, 0);
    Store_field(t, 0, a);
    Store_field(t, 1, b);
    CAMLreturn(t);
}

// Marshalling recurses (records hold records, sets, ...), so declare early.
value MarshalVal(const zeek::ValPtr& vp);

// record{...} -> (field-name, value option) list. Unset &optional -> None.
value marshal_record(const zeek::ValPtr& vp) {
    CAMLparam0();
    CAMLlocal4(lst, entry, fname, opt);
    const zeek::RecordVal* rv = vp->AsRecordVal();
    const zeek::RecordType* rt = vp->GetType()->AsRecordType();
    lst = Val_emptylist;
    for ( int i = rt->NumFields(); i-- > 0; ) {
        zeek::ValPtr f = rv->GetField(i);
        // Root each piece before the next allocation: an unrooted [opt] held
        // across caml_copy_string could be moved/collected by the GC.
        opt = f ? some(MarshalVal(f)) : Val_int(0);  // None = Val_int(0)
        fname = caml_copy_string(rt->FieldName(i));
        entry = pair(fname, opt);
        lst = cons(entry, lst);
    }
    CAMLreturn(box1(TAG_RECORD, lst));
}

// A sequence of Vals -> TAG_VECTOR element list, in order.
value marshal_seq(const std::vector<zeek::ValPtr>& elems) {
    CAMLparam0();
    CAMLlocal1(lst);
    lst = Val_emptylist;
    for ( size_t i = elems.size(); i-- > 0; ) {
        const zeek::ValPtr& e = elems[i];
        value v = e ? MarshalVal(e) : box1(TAG_UNSUPPORTED, ocaml_bytes("unset", 5));
        lst = cons(v, lst);
    }
    CAMLreturn(box1(TAG_VECTOR, lst));
}

// vector -> element list, in order.
value marshal_vector(const zeek::ValPtr& vp) {
    const zeek::VectorVal* vv = vp->AsVectorVal();
    std::vector<zeek::ValPtr> elems;
    for ( unsigned int i = 0; i < vv->Size(); ++i )
        elems.push_back(vv->ValAt(i));
    return marshal_seq(elems);
}

// set -> member list; table -> (key, value) list. Keys come back as ListVals
// (the index tuple); MarshalVal unwraps single-element ones.
value marshal_table(const zeek::ValPtr& vp) {
    CAMLparam0();
    CAMLlocal3(lst, entry, k);
    const zeek::TableVal* tv = vp->AsTableVal();
    bool is_set = vp->GetType()->AsTableType()->IsSet();
    lst = Val_emptylist;
    for ( const auto& kv : tv->ToMap() ) {
        k = MarshalVal(kv.first);  // rooted before the value is marshalled
        if ( is_set ) {
            lst = cons(k, lst);
        } else {
            entry = pair(k, MarshalVal(kv.second));
            lst = cons(entry, lst);
        }
    }
    CAMLreturn(box1(is_set ? TAG_SET : TAG_TABLE, lst));
}

// Convert one Zeek Val into a zeek_val. Returns a value that the caller must
// keep rooted (it is stored into a rooted cons cell immediately).
value MarshalVal(const zeek::ValPtr& vp) {
    CAMLparam0();
    CAMLlocal3(block, a, b);

    const auto& type = vp->GetType();
    switch ( type->Tag() ) {
        case zeek::TYPE_BOOL:
            block = box1(TAG_BOOL, Val_bool(vp->AsBool()));
            break;
        case zeek::TYPE_COUNT:
            a = caml_copy_int64(static_cast<int64_t>(vp->AsCount()));
            block = box1(TAG_COUNT, a);
            break;
        case zeek::TYPE_INT:
            a = caml_copy_int64(vp->AsInt());
            block = box1(TAG_INT, a);
            break;
        case zeek::TYPE_DOUBLE:
            a = caml_copy_double(vp->AsDouble());
            block = box1(TAG_DOUBLE, a);
            break;
        case zeek::TYPE_TIME:
            a = caml_copy_double(vp->AsTime());
            block = box1(TAG_TIME, a);
            break;
        case zeek::TYPE_INTERVAL:
            a = caml_copy_double(vp->AsInterval());
            block = box1(TAG_INTERVAL, a);
            break;
        case zeek::TYPE_STRING: {
            const zeek::String* s = vp->AsString();
            a = ocaml_bytes(reinterpret_cast<const char*>(s->Bytes()),
                            static_cast<size_t>(s->Len()));
            block = box1(TAG_STRING, a);
            break;
        }
        case zeek::TYPE_ADDR: {
            std::string s = vp->AsAddr().AsString();
            a = ocaml_bytes(s.data(), s.size());
            block = box1(TAG_ADDR, a);
            break;
        }
        case zeek::TYPE_SUBNET: {
            std::string s = vp->AsSubNet().AsString();
            a = ocaml_bytes(s.data(), s.size());
            block = box1(TAG_SUBNET, a);
            break;
        }
        case zeek::TYPE_PORT: {
            const zeek::PortVal* pv = vp->AsPortVal();
            std::string proto = pv->Protocol();
            b = caml_copy_int64(static_cast<int64_t>(pv->Port()));
            a = ocaml_bytes(proto.data(), proto.size());
            block = caml_alloc(2, TAG_PORT);
            Store_field(block, 0, b);
            Store_field(block, 1, a);
            break;
        }
        case zeek::TYPE_ENUM: {
            const char* name = type->AsEnumType()->Lookup(vp->AsEnum());
            if ( ! name )
                name = "<unknown>";
            a = ocaml_bytes(name, ::strlen(name));
            block = box1(TAG_ENUM, a);
            break;
        }
        case zeek::TYPE_RECORD:
            block = marshal_record(vp);
            break;
        case zeek::TYPE_VECTOR:
            block = marshal_vector(vp);
            break;
        case zeek::TYPE_TABLE:  // covers both sets and tables
            block = marshal_table(vp);
            break;
        case zeek::TYPE_LIST: {
            // Index tuples from set/table keys. A single-element index is the
            // common case (set[string], table[addr]) -- unwrap to the element;
            // marshal a real composite index as a vector.
            const zeek::ListVal* lv = vp->AsListVal();
            if ( lv->Length() == 1 )
                block = MarshalVal(lv->Idx(0));
            else
                block = marshal_seq(lv->Vals());
            break;
        }
        default: {
            const char* tn = zeek::type_name(type->Tag());
            a = ocaml_bytes(tn, ::strlen(tn));
            block = box1(TAG_UNSUPPORTED, a);
            break;
        }
    }

    CAMLreturn(block);
}

}  // namespace

namespace zeekocaml {

void LoadFile(const char* path);
void LoadScriptsFromEnv();

void RuntimeInit() {
    if ( g_inited )
        return;

    // -output-complete-obj bundles the OCaml runtime into our object, so
    // caml_startup is available here. It runs the module top-levels, where
    // zeekml.ml registers its callbacks.
    static char arg0[] = "zeekocaml";
    static char* argv[] = {arg0, nullptr};
    caml_startup(argv);

    g_wants = caml_named_value("zeekocaml_wants");
    g_wanted_events = caml_named_value("zeekocaml_wanted_events");
    g_dispatch = caml_named_value("zeekocaml_dispatch");
    g_load = caml_named_value("zeekocaml_load");
    g_inited = true;

    // Load handler units named in ZEEKOCAML_SCRIPTS (colon-separated .cmxs
    // paths), the OCaml analogue of scripts passed to zeek. Do this before
    // WantedEvents() is queried so their registrations are visible.
    LoadScriptsFromEnv();
}

void LoadFile(const char* path) {
    if ( ! g_load )
        return;
    CAMLparam0();
    CAMLlocal1(p);
    p = caml_copy_string(path);
    caml_callback(*g_load, p);
    CAMLreturn0;
}

void LoadScriptsFromEnv() {
    const char* env = ::getenv("ZEEKOCAML_SCRIPTS");
    if ( ! env || ! *env )
        return;
    std::string spec(env);
    size_t start = 0;
    while ( start <= spec.size() ) {
        size_t colon = spec.find(':', start);
        size_t end = (colon == std::string::npos) ? spec.size() : colon;
        if ( end > start )
            LoadFile(spec.substr(start, end - start).c_str());
        if ( colon == std::string::npos )
            break;
        start = colon + 1;
    }
}

std::vector<std::string> WantedEvents() {
    std::vector<std::string> out;
    if ( ! g_wanted_events )
        return out;

    CAMLparam0();
    CAMLlocal1(lst);
    lst = caml_callback(*g_wanted_events, Val_unit);
    while ( Is_block(lst) ) {  // a non-empty list is a cons block
        value head = Field(lst, 0);
        out.emplace_back(String_val(head), caml_string_length(head));
        lst = Field(lst, 1);
    }
    CAMLreturnT(std::vector<std::string>, out);
}

bool Wants(const char* event_name) {
    if ( ! g_wants )
        return false;

    CAMLparam0();
    CAMLlocal1(name);
    name = caml_copy_string(event_name);
    bool b = Bool_val(caml_callback(*g_wants, name));
    CAMLreturnT(bool, b);
}

void Dispatch(const char* event_name, const zeek::Args& args) {
    if ( ! g_dispatch )
        return;

    CAMLparam0();
    CAMLlocal3(lst, cell, v);
    CAMLlocal1(name);

    // Build the arg list back-to-front so it ends up in order.
    lst = Val_emptylist;
    for ( size_t i = args.size(); i-- > 0; ) {
        v = MarshalVal(args[i]);
        cell = caml_alloc(2, Tag_cons);
        Store_field(cell, 0, v);
        Store_field(cell, 1, lst);
        lst = cell;
    }

    name = caml_copy_string(event_name);
    caml_callback2(*g_dispatch, name, lst);
    CAMLreturn0;
}

}  // namespace zeekocaml
