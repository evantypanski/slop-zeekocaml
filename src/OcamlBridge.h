#pragma once

// Thin C++ API over the embedded OCaml runtime. Keeping the OCaml headers
// (and their CAMLparam/value/... macro soup) confined to OcamlBridge.cc.

#include <string>
#include <vector>

#include <zeek/ZeekArgs.h>

namespace zeekocaml {

// Start the embedded OCaml runtime and resolve registered callbacks.
// Idempotent; call once after Zeek is up.
void RuntimeInit();

// Compile (if a .ml) and load a handler unit; it self-registers on load.
void LoadFile(const char* path);

// The event names the OCaml side registered handlers for.
std::vector<std::string> WantedEvents();

// Whether OCaml has a handler for this event name.
bool Wants(const char* event_name);

// Marshal an event's args into native OCaml values and dispatch by name.
void Dispatch(const char* event_name, const zeek::Args& args);

}  // namespace zeekocaml
