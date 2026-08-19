
#include "Plugin.h"

#include <cstring>

#include <zeek/Event.h>
#include <zeek/EventHandler.h>
#include <zeek/EventRegistry.h>
#include <zeek/Reporter.h>
#include <zeek/Val.h>

#include "OcamlBridge.h"

namespace plugin { namespace Demo_Ocaml { Plugin plugin; } }

using namespace plugin::Demo_Ocaml;

zeek::plugin::Configuration Plugin::Configure() {
    zeek::plugin::Configuration config;
    config.name = "Demo::Ocaml";
    config.description = "Marshal Zeek events into a native OCaml runtime";
    config.version.major = 0;
    config.version.minor = 1;
    config.version.patch = 0;
    return config;
}

void Plugin::InitPreScript() {
    EnableHook(zeek::plugin::HOOK_QUEUE_EVENT);
    EnableHook(zeek::plugin::HOOK_LOAD_FILE);
}

static bool ends_with(const std::string& s, const char* suffix) {
    size_t n = ::strlen(suffix);
    return s.size() >= n && s.compare(s.size() - n, n, suffix) == 0;
}

int Plugin::HookLoadFile(const LoadType type, const std::string& file,
                         const std::string& resolved) {
    if ( type != SCRIPT )
        return -1;  // only claim script-position files

    const std::string& path = ! resolved.empty() ? resolved : file;
    if ( ! (ends_with(path, ".ml") || ends_with(path, ".cmxs")) )
        return -1;  // not ours; let Zeek handle it

    // Fires before InitPostScript, so start the runtime lazily here; the unit
    // self-registers on load, and InitPostScript's RequestEvent loop picks it
    // up. (load_file logs its own errors, so treat the file as taken over.)
    zeekocaml::RuntimeInit();
    zeekocaml::LoadFile(path.c_str());
    return 1;
}

void Plugin::InitPostScript() {
    zeekocaml::RuntimeInit();

    // Subscribe to exactly the events OCaml registered handlers for, so they
    // are generated even without a script-level handler.
    for ( const auto& name : zeekocaml::WantedEvents() ) {
        if ( zeek::EventHandler* h = zeek::event_registry->Lookup(name) )
            RequestEvent(h);
        else
            zeek::reporter->Warning("zeekocaml: no such event '%s'", name.c_str());
    }
}

bool Plugin::HookQueueEvent(zeek::Event* event) {
    // Returning false leaves the event in Zeek's queue so any script
    // handlers still run; we only observe it on the way through.
    if ( ! event || ! event->Handler() )
        return false;

    const char* name = event->Handler()->Name();
    if ( zeekocaml::Wants(name) )
        zeekocaml::Dispatch(name, event->Args());

    return false;
}
