
#pragma once

#include <zeek/plugin/Plugin.h>

namespace plugin {
namespace Demo_Ocaml {

class Plugin : public zeek::plugin::Plugin
{
protected:
	// Overridden from zeek::plugin::Plugin.
	zeek::plugin::Configuration Configure() override;
	void InitPreScript() override;
	void InitPostScript() override;

	// Observe queued events and marshal the ones OCaml handlers want.
	bool HookQueueEvent(zeek::Event* event) override;

	// Claim .ml/.cmxs files passed on the command line or via @load,
	// loading them as OCaml handler units instead of ZeekScript.
	int HookLoadFile(const LoadType type, const std::string& file,
	                 const std::string& resolved) override;
};

extern Plugin plugin;

}
}
