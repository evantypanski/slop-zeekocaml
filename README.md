# Zeek OCaml

> [!IMPORTANT]
> This project was coded entirely by an LLM, with heavy guadance. It
> is a proof of concept for Zeek with OCaml. Use at your own risk.

A Zeek plugin that embeds a native OCaml runtime and marshals Zeek events into
it. OCaml handler units are loaded the way you'd load a ZeekScript — pass a
`.ml` source (compiled on the fly) or a prebuilt `.cmxs` on the command line or
via `@load`, register handlers by event name, and the plugin subscribes to
exactly those events and marshals their args into native OCaml values.

## Loading a unit

```console
# source unit: compiled to .cmxs on load
zeek -r trace.pcap handler.ml

# prebuilt native plugin
zeek -r trace.pcap handler.cmxs
```

A handler unit opens the `Zeekml` module and registers by event name:

```ocaml
open Zeekml

let () =
  register "dns_request" (function
    | [ Record conn; _msg; String query; Count qtype; _; _ ] ->
      Printf.printf "query=%S qtype=%Lu\n" query qtype
    | _ -> ())
```

## Building

Requires OCaml (`ocamlopt`) and a Zeek install. Standard Zeek plugin build:

```console
./configure && make
```

External `.ml` units are compiled against the runtime's interface, so set
`ZEEKOCAML_INCLUDE` to the build dir (where `zeekml.cmi` lands) when compiling
or loading units outside the test harness.

See `examples/` for runnable handler units and `tests/ocaml/` for btests.
